// ano_hook.mm — complete non-jailbroken AnoSDK hook via PatchNonJB framework
// Uses: InitOffsetForPatchHook (file patch, run 1) + HookOffset (callback, run 2)
// Two symbol paths: defined (N_SECT symtab walk) + import (arm64 stub disassembly)
// Direct-RVA patches for anonymized sub_ functions inside anogs
// On-screen HUD log wired to every event

#import <Foundation/Foundation.h>
#import "PatchNonJB.h"
#import "ano_hook.h"
#import "log_overlay.h"

#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <dlfcn.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach-o/dyld.h>

// ============================================================
// Safe return buffers
// ============================================================
static uint8_t g_empty_report[4096] __attribute__((aligned(16))) = {0};
static uint8_t g_empty_sig[512]     __attribute__((aligned(16))) = {0};

// ============================================================
// Callbacks
// ============================================================
extern "C" void* cb_zero(void)   { return nullptr; }
extern "C" void* cb_error(void)  { return (void*)(intptr_t)-1; }
extern "C" void* cb_sig(void)    { return nullptr; }

extern "C" void* cb_report(void* outSize) {
    uintptr_t p = (uintptr_t)outSize;
    if (p > 0x100000 && p < 0x7000000000ULL) {
        *(size_t*)outSize = 0;
    }
    return g_empty_report;
}

extern "C" int cb_vm_read(uint32_t target_task, uintptr_t address, size_t size,
                          uintptr_t* data_out, uint32_t* data_cnt) {
    if (size == 0 || size > 65536) return 5;
    void* buf = calloc(1, size);
    if (!buf) return 5;
    if (data_out) *data_out = (uintptr_t)buf;
    if (data_cnt) *data_cnt = (uint32_t)size;
    return 0;
}

extern "C" int cb_vm_read_overwrite(uint32_t target_task, uintptr_t address, size_t size,
                                     uintptr_t buffer, uintptr_t* out_size) {
    if (size == 0 || size > 65536) return 5;
    if (buffer) memset((void*)buffer, 0, size);
    if (out_size) *out_size = size;
    return 0;
}

// ============================================================
// Symbol cache
// ============================================================
struct SymEntry {
    char     name[64];
    uint64_t rva;
};
static SymEntry g_cache[96];
static int      g_cache_count = 0;

static uint64_t cached_rva(const char* name) {
    for (int i = 0; i < g_cache_count; i++)
        if (strcmp(g_cache[i].name, name) == 0)
            return g_cache[i].rva;
    return 0;
}

static void cache_rva(const char* name, uint64_t rva) {
    if (g_cache_count >= 96) return;
    strncpy(g_cache[g_cache_count].name, name, 63);
    g_cache[g_cache_count].name[63] = 0;
    g_cache[g_cache_count].rva = rva;
    g_cache_count++;
}

// ============================================================
// Defined-symbol lookup (N_SECT only) — image-name parametrized
// ============================================================
static uint64_t lookup_symbol_rva(const char* sym_name, const char* image_filter) {
    uint64_t cached = cached_rva(sym_name);
    if (cached) return cached;

    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* img = _dyld_get_image_name(i);
        if (!img || !strstr(img, image_filter)) continue;

        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uint64_t text_vmaddr = 0;
        struct symtab_command* symtab = nullptr;
        struct segment_command_64* linkedit = nullptr;

        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                struct segment_command_64* seg = (struct segment_command_64*)cmd;
                if (seg->fileoff == 0 && seg->filesize > 0)
                    text_vmaddr = seg->vmaddr;
                else if (strcmp(seg->segname, "__LINKEDIT") == 0)
                    linkedit = seg;
            } else if (cmd->cmd == LC_SYMTAB) {
                symtab = (struct symtab_command*)cmd;
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
        if (!symtab || !linkedit || !text_vmaddr) continue;

        const char* linkedit_base = (const char*)(linkedit->vmaddr + slide);
        const struct nlist_64* syms = (const struct nlist_64*)
            (linkedit_base + (symtab->symoff - linkedit->fileoff));
        const char* strs = linkedit_base + (symtab->stroff - linkedit->fileoff);

        for (uint32_t k = 0; k < symtab->nsyms; k++) {
            if (syms[k].n_un.n_strx == 0) continue;
            if ((syms[k].n_type & N_TYPE) != N_SECT) continue;
            if (strcmp(strs + syms[k].n_un.n_strx, sym_name) == 0) {
                uint64_t rva = syms[k].n_value - text_vmaddr;
                cache_rva(sym_name, rva);
                return rva;
            }
        }
    }
    return 0;
}

// ============================================================
// Import-stub lookup (arm64) — image-name parametrized
// ============================================================
static uint64_t lookup_import_stub_rva(const char* sym_name, const char* image_filter) {
    uint64_t cached = cached_rva(sym_name);
    if (cached) return cached;

    void* sym = dlsym(RTLD_DEFAULT, sym_name);
    if (!sym) {
        HUDLog('E', "dlsym nil for %s", sym_name);
        return 0;
    }

    int pattern_hits = 0;

    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* img = _dyld_get_image_name(i);
        if (!img || !strstr(img, image_filter)) continue;

        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uint64_t text_vmaddr = 0;
        uint64_t stubs_vmaddr = 0;
        uint64_t stubs_size = 0;
        uint32_t stub_size = 12;

        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                struct segment_command_64* seg = (struct segment_command_64*)cmd;
                if (seg->fileoff == 0 && seg->filesize > 0)
                    text_vmaddr = seg->vmaddr;
                if (strcmp(seg->segname, "__TEXT") == 0) {
                    struct section_64* sec = (struct section_64*)(seg + 1);
                    for (uint32_t k = 0; k < seg->nsects; k++) {
                        if (strcmp(sec[k].sectname, "__stubs") == 0) {
                            stubs_vmaddr = sec[k].addr;
                            stubs_size = sec[k].size;
                            if (sec[k].reserved2 >= 8 && sec[k].reserved2 <= 32)
                                stub_size = sec[k].reserved2;
                        }
                    }
                }
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
        if (!stubs_vmaddr || !stubs_size) continue;

        const uint8_t* stubs = (const uint8_t*)(stubs_vmaddr + slide);

        for (uint64_t off = 0; off + 12 <= stubs_size; off += stub_size) {
            uint32_t insn0 = *(const uint32_t*)(stubs + off);
            uint32_t insn1 = *(const uint32_t*)(stubs + off + 4);
            uint32_t insn2 = *(const uint32_t*)(stubs + off + 8);

            if ((insn0 & 0x9F00001F) != 0x90000010) continue;
            if ((insn1 & 0xFFC003FF) != 0xF9400210) continue;
            if (insn2 != 0xD61F0200) continue;
            pattern_hits++;

            uint64_t immlo = (insn0 >> 29) & 3;
            uint64_t immhi = (insn0 >> 5) & 0x7FFFF;
            int64_t imm21 = (int64_t)((immhi << 2) | immlo);
            int64_t imm = imm21 << 12;
            if (imm & (1LL << 32)) imm |= ~((1LL << 33) - 1);

            uint64_t pc = stubs_vmaddr + slide + off;
            uint64_t adrp_target = (pc & ~0xFFFULL) + imm;

            uint32_t imm12 = (insn1 >> 10) & 0xFFF;
            uint64_t slot = adrp_target + (imm12 << 3);

            void* ptr = *(void**)slot;
            if (ptr == sym) {
                uint64_t rva = (stubs_vmaddr + off) - text_vmaddr;
                cache_rva(sym_name, rva);
                return rva;
            }
        }
    }
    HUDLog('E', "stub miss %s pattern_hits=%d", sym_name, pattern_hits);
    return 0;
}

// ============================================================
// Patch byte strings
// ============================================================
static const char* PATCH_ZERO   = "000080D2C0035FD6";  // movz x0,#0 ; ret
static const char* PATCH_MINUS1 = "00008092C0035FD6";  // movn x0,#0 ; ret

// ============================================================
// Target table
// ============================================================
struct Target {
    const char* name;
    const char* image;       // nullptr → "ShadowTrackerExtra"
    const char* patch;       // nullptr → hook-only, else patch bytes (run 1)
    void*       callback;    // used on run 2 (HookOffset)
    bool        is_import;   // true → import-stub resolution
    uint64_t    direct_rva;  // nonzero → skip lookup, patch straight at RVA
};

static const Target kTargets[] = {
    // ── AnoSDK exports in ShadowTrackerExtra ───────────────────────
    { "_AnoSDKGetReportData",          nullptr, nullptr,        (void*)&cb_report, false, 0 },
    { "_AnoSDKGetReportData2",         nullptr, nullptr,        (void*)&cb_report, false, 0 },
    { "_AnoSDKGetReportData3",         nullptr, nullptr,        (void*)&cb_report, false, 0 },
    { "_AnoSDKGetReportData4",         nullptr, nullptr,        (void*)&cb_report, false, 0 },
    { "_AnoSDKOnRecvSignature",        nullptr, nullptr,        (void*)&cb_sig,    false, 0 },

    { "_AnoSDKDelReportData",          nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKDelReportData3",         nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKDelReportData4",         nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKSetUserInfo",            nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKSetUserInfoWithLicense", nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKOnPause",                nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKOnResume",               nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKRegistInfoListener",     nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKFree",                   nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKInit",                   nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKInitEx",                 nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKOnRecvData",             nullptr, PATCH_ZERO,     (void*)&cb_sig,    false, 0 },
    { "_AnoSDKIoctl",                  nullptr, PATCH_MINUS1,   (void*)&cb_error,  false, 0 },
    { "_AnoSDKIoctlOld",               nullptr, PATCH_MINUS1,   (void*)&cb_error,  false, 0 },

    // ── Import-level hooks (arm64 stub disassembly) ────────────────
    { "_ptrace",                       nullptr, PATCH_ZERO,     (void*)&cb_zero,              true, 0 },
    { "_vm_read",                      nullptr, PATCH_ZERO,     (void*)&cb_vm_read,           true, 0 },
    { "_vm_read_overwrite",            nullptr, PATCH_ZERO,     (void*)&cb_vm_read_overwrite, true, 0 },
    { "_vm_region_64",                 nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_vm_region_recurse_64",         nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_mach_vm_region_recurse",       nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_task_info",                    nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_pid_for_task",                 nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_task_get_special_port",        nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_getmntinfo",                   nullptr, PATCH_ZERO,     (void*)&cb_zero,              true, 0 },
    { "_proc_regionfilename",          nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_dladdr",                       nullptr, PATCH_ZERO,     (void*)&cb_zero,              true, 0 },

    // ── Direct-RVA sub_ patches inside anogs ───────────────────────
    { "sub_3D2B8",   "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0x3D2B8  },
    { "sub_F11E4",   "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0xF11E4  },
    { "sub_222474",  "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0x222474 },
    { "sub_22ADE4",  "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0x22ADE4 },
    { "sub_23387C",  "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0x23387C },
    { "sub_23F818",  "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0x23F818 },
    { "sub_2479AC",  "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0x2479AC },
    { "sub_AC224",   "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0xAC224  },
    { "sub_1576F4",  "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0x1576F4 },
    { "sub_215D88",  "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0x215D88 },
    { "sub_2169B0",  "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0x2169B0 },
    { "sub_E1E44",   "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0xE1E44  },
    { "sub_ED22C",   "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0xED22C  },
    { "sub_7E360",   "anogs", PATCH_ZERO,   (void*)&cb_zero, false, 0x7E360  },
};

static constexpr size_t kTargetCount = sizeof(kTargets) / sizeof(kTargets[0]);
static constexpr const char* kDefaultImage = "ShadowTrackerExtra";

// ============================================================
// Two-run detection
// ============================================================
static bool has_hook_data(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* img = _dyld_get_image_name(i);
        if (!img || !strstr(img, kDefaultImage)) continue;
        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr) continue;
        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                struct segment_command_64* seg = (struct segment_command_64*)cmd;
                if (strcmp(seg->segname, "__HOOK_DATA") == 0) return true;
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
    }
    return false;
}

// ============================================================
// Install — main entry
// ============================================================
void install_anosdk_hooks(void) {
    bool patched = has_hook_data();
    HUDLog(patched ? 'O' : 'I',
           "===== injection start — %s run (__HOOK_DATA=%s) =====",
           patched ? "PATCHED" : "FRESH",
           patched ? "yes" : "no");

    int hooked = 0, patched_cnt = 0, missed = 0;

    for (size_t i = 0; i < kTargetCount; i++) {
        const Target& t = kTargets[i];
        const char* image = t.image ? t.image : kDefaultImage;

        uint64_t rva = t.direct_rva;
        if (!rva) {
            rva = t.is_import ? lookup_import_stub_rva(t.name, image)
                              : lookup_symbol_rva(t.name, image);
        }
        if (!rva) {
            HUDLog('E', "MISS  %-32s (%s)", t.name,
                   t.direct_rva ? "rva" : (t.is_import ? "import" : "defined"));
            missed++;
            continue;
        }
        rva &= ~3ULL;

        if (patched) {
            void* orig = HookOffset(image, rva, t.callback);
            if (orig) {
                HUDLog('O', "HOOK  %-32s [%s] rva=0x%llx", t.name, image, rva);
                hooked++;
                continue;
            }
            HUDLog('E', "FAIL  %-32s [%s] rva=0x%llx — HookOffset nil",
                   t.name, image, rva);
            missed++;
            continue;
        }

        NSString* res = InitOffsetForPatchHook(image, rva, t.patch);
        if (res) {
            HUDLog('O', "PATCH %-32s [%s] rva=0x%llx", t.name, image, rva);
        } else {
            HUDLog('W', "PATCH %-32s [%s] rva=0x%llx — returned nil",
                   t.name, image, rva);
        }
        patched_cnt++;
    }

    HUDLog('I', "===== summary: hooked=%d patched=%d missed=%d =====",
           hooked, patched_cnt, missed);

    if (patched_cnt > 0 && hooked == 0) {
        HUDLog('W', "patches installed — RESTART REQUIRED for hooks to activate");
    }
}

bool anosdk_hooks_active(void) {
    return has_hook_data();
}

void anosdk_force_restart(void) {
    HUDLog('W', "force exit");
    exit(0);
}
