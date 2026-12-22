// ano_hook.mm — complete AnoSDK hook via PatchNonJB framework
// Fixes:
//   1) __AnoSDK* are imports in ShadowTrackerExtra (BL -> stub), not defined
//      in any loaded image at injection time -> fallback defined -> import stub
//   2) scan both __stubs and __auth_stubs (arm64e) via LC_DYSYMTAB

#import <Foundation/Foundation.h>
#import "PatchNonJB.h"
#import "ano_hook.h"
#import "log_overlay.h"

#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <dlfcn.h>
#include <unistd.h>
#include <dispatch/dispatch.h>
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
// Resolved slot + cache
// ============================================================
struct Resolved {
    uint64_t rva;
    char     image[64];
};

struct CacheEntry {
    char     name[64];
    Resolved res;
};

static CacheEntry g_cache[160];
static int        g_cache_n = 0;

static bool cache_get(const char* name, Resolved* out) {
    for (int i = 0; i < g_cache_n; i++) {
        if (strcmp(g_cache[i].name, name) == 0) {
            *out = g_cache[i].res;
            return true;
        }
    }
    return false;
}

static void cache_put(const char* name, uint64_t rva, const char* image) {
    if (g_cache_n >= 160) return;
    strncpy(g_cache[g_cache_n].name, name, 63);
    g_cache[g_cache_n].name[63] = 0;
    g_cache[g_cache_n].res.rva = rva;
    strncpy(g_cache[g_cache_n].res.image, image, 63);
    g_cache[g_cache_n].res.image[63] = 0;
    g_cache_n++;
}

// ============================================================
// Image helpers
// ============================================================
static bool is_user_image(const char* path) {
    if (!path) return false;
    if (strncmp(path, "/usr/lib/", 9) == 0) return false;
    if (strncmp(path, "/System/", 8) == 0) return false;
    return true;
}

static bool image_loaded_by_name(const char* name) {
    size_t nlen = strlen(name);
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* p = _dyld_get_image_name(i);
        if (!p) continue;
        const char* b = strrchr(p, '/');
        b = b ? b + 1 : p;
        if (strcmp(b, name) == 0) return true;
        if (strncmp(b, name, nlen) == 0 &&
            strcmp(b + nlen, ".dylib") == 0) return true;
    }
    return false;
}

// ============================================================
// resolve_defined — dlsym first, symtab walk fallback
// ============================================================
static bool resolve_defined(const char* sym_name, Resolved* out) {
    if (cache_get(sym_name, out)) return true;

    const char* plain = (sym_name[0] == '_') ? sym_name + 1 : sym_name;
    void* addr = dlsym(RTLD_DEFAULT, plain);
    if (addr) {
        uint64_t a = (uint64_t)addr;
        for (uint32_t i = 0; i < _dyld_image_count(); i++) {
            const char* path = _dyld_get_image_name(i);
            if (!is_user_image(path)) continue;
            const struct mach_header_64* hdr =
                (const struct mach_header_64*)_dyld_get_image_header(i);
            if (!hdr || hdr->magic != MH_MAGIC_64) continue;

            intptr_t slide = _dyld_get_image_vmaddr_slide(i);
            uint64_t text_vmaddr = 0, text_vmsize = 0;
            const struct load_command* cmd = (const struct load_command*)(hdr + 1);
            for (uint32_t j = 0; j < hdr->ncmds; j++) {
                if (cmd->cmd == LC_SEGMENT_64) {
                    const struct segment_command_64* seg =
                        (const struct segment_command_64*)cmd;
                    if (seg->fileoff == 0 && seg->filesize > 0) {
                        text_vmaddr = seg->vmaddr;
                        text_vmsize = seg->vmsize;
                        break;
                    }
                }
                cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
            }
            if (!text_vmaddr) continue;

            uint64_t start = text_vmaddr + slide;
            if (a >= start && a < start + text_vmsize) {
                out->rva = a - start;
                const char* base = strrchr(path, '/');
                strncpy(out->image, base ? base + 1 : path, 63);
                out->image[63] = 0;
                cache_put(sym_name, out->rva, out->image);
                return true;
            }
        }
    }

    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* path = _dyld_get_image_name(i);
        if (!is_user_image(path)) continue;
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
                out->rva = syms[k].n_value - text_vmaddr;
                const char* base = strrchr(path, '/');
                strncpy(out->image, base ? base + 1 : path, 63);
                out->image[63] = 0;
                cache_put(sym_name, out->rva, out->image);
                return true;
            }
        }
    }
    return false;
}

// ============================================================
// resolve_import_stubs — scans BOTH __stubs and __auth_stubs
// via LC_DYSYMTAB indirect symbol table, all user images.
// ============================================================
static int resolve_import_stubs(const char* sym_name, Resolved* out, int max_out) {
    int found = 0;

    for (uint32_t i = 0; i < _dyld_image_count() && found < max_out; i++) {
        const char* path = _dyld_get_image_name(i);
        if (!is_user_image(path)) continue;

        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uint64_t text_vmaddr = 0;
        struct symtab_command* symtab = nullptr;
        struct dysymtab_command* dysymtab = nullptr;
        struct segment_command_64* linkedit = nullptr;

        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* seg =
                    (const struct segment_command_64*)cmd;
                if (seg->fileoff == 0 && seg->filesize > 0)
                    text_vmaddr = seg->vmaddr;
                if (strcmp(seg->segname, "__LINKEDIT") == 0)
                    linkedit = (struct segment_command_64*)seg;
            } else if (cmd->cmd == LC_SYMTAB) {
                symtab = (struct symtab_command*)cmd;
            } else if (cmd->cmd == LC_DYSYMTAB) {
                dysymtab = (struct dysymtab_command*)cmd;
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
        if (!symtab || !dysymtab || !linkedit || !text_vmaddr) continue;

        const char* linkedit_base = (const char*)(linkedit->vmaddr + slide);
        const struct nlist_64* syms = (const struct nlist_64*)
            (linkedit_base + (symtab->symoff - linkedit->fileoff));
        const char* strs = linkedit_base + (symtab->stroff - linkedit->fileoff);
        const uint32_t* indirect = (const uint32_t*)
            (linkedit_base + (dysymtab->indirectsymoff - linkedit->fileoff));

        cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds && found < max_out; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                struct segment_command_64* seg = (struct segment_command_64*)cmd;
                struct section_64* sec = (struct section_64*)(seg + 1);

                for (uint32_t s = 0; s < seg->nsects && found < max_out; s++) {
                    const char* sname = sec[s].sectname;
                    bool is_stub = (strcmp(sname, "__stubs") == 0) ||
                                   (strcmp(sname, "__auth_stubs") == 0);
                    if (!is_stub) continue;

                    uint32_t stub_size = sec[s].reserved2;
                    if (stub_size < 8 || stub_size > 32)
                        stub_size = (strcmp(sname, "__auth_stubs") == 0) ? 16 : 12;

                    uint32_t stub_count = (uint32_t)(sec[s].size / stub_size);
                    uint32_t base_idx = sec[s].reserved1;

                    for (uint32_t idx = 0; idx < stub_count && found < max_out; idx++) {
                        uint32_t ind_idx = base_idx + idx;
                        if (ind_idx >= dysymtab->nindirectsyms) break;
                        uint32_t sym_idx = indirect[ind_idx];
                        if (sym_idx & 0xC0000000) continue;
                        if (sym_idx >= symtab->nsyms) continue;

                        const char* ename = strs + syms[sym_idx].n_un.n_strx;
                        if (strcmp(ename, sym_name) != 0) continue;

                        out[found].rva = (sec[s].addr + idx * stub_size) - text_vmaddr;
                        const char* base = strrchr(path, '/');
                        strncpy(out[found].image, base ? base + 1 : path, 63);
                        out[found].image[63] = 0;
                        found++;
                    }
                }
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
    }
    return found;
}

// ============================================================
// has_hook_data — scan all user images for __HOOK_DATA
// ============================================================
static bool has_hook_data(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* path = _dyld_get_image_name(i);
        if (!is_user_image(path)) continue;
        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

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
// Patch byte strings
// ============================================================
static const char* PATCH_ZERO   = "000080D2C0035FD6";  // movz x0,#0 ; ret
static const char* PATCH_MINUS1 = "00008092C0035FD6";  // movn x0,#0 ; ret

// ============================================================
// Target table
// ============================================================
struct Target {
    const char* name;
    const char* image;
    const char* patch;
    void*       callback;
    bool        is_import;
    uint64_t    direct_rva;
};

static const Target kTargets[] = {
    // ── AnoSDK exports (imported by ShadowTrackerExtra via BL -> stub) ──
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

    // ── Imports ────────────────────────────────────────────────────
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

    // ── Direct RVAs in anogs ───────────────────────────────────────
    { "sub_3D2B8",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x3D2B8  },
    { "sub_F11E4",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0xF11E4  },
    { "sub_222474",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x222474 },
    { "sub_22ADE4",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x22ADE4 },
    { "sub_23387C",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x23387C },
    { "sub_23F818",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x23F818 },
    { "sub_2479AC",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x2479AC },
    { "sub_AC224",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0xAC224  },
    { "sub_1576F4",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x1576F4 },
    { "sub_215D88",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x215D88 },
    { "sub_2169B0",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x2169B0 },
    { "sub_E1E44",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0xE1E44  },
    { "sub_ED22C",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0xED22C  },
    { "sub_7E360",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x7E360  },
};

static constexpr size_t kTargetCount = sizeof(kTargets) / sizeof(kTargets[0]);

// ============================================================
// install_now
// ============================================================
static void install_now(void) {
    bool patched = has_hook_data();
    HUDLog(patched ? 'O' : 'I',
           "===== start -- %s run (__HOOK_DATA=%s) =====",
           patched ? "PATCHED" : "FRESH",
           patched ? "yes" : "no");

    // ── Phase 1: resolve ──────────────────────────────────────────
    static Resolved resolved[kTargetCount * 8];
    static int      resolved_count[kTargetCount];
    memset(resolved_count, 0, sizeof(resolved_count));

    int resolved_total = 0;
    for (size_t i = 0; i < kTargetCount; i++) {
        const Target& t = kTargets[i];
        int n = 0;

        if (t.direct_rva) {
            resolved[i * 8].rva = t.direct_rva;
            strncpy(resolved[i * 8].image, t.image, 63);
            resolved[i * 8].image[63] = 0;
            n = 1;
        } else {
            // Try defined first (dlsym / symtab), then fall back to import stubs
            // — covers _AnoSDK* (BL -> stub in ShadowTrackerExtra) when anogs
            //   isn't loaded yet or is stripped.
            if (!t.is_import) {
                Resolved r;
                if (resolve_defined(t.name, &r)) {
                    resolved[i * 8] = r;
                    n = 1;
                }
            }
            if (n == 0) {
                n = resolve_import_stubs(t.name, &resolved[i * 8], 8);
            }
        }
        resolved_count[i] = n;
        resolved_total += n;
    }
    HUDLog('I', "resolve: %d slot(s) across %zu target(s)",
           resolved_total, kTargetCount);

    // ── Phase 2: install ──────────────────────────────────────────
    int hooked = 0, patched_cnt = 0, missed = 0;

    for (size_t i = 0; i < kTargetCount; i++) {
        const Target& t = kTargets[i];
        int n = resolved_count[i];

        if (n == 0) {
            HUDLog('E', "MISS  %-32s (%s)", t.name,
                   t.direct_rva ? "rva" : (t.is_import ? "import" : "defined"));
            missed++;
            continue;
        }

        for (int k = 0; k < n; k++) {
            uint64_t rva = resolved[i * 8 + k].rva & ~3ULL;
            const char* img = resolved[i * 8 + k].image;

            if (patched) {
                void* orig = HookOffset(img, rva, t.callback);
                if (orig) {
                    HUDLog('O', "HOOK  %-32s [%s] rva=0x%llx", t.name, img, rva);
                    hooked++;
                } else {
                    HUDLog('E', "FAIL  %-32s [%s] rva=0x%llx -- HookOffset nil",
                           t.name, img, rva);
                    missed++;
                }
            } else {
                NSString* res = InitOffsetForPatchHook(img, rva, t.patch);
                if (!res) {
                    HUDLog('O', "PATCH %-32s [%s] rva=0x%llx", t.name, img, rva);
                    patched_cnt++;
                } else {
                    HUDLog('E', "FAIL  %-32s [%s] rva=0x%llx -- %s",
                           t.name, img, rva, res.UTF8String);
                    missed++;
                }
            }
        }
    }

    if (!patched) {
        int flushed = FlushPatchHook();
        HUDLog('I', "flush: %d file(s) -> Documents/PATCH-NONJB/", flushed);
    }

    HUDLog('I', "===== summary: hooked=%d patched=%d missed=%d =====",
           hooked, patched_cnt, missed);

    if (!patched && patched_cnt > 0) {
        HUDLog('W', "patches installed -- RESTART REQUIRED for hooks to activate");
    }
}

// ============================================================
// Public entry — waits for app images, then installs
// ============================================================
void install_anosdk_hooks(void) {
    static bool g_started = false;
    if (g_started) return;
    g_started = true;

    if (image_loaded_by_name("ShadowTrackerExtra") || image_loaded_by_name("anogs")) {
        install_now();
        return;
    }

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        for (int i = 0; i < 200; i++) {
            if (image_loaded_by_name("ShadowTrackerExtra")) break;
            usleep(50 * 1000);
        }
        install_now();
    });
}

bool anosdk_hooks_active(void) {
    return has_hook_data();
}

void anosdk_force_restart(void) {
    HUDLog('W', "force exit");
    exit(0);
}
