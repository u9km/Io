// ano_hook.mm — complete non-jailbroken AnoSDK hook via PatchNonJB framework
// Uses: InitOffsetForPatchHook (file patch, run 1) + HookOffset (callback, run 2)
// Safe buffers for pointer-returning functions (fix for earlier crash)

#import <Foundation/Foundation.h>
#import "PatchNonJB.h"
#import "ano_hook.h"

#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach-o/dyld.h>

// ============================================================
// Safe return buffers — GetReportData returning NULL crashed app
// ============================================================
static uint8_t g_empty_report[4096] __attribute__((aligned(16))) = {0};
static uint8_t g_empty_sig[512]     __attribute__((aligned(16))) = {0};

// ============================================================
// Callbacks — each returns x0 for the disabled SDK function
// ============================================================
extern "C" void* cb_zero(void)   { return nullptr; }
extern "C" void* cb_error(void)  { return (void*)(intptr_t)-1; }
extern "C" void* cb_sig(void)    { return nullptr; }

// GetReportData(size_t* outSize) — set *outSize=0 if valid pointer, return safe buffer
extern "C" void* cb_report(void* outSize) {
    uintptr_t p = (uintptr_t)outSize;
    if (p > 0x100000 && p < 0x7000000000ULL) {
        *(size_t*)outSize = 0;
    }
    return g_empty_report;
}

// ============================================================
// Symbol cache — avoid repeated symtab walks
// ============================================================
struct SymEntry {
    char     name[64];
    uint64_t rva;
};
static SymEntry g_cache[64];
static int      g_cache_count = 0;

static uint64_t cached_rva(const char* name) {
    for (int i = 0; i < g_cache_count; i++)
        if (strcmp(g_cache[i].name, name) == 0)
            return g_cache[i].rva;
    return 0;
}

static void cache_rva(const char* name, uint64_t rva) {
    if (g_cache_count >= 64) return;
    strncpy(g_cache[g_cache_count].name, name, 63);
    g_cache[g_cache_count].name[63] = 0;
    g_cache[g_cache_count].rva = rva;
    g_cache_count++;
}

// ============================================================
// Symbol lookup — returns RVA (0-relative to __TEXT.vmaddr)
// ============================================================
static uint64_t lookup_symbol_rva(const char* sym_name) {
    uint64_t cached = cached_rva(sym_name);
    if (cached) return cached;

    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* img = _dyld_get_image_name(i);
        if (!img || !strstr(img, "ShadowTrackerExtra")) continue;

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
// Patch byte strings
// ============================================================
// movz x0, #0 ; ret    → x0 = 0     (success / NULL / void)
// movn x0, #0 ; ret    → x0 = -1    (error / failure code)
static const char* PATCH_ZERO   = "000080D2C0035FD6";
static const char* PATCH_MINUS1 = "00008092C0035FD6";

// ============================================================
// Target table
// ============================================================
struct Target {
    const char* name;
    const char* patch;    // NULL = hook mode (callback); else patch mode
    void*       callback;
};

static const Target kTargets[] = {
    // ── Pointer-returning: hook mode only, safe buffer via callback ──
    { "_AnoSDKGetReportData",          NULL,         (void*)&cb_report },
    { "_AnoSDKGetReportData2",         NULL,         (void*)&cb_report },
    { "_AnoSDKGetReportData3",         NULL,         (void*)&cb_report },
    { "_AnoSDKGetReportData4",         NULL,         (void*)&cb_report },
    { "_AnoSDKOnRecvSignature",        NULL,         (void*)&cb_sig },

    // ── Void / int-returning: patch mode (movz x0,#0; ret) ──
    { "_AnoSDKDelReportData",          PATCH_ZERO,   (void*)&cb_zero },
    { "_AnoSDKDelReportData3",         PATCH_ZERO,   (void*)&cb_zero },
    { "_AnoSDKDelReportData4",         PATCH_ZERO,   (void*)&cb_zero },
    { "_AnoSDKSetUserInfo",            PATCH_ZERO,   (void*)&cb_zero },
    { "_AnoSDKSetUserInfoWithLicense", PATCH_ZERO,   (void*)&cb_zero },
    { "_AnoSDKOnPause",                PATCH_ZERO,   (void*)&cb_zero },
    { "_AnoSDKOnResume",               PATCH_ZERO,   (void*)&cb_zero },
    { "_AnoSDKRegistInfoListener",     PATCH_ZERO,   (void*)&cb_zero },
    { "_AnoSDKFree",                   PATCH_ZERO,   (void*)&cb_zero },
    { "_AnoSDKInit",                   PATCH_ZERO,   (void*)&cb_zero },
    { "_AnoSDKInitEx",                 PATCH_ZERO,   (void*)&cb_zero },
    { "_AnoSDKOnRecvData",             PATCH_ZERO,   (void*)&cb_sig },

    // ── Ioctl: return -1 (error so caller skips output buffers) ──
    { "_AnoSDKIoctl",                  PATCH_MINUS1, (void*)&cb_error },
    { "_AnoSDKIoctlOld",               PATCH_MINUS1, (void*)&cb_error },
};

static constexpr size_t kTargetCount = sizeof(kTargets) / sizeof(kTargets[0]);

// ============================================================
// Two-run detection
// ============================================================
static bool has_hook_data(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* img = _dyld_get_image_name(i);
        if (!img || !strstr(img, "ShadowTrackerExtra")) continue;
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
    NSLog(@"[AnoHook] %s run (__HOOK_DATA=%s)",
          patched ? "PATCHED" : "FRESH",
          patched ? "yes" : "no");

    int hooked = 0, patched_cnt = 0, missed = 0;

    for (size_t i = 0; i < kTargetCount; i++) {
        const Target& t = kTargets[i];
        uint64_t rva = lookup_symbol_rva(t.name);
        if (!rva) {
            NSLog(@"[AnoHook] miss %s", t.name);
            missed++;
            continue;
        }
        rva &= ~3ULL;

        // Fast path on patched run: HookOffset succeeds immediately
        if (patched) {
            void* orig = HookOffset("ShadowTrackerExtra", rva, t.callback);
            if (orig) {
                NSLog(@"[AnoHook] hooked %s rva=0x%llx", t.name, rva);
                hooked++;
                continue;
            }
            NSLog(@"[AnoHook] HookOffset fail %s rva=0x%llx", t.name, rva);
            missed++;
            continue;
        }

        // Fresh run: patch file on disk
        NSString* res = InitOffsetForPatchHook("ShadowTrackerExtra", rva, t.patch);
        NSLog(@"[AnoHook] patch %s rva=0x%llx -> %s",
              t.name, rva, res ? res.UTF8String : "(nil)");
        patched_cnt++;
    }

    NSLog(@"[AnoHook] summary: hooked=%d patched=%d missed=%d",
          hooked, patched_cnt, missed);

    if (patched_cnt > 0 && hooked == 0) {
        NSLog(@"[AnoHook] patches installed — RESTART REQUIRED for hooks to activate");
    }
}

bool anosdk_hooks_active(void) {
    return has_hook_data();
}

void anosdk_force_restart(void) {
    NSLog(@"[AnoHook] force exit");
    exit(0);
}
