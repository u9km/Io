// anticheat_hooks.mm — neutralize anti-cheat classes/selectors in ShadowTrackerExtra
// Strategy:
//   * TuringShield selectors + classes exposed to ObjC -> method_setImplementation
//     with noop_zero (pure runtime; immediate; no restart).
//   * C++ classes (Unreal UClass names) -> symtab scan for mangled names
//     containing the class name; patch each via InitOffsetForPatchHook (run 1)
//     or HookOffset (run 2).
// Auto-installs via constructor; waits for ShadowTrackerExtra to load first.

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import "PatchNonJB.h"
#import "log_overlay.h"

#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <unistd.h>
#include <dispatch/dispatch.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach-o/dyld.h>

// ============================================================
// No-op IMP — safe for any void / int / BOOL / ptr return.
// ARM64: x0 = return; for void, x0 ignored by caller.
// ============================================================
static uintptr_t noop_zero(id self, SEL _cmd) { return 0; }

static bool is_essential_sel(SEL sel) {
    const char* n = sel_getName(sel);
    if (!n) return true;
    if (strncmp(n, "init", 4) == 0) return true;
    if (strcmp(n, "dealloc") == 0) return true;
    if (strcmp(n, "class") == 0) return true;
    if (strcmp(n, "self") == 0) return true;
    if (strcmp(n, ".cxx_destruct") == 0) return true;
    if (strcmp(n, ".cxx_construct") == 0) return true;
    return false;
}

// ============================================================
// ObjC — swizzle all listed selectors in one pass over classes
// ============================================================
static int swizzle_selectors_all(const char* const* names, size_t n_sel)
{
    if (n_sel > 16) n_sel = 16;

    SEL sels[16];
    for (size_t i = 0; i < n_sel; i++)
        sels[i] = sel_registerName(names[i]);

    int count = 0, class_count = 0;
    Class* classes = objc_copyClassList(&class_count);
    if (!classes) return 0;

    for (int i = 0; i < class_count; i++) {
        Class c = classes[i];
        for (size_t j = 0; j < n_sel; j++) {
            if (!sels[j]) continue;

            Method m = class_getInstanceMethod(c, sels[j]);
            if (m && method_getImplementation(m) != (IMP)noop_zero) {
                method_setImplementation(m, (IMP)noop_zero);
                count++;
            }
            Method cm = class_getClassMethod(c, sels[j]);
            if (cm && method_getImplementation(cm) != (IMP)noop_zero) {
                method_setImplementation(cm, (IMP)noop_zero);
                count++;
            }
        }
    }
    free(classes);
    return count;
}

// ============================================================
// ObjC — neutralize all methods of one class
// Returns: -1 if class not found, else count of swizzled methods
// ============================================================
static int neutralize_objc_class(const char* cls_name)
{
    Class c = objc_getClass(cls_name);
    if (!c) return -1;

    int count = 0;
    unsigned int mcount = 0;

    Method* methods = class_copyMethodList(c, &mcount);
    if (methods) {
        for (unsigned int i = 0; i < mcount; i++) {
            SEL sel = method_getName(methods[i]);
            if (is_essential_sel(sel)) continue;
            if (method_getImplementation(methods[i]) != (IMP)noop_zero) {
                method_setImplementation(methods[i], (IMP)noop_zero);
                count++;
            }
        }
        free(methods);
    }

    Class meta = object_getClass(c);
    if (meta && meta != c) {
        methods = class_copyMethodList(meta, &mcount);
        if (methods) {
            for (unsigned int i = 0; i < mcount; i++) {
                SEL sel = method_getName(methods[i]);
                if (is_essential_sel(sel)) continue;
                if (method_getImplementation(methods[i]) != (IMP)noop_zero) {
                    method_setImplementation(methods[i], (IMP)noop_zero);
                    count++;
                }
            }
            free(methods);
        }
    }
    return count;
}

// ============================================================
// Run-state detection
// ============================================================
static bool has_hook_data_any(void)
{
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* path = _dyld_get_image_name(i);
        if (!path) continue;
        if (strncmp(path, "/usr/lib/", 9) == 0) continue;
        if (strncmp(path, "/System/", 8) == 0) continue;
        const struct mach_header_64* hdr = _dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;
        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* seg =
                    (const struct segment_command_64*)cmd;
                if (strcmp(seg->segname, "__HOOK_DATA") == 0) return true;
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
    }
    return false;
}

// ============================================================
// C++ symtab scan — patch every method whose mangled name
// contains `class_or_method`.
// ============================================================
static int patch_cpp_matches(const char* name, const char* patch,
                             bool patched_run, int* out_hooks)
{
    int patched = 0, hooks = 0;

    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* path = _dyld_get_image_name(i);
        if (!path) continue;
        if (strncmp(path, "/usr/lib/", 9) == 0) continue;
        if (strncmp(path, "/System/", 8) == 0) continue;
        if (!strstr(path, "ShadowTrackerExtra")) continue;

        const struct mach_header_64* hdr = _dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uint64_t text_vmaddr = 0;
        struct symtab_command* symtab = nullptr;
        struct segment_command_64* linkedit = nullptr;

        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* seg =
                    (const struct segment_command_64*)cmd;
                if (seg->fileoff == 0 && seg->filesize > 0)
                    text_vmaddr = seg->vmaddr;
                else if (strcmp(seg->segname, "__LINKEDIT") == 0)
                    linkedit = (struct segment_command_64*)seg;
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

        const char* img_base = strrchr(path, '/');
        img_base = img_base ? img_base + 1 : path;

        for (uint32_t k = 0; k < symtab->nsyms; k++) {
            if (syms[k].n_un.n_strx == 0) continue;
            if ((syms[k].n_type & N_TYPE) != N_SECT) continue;

            const char* mangled = strs + syms[k].n_un.n_strx;
            if (!strstr(mangled, name)) continue;

            size_t mlen = strlen(mangled);
            if (mlen >= 4 &&
                (strcmp(mangled + mlen - 4, "C1Ev") == 0 ||
                 strcmp(mangled + mlen - 4, "C2Ev") == 0 ||
                 strcmp(mangled + mlen - 4, "D1Ev") == 0 ||
                 strcmp(mangled + mlen - 4, "D2Ev") == 0))
                continue;

            uint64_t rva = syms[k].n_value - text_vmaddr;
            if (rva == 0) continue;
            rva &= ~3ULL;

            if (patched_run) {
                void* orig = HookOffset(img_base, rva, (void*)noop_zero);
                if (orig) { hooks++; patched++; }
            } else {
                NSString* res = InitOffsetForPatchHook(img_base, rva, patch);
                if (!res) patched++;
            }
        }
    }

    if (out_hooks) *out_hooks = hooks;
    return patched;
}

// ============================================================
// Target lists
// ============================================================
static const char* kClasses[] = {
    "DefaultAntiCheatComponent",
    "WeaponAntiCheatComp",
    "EntityAntiCheatComponent",
    "VehicleShootAntiCheat",
    "VehicleAntiCheat",
    "WheeledVehicleAntiCheatSetup",
    "EnableSpecialAntiCheatSpeed",
    "PlayerAntiCheatManager",
    "AntiCheatManagerComp",
    "ReportAntiCheatDetailData",
    "CatchReportAntiCheatDetailData",
    "ReportAntiCheatInfo",          // class for setupByTuringShieldWrapper:
};

static const char* kSelectors[] = {
    "setupByTuringShieldWrapper:andUserID:collectingLimit:usesDebugServer:",
    "startByTuringShieldWrapper:",
    "stopByTuringShieldWrapper",
    "reportByTuringShieldWrapper",
};

static const char* kPatchBytes = "000080D2C0035FD6";   // movz x0,#0 ; ret

// ============================================================
// ac_install_now
// ============================================================
static void ac_install_now(void)
{
    bool patched_run = has_hook_data_any();
    HUDLog(patched_run ? 'O' : 'I',
           "===== anticheat start -- %s run =====",
           patched_run ? "PATCHED" : "FRESH");

    // 1) Selector swizzle (TuringShield) — immediate, runtime only
    int sel_hits = swizzle_selectors_all(kSelectors,
                                         sizeof(kSelectors) / sizeof(kSelectors[0]));
    HUDLog(sel_hits > 0 ? 'O' : 'W',
           "selectors swizzled: %d / %zu",
           sel_hits, sizeof(kSelectors) / sizeof(kSelectors[0]));

    // 2) Class neutralization — ObjC first, C++ symtab fallback
    int objc_hit = 0, objc_miss = 0;
    int patched_total = 0, hooked_total = 0;

    for (size_t i = 0; i < sizeof(kClasses) / sizeof(kClasses[0]); i++) {
        const char* name = kClasses[i];

        int n = neutralize_objc_class(name);
        if (n >= 0) {
            HUDLog('O', "OBJC  %-40s %d method(s)", name, n);
            objc_hit++;
            continue;
        }
        objc_miss++;

        int hooks = 0;
        int p = patch_cpp_matches(name, kPatchBytes, patched_run, &hooks);
        if (p > 0 || hooks > 0) {
            HUDLog('O', "CPP   %-40s patched=%d hooked=%d", name, p, hooks);
            patched_total += p;
            hooked_total += hooks;
        } else {
            HUDLog('W', "CPP   %-40s not in symtab", name);
        }
    }

    if (!patched_run && patched_total > 0) {
        int flushed = FlushPatchHook();
        HUDLog('I', "flush: %d file(s) -> Documents/PATCH-NONJB/", flushed);
        HUDLog('W', "patches installed -- RESTART REQUIRED");
    }

    HUDLog('I', "===== anticheat: objc=%d sel=%d patched=%d hooked=%d =====",
           objc_hit, sel_hits, patched_total, hooked_total);
}

// ============================================================
// Public entry — waits for ShadowTrackerExtra, then installs
// ============================================================
static bool image_loaded(const char* name)
{
    size_t nlen = strlen(name);
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* p = _dyld_get_image_name(i);
        if (!p) continue;
        const char* b = strrchr(p, '/');
        b = b ? b + 1 : p;
        if (strcmp(b, name) == 0) return true;
        if (strncmp(b, name, nlen) == 0 && strcmp(b + nlen, ".dylib") == 0) return true;
    }
    return false;
}

void install_anticheat_hooks(void)
{
    static bool g_started = false;
    if (g_started) return;
    g_started = true;

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        for (int i = 0; i < 200; i++) {
            if (image_loaded("ShadowTrackerExtra")) break;
            usleep(50 * 1000);
        }
        ac_install_now();
    });
}

__attribute__((constructor))
static void ac_ctor(void) {
    install_anticheat_hooks();
}
