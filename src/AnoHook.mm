// AnoHook.mm — iOS arm64 non-jailbroken inline hook for AnoSDK functions
// Technique: COW page patching via vm_protect(VM_PROT_COPY) — works without jailbreak
// Every hooked function becomes: movz x0, #0 ; ret   (returns 0 / NULL)
// Build: clang -target arm64-apple-ios14.0 -dynamiclib -framework Foundation

#import <Foundation/Foundation.h>
#include <mach/mach.h>
#include <mach/task.h>
#include <mach/thread_act.h>
#include <mach/vm_map.h>
#include <mach-o/dyld.h>
#include <dlfcn.h>
#include <cstdint>
#include <cstring>
#include <unistd.h>

// ARM64e PAC lives in bits 47-63; user-space addresses fit in low 48.
// Masking the low 48 bits is a no-op on arm64 and strips PAC on arm64e.
#define STRIP_PAC(p) ((void*)((uintptr_t)(p) & 0x0000FFFFFFFFFFFFULL))

// ARM64 instruction encodings (verified)
//   movz x0, #0  = 0xD2800000   bytes LE: 00 00 80 D2
//   ret          = 0xD65F03C0   bytes LE: C0 03 5F D6
static constexpr uint32_t kInsnMovzX0Zero = 0xD2800000u;
static constexpr uint32_t kInsnRet         = 0xD65F03C0u;

// ============================================================
// COW page protection — non-jailbroken safe
// VM_PROT_COPY makes the page anonymous, removing code-signing checks
// ============================================================
static bool make_page_rwx_cow(void* addr, size_t size) {
    vm_address_t page = (vm_address_t)addr & ~((vm_address_t)vm_page_size - 1);
    vm_size_t ps = (((vm_address_t)addr + size) - page);
    ps = (ps + vm_page_size - 1) & ~((vm_address_t)vm_page_size - 1);
    return vm_protect(mach_task_self(), page, ps, false,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) == KERN_SUCCESS;
}

static bool restore_page_rx(void* addr, size_t size) {
    vm_address_t page = (vm_address_t)addr & ~((vm_address_t)vm_page_size - 1);
    vm_size_t ps = (((vm_address_t)addr + size) - page);
    ps = (ps + vm_page_size - 1) & ~((vm_address_t)vm_page_size - 1);
    return vm_protect(mach_task_self(), page, ps, false,
        VM_PROT_READ | VM_PROT_EXECUTE) == KERN_SUCCESS;
}

// ============================================================
// Thread suspension — atomic patch across all threads
// ============================================================
static bool suspend_others(thread_act_array_t* out_threads, mach_msg_type_number_t* out_count) {
    if (task_threads(mach_task_self(), out_threads, out_count) != KERN_SUCCESS)
        return false;
    thread_t self = mach_thread_self();
    for (mach_msg_type_number_t i = 0; i < *out_count; i++) {
        if ((*out_threads)[i] != self)
            thread_suspend((*out_threads)[i]);
    }
    mach_port_deallocate(mach_task_self(), self);
    return true;
}

static void resume_all(thread_act_array_t threads, mach_msg_type_number_t count) {
    thread_t self = mach_thread_self();
    for (mach_msg_type_number_t i = 0; i < count; i++) {
        if (threads[i] != self)
            thread_resume(threads[i]);
    }
    mach_port_deallocate(mach_task_self(), self);
    for (mach_msg_type_number_t i = 0; i < count; i++)
        mach_port_deallocate(mach_task_self(), threads[i]);
    vm_deallocate(mach_task_self(), (vm_address_t)threads, count * sizeof(thread_t));
}

// ============================================================
// Patch a function to: movz x0, #0 ; ret
// Idempotent — safe to call repeatedly
// ============================================================
static bool patch_ret_zero(void* fn) {
    if (!fn) return false;
    void* clean = STRIP_PAC(fn);
    uint32_t* p = (uint32_t*)clean;

    // Already patched?
    if (p[0] == kInsnMovzX0Zero && p[1] == kInsnRet) return true;

    uint32_t patch[2] = { kInsnMovzX0Zero, kInsnRet };

    if (!make_page_rwx_cow(clean, sizeof(patch))) return false;

    thread_act_array_t threads = nullptr;
    mach_msg_type_number_t tc = 0;
    bool suspended = suspend_others(&threads, &tc);

    memcpy(p, patch, sizeof(patch));
    __builtin___clear_cache((char*)clean, (char*)clean + sizeof(patch));

    if (suspended) resume_all(threads, tc);

    restore_page_rx(clean, sizeof(patch));
    return true;
}

// ============================================================
// Symbol lookup — RTLD_DEFAULT first, then all loaded frameworks
// ============================================================
static void* find_symbol(const char* name) {
    void* sym = dlsym(RTLD_DEFAULT, name);
    if (sym) return sym;

    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char* img = _dyld_get_image_name(i);
        if (!img) continue;
        if (!strstr(img, ".framework/") && !strstr(img, ".dylib")) continue;
        void* h = dlopen(img, RTLD_LAZY | RTLD_NOLOAD);
        if (h) {
            sym = dlsym(h, name);
            if (sym) return sym;
        }
    }
    return nullptr;
}

// ============================================================
// Hook table — all AnoSDK entry points
// ============================================================
static const char* const kHooks[] = {
    "_AnoSDKGetReportData",
    "_AnoSDKGetReportData2",
    "_AnoSDKGetReportData3",
    "_AnoSDKGetReportData4",
    "_AnoSDKDelReportData",
    "_AnoSDKDelReportData3",
    "_AnoSDKDelReportData4",
    "_AnoSDKSetUserInfo",
    "_AnoSDKSetUserInfoWithLicense",
    "_AnoSDKOnPause",
    "_AnoSDKOnResume",
    "_AnoSDKOnRecvSignature",
    "_AnoSDKRegistInfoListener",
    "_AnoSDKFree",
    "_AnoSDKInit",
    "_AnoSDKInitEx",
    "_AnoSDKIoctl",
    "_AnoSDKIoctlOld",
    "_AnoSDKOnRecvData",
};

static int g_hooked = 0;
static int g_missed = 0;

static void try_hook_all(void) {
    for (const char* name : kHooks) {
        void* sym = find_symbol(name);
        if (!sym) {
            g_missed++;
            continue;
        }
        if (patch_ret_zero(sym)) {
            g_hooked++;
            NSLog(@"[AnoHook] hooked %s @ %p", name, sym);
        } else {
            g_missed++;
            NSLog(@"[AnoHook] FAILED %s @ %p", name, sym);
        }
    }
    NSLog(@"[AnoHook] done: %d hooked, %d missed", g_hooked, g_missed);
}

static void try_hook_silent(void) {
    for (const char* name : kHooks) {
        void* sym = find_symbol(name);
        if (sym) patch_ret_zero(sym);
    }
}

// ============================================================
// Entry points
// ============================================================
__attribute__((constructor))
static void anohook_init(void) {
    @autoreleasepool {
        NSLog(@"[AnoHook] ctor — installing hooks");
        try_hook_all();
    }
}

static void on_image_added(const struct mach_header* mh, intptr_t slide) {
    (void)mh; (void)slide;
    // Fires for every loaded image; patch_ret_zero is idempotent
    try_hook_silent();
}

__attribute__((constructor))
static void anohook_register_dyld(void) {
    _dyld_register_func_for_add_image(&on_image_added);
}
