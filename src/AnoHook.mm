// AnoHook.mm — iOS arm64 non-jailbroken inline patch for AnoSDK functions
// Called via direct BL from ShadowTrackerExtra (main binary)
// Technique: replace function prologue with "movz x0, #0 ; ret"
// Uses VM_PROT_COPY on __TEXT to bypass CS enforcement (works on sideloaded/platform binaries)
// Build: clang -target arm64-apple-ios14.0 -dynamiclib -framework Foundation

#import <Foundation/Foundation.h>
#include <mach-o/dyld.h>
#include <mach-o/nlist.h>
#include <mach-o/loader.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <libkern/OSCacheControl.h>
#include <dlfcn.h>
#include <cstring>
#include <cstdint>

// ARM64 instruction encodings
static constexpr uint32_t kInsnMovzX0Zero = 0xD2800000u; // movz x0, #0
static constexpr uint32_t kInsnRet         = 0xD65F03C0u; // ret

// arm64e PAC lives in bits 47-63; low 48 bits are the real address.
#define STRIP_PAC(p) ((void*)((uintptr_t)(p) & 0x0000FFFFFFFFFFFFULL))

static const char* const kTargetSymbols[] = {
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
static constexpr size_t kTargetCount = sizeof(kTargetSymbols) / sizeof(kTargetSymbols[0]);

// ============================================================
// Verify the page is actually executable before patching
// ============================================================
static bool is_executable_page(void* addr) {
    vm_address_t info_addr = (vm_address_t)addr;
    vm_size_t info_size = 0;
    vm_region_basic_info_data_64_t info;
    mach_msg_type_number_t info_count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object = MACH_PORT_NULL;

    kern_return_t kr = vm_region_64(
        mach_task_self(), &info_addr, &info_size, VM_REGION_BASIC_INFO_64,
        (vm_region_info_t)&info, &info_count, &object);

    if (object != MACH_PORT_NULL)
        mach_port_deallocate(mach_task_self(), object);

    return kr == KERN_SUCCESS && (info.protection & VM_PROT_EXECUTE) != 0;
}

// ============================================================
// Inline patch: replace prologue with "movz x0, #0 ; ret"
// ============================================================
static bool patch_function(void* fn, const char* name) {
    if (!fn) return false;

    void* clean = STRIP_PAC(fn);
    uint32_t* p = (uint32_t*)clean;

    // Idempotency
    if (p[0] == kInsnMovzX0Zero && p[1] == kInsnRet) {
        NSLog(@"[AnoHook] %s already patched @ %p", name, clean);
        return true;
    }

    if (!is_executable_page(clean)) {
        NSLog(@"[AnoHook] %s not in executable memory — skip", name);
        return false;
    }

    vm_address_t page = (vm_address_t)clean & ~((vm_address_t)vm_page_size - 1);
    vm_size_t psize = vm_page_size;

    // Step 1: COW the page to RW (bypasses CS check on the copy)
    kern_return_t kr = vm_protect(mach_task_self(), page, psize, false,
        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        NSLog(@"[AnoHook] vm_protect RW+COPY failed for %s: kr=%d", name, kr);
        return false;
    }

    // Step 2: suspend other threads during the write window
    thread_act_array_t threads = nullptr;
    mach_msg_type_number_t tc = 0;
    bool suspended = false;
    if (task_threads(mach_task_self(), &threads, &tc) == KERN_SUCCESS) {
        thread_t self_thread = mach_thread_self();
        for (mach_msg_type_number_t i = 0; i < tc; i++) {
            if (threads[i] != self_thread) thread_suspend(threads[i]);
        }
        mach_port_deallocate(mach_task_self(), self_thread);
        suspended = true;
    }

    // Step 3: write patch + flush icache
    p[0] = kInsnMovzX0Zero;
    p[1] = kInsnRet;
    sys_icache_invalidate(clean, 8);

    // Step 4: resume
    if (suspended) {
        thread_t self_thread = mach_thread_self();
        for (mach_msg_type_number_t i = 0; i < tc; i++) {
            if (threads[i] != self_thread) thread_resume(threads[i]);
            mach_port_deallocate(mach_task_self(), threads[i]);
        }
        mach_port_deallocate(mach_task_self(), self_thread);
        vm_deallocate(mach_task_self(), (vm_address_t)threads, tc * sizeof(thread_t));
    }

    // Step 5: re-protect RX
    kr = vm_protect(mach_task_self(), page, psize, false,
        VM_PROT_READ | VM_PROT_EXECUTE);
    if (kr != KERN_SUCCESS) {
        // Try again with COPY flag — some kernels need it even on anon pages
        kr = vm_protect(mach_task_self(), page, psize, false,
            VM_PROT_READ | VM_PROT_EXECUTE | VM_PROT_COPY);
        if (kr != KERN_SUCCESS) {
            NSLog(@"[AnoHook] vm_protect RX failed for %s: kr=%d "
                  "(page left RW — function may fault on next call)", name, kr);
            return false;
        }
    }

    // Verify
    if (p[0] != kInsnMovzX0Zero || p[1] != kInsnRet) {
        NSLog(@"[AnoHook] post-write verify failed for %s", name);
        return false;
    }

    NSLog(@"[AnoHook] patched %s @ %p", name, clean);
    return true;
}

// ============================================================
// Symbol resolution: dlsym fast path, then Mach-O symtab walk
// ============================================================
static void* resolve_symbol(const struct mach_header_64* hdr, intptr_t slide, const char* name) {
    void* sym = dlsym(RTLD_DEFAULT, name);
    if (sym) return sym;

    struct symtab_command* symtab = nullptr;
    struct segment_command_64* linkedit = nullptr;
    const struct load_command* cmd = (const struct load_command*)(hdr + 1);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        if (cmd->cmd == LC_SYMTAB) {
            symtab = (struct symtab_command*)cmd;
        } else if (cmd->cmd == LC_SEGMENT_64) {
            struct segment_command_64* seg = (struct segment_command_64*)cmd;
            if (strcmp(seg->segname, "__LINKEDIT") == 0) linkedit = seg;
        }
        cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
    }
    if (!symtab || !linkedit) return nullptr;

    const char* linkedit_base = (const char*)((uintptr_t)slide + linkedit->vmaddr);
    const struct nlist_64* syms = (const struct nlist_64*)(linkedit_base + symtab->symoff);
    const char* strs = linkedit_base + symtab->stroff;

    for (uint32_t i = 0; i < symtab->nsyms; i++) {
        if (syms[i].n_un.n_strx == 0) continue;
        const char* sname = strs + syms[i].n_un.n_strx;
        if (strcmp(sname, name) != 0) continue;
        uint8_t type = syms[i].n_type & N_TYPE;
        if (type != N_SECT) continue;
        return (void*)((uintptr_t)slide + syms[i].n_value);
    }
    return nullptr;
}

// ============================================================
// Find main binary and patch all targets
// ============================================================
static void hook_all(void) {
    const struct mach_header_64* main_hdr = nullptr;
    intptr_t main_slide = 0;

    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        const char* name = _dyld_get_image_name(i);
        if (name && strstr(name, "ShadowTrackerExtra")) {
            main_hdr = (const struct mach_header_64*)_dyld_get_image_header(i);
            main_slide = _dyld_get_image_vmaddr_slide(i);
            NSLog(@"[AnoHook] main binary: %s slide=%p", name, (void*)main_slide);
            break;
        }
    }
    if (!main_hdr) {
        // index 0 is typically the main executable
        main_hdr = (const struct mach_header_64*)_dyld_get_image_header(0);
        main_slide = _dyld_get_image_vmaddr_slide(0);
        NSLog(@"[AnoHook] fallback to image[0], slide=%p", (void*)main_slide);
    }
    if (!main_hdr) {
        NSLog(@"[AnoHook] no main binary found");
        return;
    }

    int ok = 0, fail = 0;
    for (size_t i = 0; i < kTargetCount; i++) {
        void* fn = resolve_symbol(main_hdr, main_slide, kTargetSymbols[i]);
        if (!fn) {
            NSLog(@"[AnoHook] not found: %s", kTargetSymbols[i]);
            fail++;
            continue;
        }
        if (patch_function(fn, kTargetSymbols[i])) ok++;
        else fail++;
    }
    NSLog(@"[AnoHook] done: %d patched, %d failed", ok, fail);
}

__attribute__((constructor))
static void anohook_init(void) {
    @autoreleasepool {
        NSLog(@"[AnoHook] init");
        hook_all();
    }
}
