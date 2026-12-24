// self_hide.mm — deep hide dylib from dyld, dladdr, vm_region, ObjC runtime
// Updated for compatibility with v15 ano_hook.mm:
//   - Uses vm_page_size (variable) instead of PAGE_SIZE macro
//   - std::atomic<bool> state + mutex (matches ano_hook.mm threading model)
//   - Fixed ObjC class names (PassthroughWindow, AnoHookControls, AnoLogEntry)
//   - HUDLog report of what worked
//   - Optional CrashDiag breadcrumb (guarded by __has_include)

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <mach/vm_page_size.h>
#include <dlfcn.h>
#include <pthread.h>
#include <atomic>
#include <string.h>
#include <stdint.h>

#include "log_overlay.h"

#if __has_include("crash_diagnostics.h")
#include "crash_diagnostics.h"
#define SH_HAS_DIAG 1
#else
#define SH_HAS_DIAG 0
#endif

extern "C" int DobbyHook(void* address, void* replace_func, void** origin_func)
    __attribute__((weak));

// ============================================================
// State
// ============================================================
static void*  g_our_base = NULL;
static size_t g_our_size = 0;
static std::atomic<bool>    g_hide_done{false};
static pthread_mutex_t      g_hide_lock = PTHREAD_MUTEX_INITIALIZER;

static int (*orig_dladdr)(const void*, Dl_info*) = NULL;
static kern_return_t (*orig_vm_region_64)(
    vm_map_t, vm_address_t*, vm_size_t*, vm_region_flavor_t,
    vm_region_info_t, mach_msg_type_number_t*, mach_port_t*) = NULL;
static kern_return_t (*orig_vm_region_recurse_64)(
    vm_map_t, vm_address_t*, vm_size_t*, uint32_t*,
    vm_region_recurse_info_t, mach_msg_type_number_t*) = NULL;
static kern_return_t (*orig_mach_vm_region_recurse)(
    vm_map_t, mach_vm_address_t*, mach_vm_size_t*, uint32_t*,
    vm_region_recurse_info_t, mach_msg_type_number_t*) = NULL;

// ============================================================
// Helpers
// ============================================================
static bool make_writable(void* addr, size_t size) {
    if (!addr || size == 0) return false;
    uintptr_t ps = (uintptr_t)vm_page_size;
    if (ps == 0) return false;
    uintptr_t page = (uintptr_t)addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow((uintptr_t)addr, (uintptr_t)size, &end)) return false;
    size_t span = (end - page + ps - 1) & ~(ps - 1);

    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)page, span, false,
                                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    return kr == KERN_SUCCESS;
}

static bool addr_in_our_range(uint64_t addr) {
    return g_our_base && addr >= (uint64_t)g_our_base &&
           addr < (uint64_t)g_our_base + g_our_size;
}

static void find_our_base(void) {
    Dl_info info;
    if (dladdr((void*)&find_our_base, &info) && info.dli_fbase)
        g_our_base = info.dli_fbase;
}

static void compute_our_size(void) {
    if (!g_our_base) return;
    struct mach_header_64* hdr = (struct mach_header_64*)g_our_base;
    if (hdr->magic != MH_MAGIC_64) return;

    uint64_t min_addr = UINT64_MAX, max_addr = 0;
    const struct load_command* lc = (const struct load_command*)(hdr + 1);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64* seg =
                (const struct segment_command_64*)lc;
            if (seg->vmsize) {
                uint64_t s = seg->vmaddr, e = s + seg->vmsize;
                if (s < min_addr) min_addr = s;
                if (e > max_addr) max_addr = e;
            }
        }
        lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
    }
    if (min_addr < max_addr) g_our_size = (size_t)(max_addr - min_addr);
}

// ============================================================
// 1. Scrub LC_ID_DYLIB
// ============================================================
static bool scrub_macho_header(void) {
    if (!g_our_base) return false;
    struct mach_header_64* hdr = (struct mach_header_64*)g_our_base;
    if (hdr->magic != MH_MAGIC_64) return false;
    if (!make_writable(g_our_base, sizeof(*hdr) + hdr->sizeofcmds)) return false;

    const struct load_command* lc = (const struct load_command*)(hdr + 1);
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        if (lc->cmd == LC_ID_DYLIB) {
            struct dylib_command* dl = (struct dylib_command*)lc;
            char* name = (char*)dl + dl->dylib.name.offset;
            size_t max_len = dl->cmdsize - dl->dylib.name.offset;
            const char* fake = "/usr/lib/libSystem.B.dylib";
            size_t fake_len = strlen(fake);
            if (fake_len < max_len) {
                memset(name, 0, max_len);
                memcpy(name, fake, fake_len);
                return true;
            }
            return false;
        }
        lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
    }
    return false;
}

// ============================================================
// 2. Scrub image path string
// ============================================================
static bool scrub_our_path(void) {
    if (!g_our_base) return false;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        if (_dyld_get_image_header(i) != (const struct mach_header*)g_our_base)
            continue;
        const char* path = _dyld_get_image_name(i);
        if (!path) return false;
        size_t old_len = strlen(path);
        const char* fake = "/usr/lib/libSystem.B.dylib";
        size_t fake_len = strlen(fake);
        if (fake_len > old_len) {
            fake = "/usr/lib/dyld";
            fake_len = strlen(fake);
        }
        if (fake_len > old_len) return false;
        if (!make_writable((void*)path, old_len + 1)) return false;
        memcpy((void*)path, fake, fake_len);
        if (fake_len < old_len)
            memset((char*)path + fake_len, 0, old_len - fake_len);
        ((char*)path)[fake_len] = '\0';
        return true;
    }
    return false;
}

// ============================================================
// 3. Scrub ObjC class names
// ============================================================
static bool scrub_class_name(const char* old_name, const char* new_name) {
    Class c = objc_getClass(old_name);
    if (!c) return false;
    const char* name = class_getName(c);
    if (!name) return false;
    size_t old_len = strlen(name), new_len = strlen(new_name);
    if (new_len > old_len) return false;
    if (!make_writable((void*)name, old_len + 1)) return false;
    memcpy((void*)name, new_name, new_len);
    if (new_len < old_len)
        memset((char*)name + new_len, 0, old_len - new_len);
    return true;
}

// ============================================================
// 4. Remove from dyld_all_image_infos.infoArray
// ============================================================
struct dai_image_info {
    const struct mach_header* imageLoadAddress;
    const char* imageFilePath;
    uintptr_t imageFileModDate;
};

struct dai_all_image_infos {
    uint32_t version;
    uint32_t infoArrayCount;
    const struct dai_image_info* infoArray;
    // remaining fields unused; we only touch the first three
};

static struct dai_all_image_infos* get_dai(void) {
    typedef const void* (*fn_t)(void);
    fn_t fn = (fn_t)dlsym(RTLD_DEFAULT, "_dyld_get_all_image_infos");
    if (fn) {
        const void* p = fn();
        if (p) return (struct dai_all_image_infos*)p;
    }
    return (struct dai_all_image_infos*)dlsym(RTLD_DEFAULT, "dyld_all_image_infos");
}

static bool scrub_dyld_image_list(void) {
    if (!g_our_base) return false;
    struct dai_all_image_infos* dai = get_dai();
    if (!dai || !dai->infoArray || dai->infoArrayCount == 0) return false;

    uint32_t count = dai->infoArrayCount;
    struct dai_image_info* arr = (struct dai_image_info*)dai->infoArray;

    int our_idx = -1;
    for (uint32_t i = 0; i < count; i++) {
        if ((void*)arr[i].imageLoadAddress == g_our_base) { our_idx = (int)i; break; }
    }
    if (our_idx < 0) return false;

    if (!make_writable(arr, count * sizeof(struct dai_image_info))) return false;

    if (our_idx < (int)count - 1) {
        struct dai_image_info tmp = arr[our_idx];
        arr[our_idx] = arr[count - 1];
        arr[count - 1] = tmp;
    }
    memset(&arr[count - 1], 0, sizeof(struct dai_image_info));

    if (!make_writable(&dai->infoArrayCount, sizeof(dai->infoArrayCount))) return false;
    dai->infoArrayCount = count - 1;
    return true;
}

// ============================================================
// 5. dladdr hook (if DobbyHook available)
// ============================================================
static int my_dladdr(const void* addr, Dl_info* info) {
    if (addr_in_our_range((uint64_t)addr)) {
        if (info) {
            info->dli_fname = "/usr/lib/libSystem.B.dylib";
            info->dli_fbase = (void*)((uintptr_t)addr & ~0xFFFULL);
            info->dli_sname = "_malloc";
            info->dli_saddr = (void*)(uintptr_t)addr;
        }
        return 1;
    }
    return orig_dladdr ? orig_dladdr(addr, info) : 0;
}

// ============================================================
// 6. vm_region hooks (if DobbyHook available)
// ============================================================
static kern_return_t my_vm_region_64(
    vm_map_t task, vm_address_t* addr, vm_size_t* size,
    vm_region_flavor_t flavor, vm_region_info_t info,
    mach_msg_type_number_t* cnt, mach_port_t* obj) {
    kern_return_t kr = orig_vm_region_64(task, addr, size, flavor, info, cnt, obj);
    if (kr != KERN_SUCCESS) return kr;
    uint64_t s = (uint64_t)*addr, e = s + (uint64_t)*size;
    if (g_our_base && s < (uint64_t)g_our_base + g_our_size &&
        e > (uint64_t)g_our_base) {
        *addr = (vm_address_t)((uint64_t)g_our_base + g_our_size);
        return my_vm_region_64(task, addr, size, flavor, info, cnt, obj);
    }
    return kr;
}

static kern_return_t my_vm_region_recurse_64(
    vm_map_t task, vm_address_t* addr, vm_size_t* size, uint32_t* depth,
    vm_region_recurse_info_t info, mach_msg_type_number_t* cnt) {
    kern_return_t kr = orig_vm_region_recurse_64(task, addr, size, depth, info, cnt);
    if (kr != KERN_SUCCESS) return kr;
    uint64_t s = (uint64_t)*addr, e = s + (uint64_t)*size;
    if (g_our_base && s < (uint64_t)g_our_base + g_our_size &&
        e > (uint64_t)g_our_base) {
        *addr = (vm_address_t)((uint64_t)g_our_base + g_our_size);
        *depth = 0;
        return my_vm_region_recurse_64(task, addr, size, depth, info, cnt);
    }
    return kr;
}

static kern_return_t my_mach_vm_region_recurse(
    vm_map_t task, mach_vm_address_t* addr, mach_vm_size_t* size, uint32_t* depth,
    vm_region_recurse_info_t info, mach_msg_type_number_t* cnt) {
    kern_return_t kr = orig_mach_vm_region_recurse(task, addr, size, depth, info, cnt);
    if (kr != KERN_SUCCESS) return kr;
    uint64_t s = (uint64_t)*addr, e = s + (uint64_t)*size;
    if (g_our_base && s < (uint64_t)g_our_base + g_our_size &&
        e > (uint64_t)g_our_base) {
        *addr = (mach_vm_address_t)((uint64_t)g_our_base + g_our_size);
        *depth = 0;
        return my_mach_vm_region_recurse(task, addr, size, depth, info, cnt);
    }
    return kr;
}

static int install_detection_hooks(void) {
    if (!DobbyHook) return 0;
    int installed = 0;
    void* a;

    a = dlsym(RTLD_DEFAULT, "dladdr");
    if (a && DobbyHook(a, (void*)my_dladdr, (void**)&orig_dladdr) == 0)
        installed++;

    a = dlsym(RTLD_DEFAULT, "vm_region_64");
    if (a && DobbyHook(a, (void*)my_vm_region_64, (void**)&orig_vm_region_64) == 0)
        installed++;

    a = dlsym(RTLD_DEFAULT, "vm_region_recurse_64");
    if (a && DobbyHook(a, (void*)my_vm_region_recurse_64, (void**)&orig_vm_region_recurse_64) == 0)
        installed++;

    a = dlsym(RTLD_DEFAULT, "mach_vm_region_recurse");
    if (a && DobbyHook(a, (void*)my_mach_vm_region_recurse, (void**)&orig_mach_vm_region_recurse) == 0)
        installed++;

    return installed;
}

// ============================================================
// Public
// ============================================================
extern "C" void hide_self(void) {
    if (g_hide_done.load(std::memory_order_acquire)) return;
    pthread_mutex_lock(&g_hide_lock);
    if (g_hide_done.load(std::memory_order_relaxed)) {
        pthread_mutex_unlock(&g_hide_lock);
        return;
    }

    find_our_base();
    if (!g_our_base) {
        pthread_mutex_unlock(&g_hide_lock);
        HUDLog('W', "self_hide: base not found");
        return;
    }
    compute_our_size();

    bool r_hdr   = scrub_macho_header();
    bool r_path  = scrub_our_path();
    bool r_win   = scrub_class_name("PassthroughWindow", "_UIInternalWindow");
    bool r_ctl   = scrub_class_name("AnoHookControls", "_UIInternalCtrl");
    bool r_entry = scrub_class_name("AnoLogEntry", "_UIInternalLogEntry");
    bool r_list  = scrub_dyld_image_list();
    int  n_hooks = install_detection_hooks();

    g_hide_done.store(true, std::memory_order_release);
    pthread_mutex_unlock(&g_hide_lock);

    HUDLog('I', "self_hide: hdr=%d path=%d win=%d ctl=%d entry=%d list=%d hooks=%d",
           r_hdr, r_path, r_win, r_ctl, r_entry, r_list, n_hooks);

#if SH_HAS_DIAG
    CrashDiag_RecordBreadcrumb(1, "INF", "self_hide",
        "hide_self finished; see HUDLog for per-layer status");
#endif
}

extern "C" bool self_hide_active(void) {
    return g_hide_done.load(std::memory_order_acquire) && g_our_base != NULL;
}

__attribute__((constructor))
static void self_hide_ctor(void) {
    hide_self();
}
