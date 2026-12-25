// self_hide.mm — v4: task_info TASK_DYLD_INFO for dyld_all_image_infos
// v3 failed because dlsym("_dyld_get_all_image_infos") doesn't work on iOS.
// v4 also skips __TEXT scrubs (hdr, class names) — kernel refuses COW on
// code-signed pages. Focus on what CAN work: dyld list + path + optional
// dladdr/vm_region hooks via Dobby (if linked).

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <mach/mach_vm.h>
#import <mach/vm_page_size.h>
#import <mach/task_info.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include <pthread.h>
#include <atomic>
#include <string.h>
#include <stdint.h>

#include "log_overlay.h"

extern "C" int DobbyHook(void* address, void* replace_func, void** origin_func)
    __attribute__((weak));

static void*  g_our_base = NULL;
static size_t g_our_size = 0;
static std::atomic<bool> g_hide_done{false};
static pthread_mutex_t g_hide_lock = PTHREAD_MUTEX_INITIALIZER;

static int (*orig_dladdr)(const void*, Dl_info*) = NULL;

// ============================================================
static bool make_writable(void* addr, size_t size) {
    if (!addr || size == 0) return false;
    uintptr_t ps = (uintptr_t)vm_page_size;
    if (ps == 0) return false;
    uintptr_t page = (uintptr_t)addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow((uintptr_t)addr, (uintptr_t)size, &end)) return false;
    size_t span = ((end - page) + ps - 1) & ~(ps - 1);

    kern_return_t kr = mach_vm_protect(mach_task_self(),
                                        (mach_vm_address_t)page,
                                        (mach_vm_size_t)span,
                                        false,
                                        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr == KERN_SUCCESS) return true;
    if (mprotect((void*)page, span, PROT_READ | PROT_WRITE) == 0) return true;
    return false;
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
            const struct segment_command_64* seg = (const struct segment_command_64*)lc;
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

// Unique path — NOT libSystem.B.dylib (v3 created duplicate entry → AC detected)
static const char* kFakePath = "/usr/lib/libwebrtc.dylib";

static bool scrub_our_path(void) {
    if (!g_our_base) return false;
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        if (_dyld_get_image_header(i) != (const struct mach_header*)g_our_base)
            continue;
        const char* path = _dyld_get_image_name(i);
        if (!path) return false;
        size_t old_len = strlen(path);
        size_t fake_len = strlen(kFakePath);
        if (fake_len > old_len) return false;
        if (!make_writable((void*)path, old_len + 1)) return false;
        memcpy((void*)path, kFakePath, fake_len);
        if (fake_len < old_len)
            memset((char*)path + fake_len, 0, old_len - fake_len);
        ((char*)path)[fake_len] = '\0';
        return true;
    }
    return false;
}

// ============================================================
// dyld_all_image_infos — via task_info (v4 fix)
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
};

static struct dai_all_image_infos* get_dai_v4(void) {
    struct task_dyld_info info;
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    kern_return_t kr = task_info(mach_task_self(), TASK_DYLD_INFO,
                                  (task_info_t)&info, &count);
    if (kr == KERN_SUCCESS && info.all_image_info_addr) {
        return (struct dai_all_image_infos*)info.all_image_info_addr;
    }
    return NULL;
}

static bool scrub_dyld_image_list(void) {
    if (!g_our_base) return false;
    struct dai_all_image_infos* dai = get_dai_v4();
    if (!dai || !dai->infoArray || dai->infoArrayCount == 0) return false;

    uint32_t count = dai->infoArrayCount;
    struct dai_image_info* arr = (struct dai_image_info*)dai->infoArray;

    int our_idx = -1;
    for (uint32_t i = 0; i < count; i++) {
        if ((void*)arr[i].imageLoadAddress == g_our_base) { our_idx = (int)i; break; }
    }
    if (our_idx < 0) return false;

    if (!make_writable(arr, count * sizeof(struct dai_image_info))) return false;

    // Swap our entry with last, then decrement count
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
// dladdr hook (only if Dobby is linked)
// ============================================================
static int my_dladdr(const void* addr, Dl_info* info) {
    if (addr_in_our_range((uint64_t)addr)) {
        if (info) {
            info->dli_fname = kFakePath;
            info->dli_fbase = (void*)((uintptr_t)g_our_base & ~0xFFFULL);
            info->dli_sname = NULL;
            info->dli_saddr = NULL;
        }
        return 1;
    }
    return orig_dladdr ? orig_dladdr(addr, info) : 0;
}

static int install_dladdr_hook(void) {
    if (!DobbyHook) return 0;
    void* a = dlsym(RTLD_DEFAULT, "dladdr");
    if (!a) return 0;
    return DobbyHook(a, (void*)my_dladdr, (void**)&orig_dladdr) == 0 ? 1 : 0;
}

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

    // Order matters: scrub path first, then remove from list.
    bool r_path  = scrub_our_path();
    bool r_list  = scrub_dyld_image_list();
    int  r_hook  = install_dladdr_hook();

    g_hide_done.store(true, std::memory_order_release);
    pthread_mutex_unlock(&g_hide_lock);

    HUDLog('I', "self_hide v4: path=%d list=%d dladdr_hook=%d (TEXT scrubs skipped)",
           r_path, r_list, r_hook);
}

extern "C" bool self_hide_active(void) {
    return g_hide_done.load(std::memory_order_acquire) && g_our_base != NULL;
}

__attribute__((constructor))
static void self_hide_ctor(void) { hide_self(); }
