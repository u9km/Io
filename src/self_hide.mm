// self_hide.mm — deep hide this dylib from dyld, dladdr, vm_region, ObjC runtime
// Layers:
//   1. scrub Mach-O LC_ID_DYLIB (on-disk-ish header)
//   2. scrub image path string (covers _dyld_get_image_name, dladdr.dli_fname,
//      _dyld_get_all_image_infos.infoArray[i].imageFilePath)
//   3. scrub ObjC class names (PassthroughWindow, AnoHookButtonTarget)
//   4. remove our entry from dyld_all_image_infos.infoArray (swap with last,
//      decrement count) — covers _dyld_image_count + _dyld_get_image_* + friends
//   5. hook dladdr: for our addresses return fake libSystem info
//   6. hook vm_region_64 / vm_region_recurse_64 / mach_vm_region_recurse:
//      skip our segments when caller walks regions
//
// DobbyHook is declared weak — if not in libdobby.a, hooks 5-6 skip silently.
// Remaining gaps:
//   - __TEXT contents (direct mmap/read)
//   - code signature (kernel-enforced)
//   - memory pages still exist (just not enumerated)
//   - dli_fbase range check if anti-cheat found the address elsewhere

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <mach/vm_page_size.h>
#import <libkern/OSCacheControl.h>
#include <dlfcn.h>
#include <string.h>
#include <stdint.h>

// Weak — links to NULL if absent
extern "C" int DobbyHook(void* address, void* replace_func, void** origin_func)
    __attribute__((weak));

// ============================================================
// State
// ============================================================
static void*  g_our_base = NULL;
static size_t g_our_size = 0;
static bool   g_hide_done = false;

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
    vm_address_t page = (vm_address_t)addr & ~((vm_address_t)PAGE_SIZE - 1);
    size_t span = (((uintptr_t)addr + size) - page + PAGE_SIZE - 1)
                  & ~(size_t)(PAGE_SIZE - 1);
    kern_return_t kr = vm_protect(mach_task_self(), page, span, false,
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
static void scrub_macho_header(void) {
    if (!g_our_base) return;
    struct mach_header_64* hdr = (struct mach_header_64*)g_our_base;
    if (hdr->magic != MH_MAGIC_64) return;
    make_writable(g_our_base, sizeof(*hdr) + hdr->sizeofcmds);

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
            }
            break;
        }
        lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
    }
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
        make_writable((void*)path, old_len + 1);
        memcpy((void*)path, fake, fake_len);
        if (fake_len < old_len)
            memset((void*)path + fake_len, 0, old_len - fake_len);
        ((char*)path)[fake_len] = '\0';
        return true;
    }
    return false;
}

// ============================================================
// 3. Scrub ObjC class names
// ============================================================
static void scrub_class_name(const char* old_name, const char* new_name) {
    Class c = objc_getClass(old_name);
    if (!c) return;
    const char* name = class_getName(c);
    if (!name) return;
    size_t old_len = strlen(name), new_len = strlen(new_name);
    if (new_len > old_len) return;
    make_writable((void*)name, old_len + 1);
    memcpy((void*)name, new_name, new_len);
    if (new_len < old_len)
        memset((void*)name + new_len, 0, old_len - new_len);
}

// ============================================================
// 4. Remove from dyld_all_image_infos.infoArray (swap with last)
//    Preserves anogs and every other image.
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

    make_writable(arr, count * sizeof(struct dai_image_info));

    if (our_idx < (int)count - 1) {
        struct dai_image_info tmp = arr[our_idx];
        arr[our_idx] = arr[count - 1];
        arr[count - 1] = tmp;
    }
    memset(&arr[count - 1], 0, sizeof(struct dai_image_info));

    make_writable(&dai->infoArrayCount, sizeof(dai->infoArrayCount));
    dai->infoArrayCount = count - 1;
    return true;
}

// ============================================================
// 5. Hook dladdr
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
// 6. Hook vm_region_64 / recurse variants — skip our segments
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

// ============================================================
// Install hooks — no-op if DobbyHook weak is unresolved
// ============================================================
static void install_detection_hooks(void) {
    if (!DobbyHook) return;

    void* a = dlsym(RTLD_DEFAULT, "dladdr");
    if (a) DobbyHook(a, (void*)my_dladdr, (void**)&orig_dladdr);

    a = dlsym(RTLD_DEFAULT, "vm_region_64");
    if (a) DobbyHook(a, (void*)my_vm_region_64, (void**)&orig_vm_region_64);

    a = dlsym(RTLD_DEFAULT, "vm_region_recurse_64");
    if (a) DobbyHook(a, (void*)my_vm_region_recurse_64, (void**)&orig_vm_region_recurse_64);

    a = dlsym(RTLD_DEFAULT, "mach_vm_region_recurse");
    if (a) DobbyHook(a, (void*)my_mach_vm_region_recurse, (void**)&orig_mach_vm_region_recurse);
}

// ============================================================
// Public
// ============================================================
extern "C" void hide_self(void) {
    if (g_hide_done) return;
    g_hide_done = true;

    find_our_base();
    if (!g_our_base) return;
    compute_our_size();

    scrub_macho_header();
    scrub_our_path();
    scrub_class_name("PassthroughWindow", "_UIInternalWindow");
    scrub_class_name("AnoHookButtonTarget", "_UIWindowButtonTarget");
    scrub_dyld_image_list();
    install_detection_hooks();
}

extern "C" bool self_hide_active(void) {
    return g_hide_done && g_our_base != NULL;
}

__attribute__((constructor))
static void self_hide_ctor(void) {
    hide_self();
}
