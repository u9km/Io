// PatchNonJB.mm — v33 — Low-level memory primitives (iOS 18–26 CSM-aware)
// [v33] __auth_got signing fixed:
//   - Key is IA (ptrauth_key_asia) — what `braa` authenticates with.
//   - Discriminator MUST be ptrauth_blend_discriminator(slot, diversity),
//     never ptrauth_string_discriminator("...").
//   - diversity is a 16-bit value from LC_DYLD_CHAINED_FIXUPS; 0 is the
//     common default and matches most __auth_got slots.

#include "PatchNonJB.h"

#include <cstring>
#include <cstdint>
#include <cstddef>
#include <mach/mach.h>
#include <mach/vm_page_size.h>
#include <mach/vm_region.h>
#include <mach-o/loader.h>
#include <mach-o/dyld.h>

#if defined(__has_feature)
#if __has_feature(ptrauth_calls)
#include <ptrauth.h>
#define PNJB_HAS_PTRAUTH 1
#endif
#endif
#ifndef PNJB_HAS_PTRAUTH
#define PNJB_HAS_PTRAUTH 0
#endif

#ifndef SEG_DATA_CONST
#define SEG_DATA_CONST "__DATA_CONST"
#endif
#ifndef SEG_AUTH_CONST
#define SEG_AUTH_CONST "__AUTH_CONST"
#endif

// ============================================================
// Internal helpers
// ============================================================
static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static kern_return_t query_page_protection(void* addr, vm_prot_t* out_prot) {
    if (!addr || !out_prot) return KERN_INVALID_ARGUMENT;
    vm_address_t raddr = (vm_address_t)addr;
    vm_size_t rsize = 0;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    vm_region_basic_info_data_64_t info;
    mach_port_t obj = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &raddr, &rsize,
                                     VM_REGION_BASIC_INFO_64,
                                     (vm_region_info_t)&info, &count, &obj);
    if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
    if (kr != KERN_SUCCESS || rsize == 0) return KERN_FAILURE;
    *out_prot = info.protection;
    return KERN_SUCCESS;
}

static const char* segment_name_for_addr(void* addr) {
    if (!addr) return NULL;
    uintptr_t target = (uintptr_t)addr;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;
        const struct load_command* lc = (const struct load_command*)(hdr + 1);
        uint64_t off = sizeof(struct mach_header_64);
        uint64_t end = off + hdr->sizeofcmds;
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (off + sizeof(*lc) > end) break;
            if (lc->cmdsize < sizeof(*lc) || off + lc->cmdsize > end) break;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* seg =
                    (const struct segment_command_64*)lc;
                uint64_t seg_start = (uint64_t)seg->vmaddr;
                uint64_t seg_end = seg_start + seg->vmsize;
                if (target >= seg_start && target < seg_end) return seg->segname;
            }
            off += lc->cmdsize;
            lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
        }
    }
    return NULL;
}

static bool addr_in_text_segment(void* addr) {
    const char* seg = segment_name_for_addr(addr);
    if (!seg) return false;
    return (strcmp(seg, SEG_TEXT) == 0) || (strcmp(seg, "__TEXT_EXEC") == 0);
}

static bool addr_in_const_segment(void* addr) {
    const char* seg = segment_name_for_addr(addr);
    if (!seg) return false;
    return (strcmp(seg, SEG_DATA_CONST) == 0) || (strcmp(seg, SEG_AUTH_CONST) == 0);
}

// ============================================================
// Public API
// ============================================================
extern "C" bool hex2bytes(const char* hex, unsigned char* buffer, size_t buffer_size) {
    if (!hex || !buffer) return false;
    size_t len = strlen(hex);
    if (len == 0 || (len % 2) != 0) return false;
    size_t n = len / 2;
    if (n > buffer_size) return false;
    for (size_t i = 0; i < n; i++) {
        if (hex_nibble(hex[i * 2]) < 0 || hex_nibble(hex[i * 2 + 1]) < 0) return false;
    }
    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        buffer[i] = (unsigned char)((hi << 4) | lo);
    }
    return true;
}

extern "C" kern_return_t patchnonjb_make_rw_data(void* addr, size_t size) {
    if (!addr || size == 0) return KERN_INVALID_ARGUMENT;
    if (addr_in_text_segment(addr)) return KERN_PROTECTION_FAILURE;

    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t start = (uintptr_t)addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow((uintptr_t)addr, (uintptr_t)size, &end))
        return KERN_INVALID_ADDRESS;
    size_t span = ((end - start) + ps - 1) & ~(ps - 1);

    kern_return_t kr = vm_protect(mach_task_self(), start, span, false,
                                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        kr = vm_protect(mach_task_self(), start, span, false,
                        VM_PROT_READ | VM_PROT_WRITE);
        if (kr != KERN_SUCCESS) return kr;
    }
    return KERN_SUCCESS;
}

extern "C" kern_return_t patchnonjb_make_rwx(void* addr, size_t size) {
    return patchnonjb_make_rw_data(addr, size);
}

extern "C" kern_return_t patchnonjb_make_rx(void* addr, size_t size) {
    if (!addr || size == 0) return KERN_INVALID_ARGUMENT;
    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t start = (uintptr_t)addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow((uintptr_t)addr, (uintptr_t)size, &end))
        return KERN_INVALID_ADDRESS;
    size_t span = ((end - start) + ps - 1) & ~(ps - 1);
    return vm_protect(mach_task_self(), start, span, false,
                       VM_PROT_READ | VM_PROT_EXECUTE);
}

extern "C" bool patchnonjb_is_writable(void* addr, size_t size) {
    if (!addr || size == 0) return false;
    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t start = (uintptr_t)addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow((uintptr_t)addr, (uintptr_t)size, &end)) return false;
    uintptr_t cur = start;
    while (cur < end) {
        vm_prot_t prot = 0;
        if (query_page_protection((void*)cur, &prot) != KERN_SUCCESS) return false;
        if ((prot & VM_PROT_WRITE) != VM_PROT_WRITE) return false;
        uintptr_t next = cur + ps;
        if (next <= cur) break;
        cur = next;
    }
    return true;
}

extern "C" kern_return_t patchnonjb_safe_write(void* dst, const void* src, size_t n) {
    if (!dst || !src || n == 0) return KERN_INVALID_ARGUMENT;
    if (addr_in_text_segment(dst)) return KERN_PROTECTION_FAILURE;
    if (!patchnonjb_is_writable(dst, n)) {
        kern_return_t kr = patchnonjb_make_rw_data(dst, n);
        if (kr != KERN_SUCCESS) return kr;
    }
    memcpy(dst, src, n);
    return KERN_SUCCESS;
}

extern "C" bool patchnonjb_is_executable(void* addr) {
    return addr_in_text_segment(addr);
}

extern "C" bool patchnonjb_is_const(void* addr) {
    return addr_in_const_segment(addr);
}

extern "C" const char* patchnonjb_segment_name(void* addr) {
    return segment_name_for_addr(addr);
}

// ============================================================
// [v33] PAC-aware pointer write for __AUTH_CONST.__auth_got
// ============================================================
// Schema that matches `braa x16, x17` on arm64e:
//   key        = IA (ptrauth_key_asia)
//   addrDiv    = true
//   diversity  = 16-bit value from LC_DYLD_CHAINED_FIXUPS (usually 0)
// The braa stub authenticates with blend(x17 = GOT slot address, 0),
// so we sign with blend(slot, diversity).
#if PNJB_HAS_PTRAUTH

extern "C" kern_return_t patchnonjb_write_auth_ptr(void** got_slot,
                                                    void* new_target,
                                                    uint16_t diversity) {
    if (!got_slot || !new_target) return KERN_INVALID_ARGUMENT;

    // 1) Strip any existing signature from the target.
    void* raw_target = ptrauth_strip(new_target, ptrauth_key_asia);

    // 2) Address-diversified discriminator — what `braa` uses.
    ptrauth_extra_data_t disc = ptrauth_blend_discriminator(got_slot, diversity);

    // 3) Sign with IA (A-key for Instruction).
    void* signed_ptr = ptrauth_sign_unauthenticated(raw_target,
                                                     ptrauth_key_asia,
                                                     disc);

    // 4) Verify the signature before writing.
    void* strip_check = ptrauth_strip(signed_ptr, ptrauth_key_asia);
    void* auth_check  = ptrauth_auth_function(signed_ptr, ptrauth_key_asia, disc);
    if (strip_check != auth_check) {
        return KERN_FAILURE;
    }

    // 5) Open write window + store.
    kern_return_t kr = patchnonjb_make_rw_data(got_slot, sizeof(void*));
    if (kr != KERN_SUCCESS) return kr;

    __atomic_store_n((uint64_t*)got_slot, (uint64_t)(uintptr_t)signed_ptr,
                     __ATOMIC_RELEASE);
    return KERN_SUCCESS;
}

// Convenience overload — diversity defaults to 0.
extern "C" kern_return_t patchnonjb_write_auth_ptr(void** got_slot,
                                                    void* new_target) {
    return patchnonjb_write_auth_ptr(got_slot, new_target, 0);
}

#endif // PNJB_HAS_PTRAUTH

// ============================================================
// Batch data write — one vm_protect per page
// ============================================================
extern "C" int patchnonjb_batch_write_u64(void** slots, const uint64_t* values,
                                           int count) {
    if (!slots || !values || count <= 0) return 0;

    struct Group { uintptr_t page, span; int indices[64]; int n; };
    struct Group groups[64];
    int n_groups = 0;
    uintptr_t ps = (uintptr_t)vm_page_size;

    for (int i = 0; i < count; i++) {
        uintptr_t addr = (uintptr_t)slots[i];
        uintptr_t page = addr & ~(ps - 1);
        int gi = -1;
        for (int g = 0; g < n_groups; g++) {
            if (groups[g].page == page) { gi = g; break; }
        }
        if (gi < 0 && n_groups < 64) {
            gi = n_groups++;
            groups[gi].page = page;
            groups[gi].span = ps;
            groups[gi].n = 0;
        }
        if (gi < 0 || groups[gi].n >= 64) continue;
        groups[gi].indices[groups[gi].n++] = i;
    }

    int written = 0;
    for (int g = 0; g < n_groups; g++) {
        struct Group* G = &groups[g];
        if (G->n == 0) continue;
        kern_return_t kr = vm_protect(mach_task_self(), G->page, G->span, false,
                                       VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
        if (kr != KERN_SUCCESS) {
            kr = vm_protect(mach_task_self(), G->page, G->span, false,
                            VM_PROT_READ | VM_PROT_WRITE);
            if (kr != KERN_SUCCESS) continue;
        }
        for (int k = 0; k < G->n; k++) {
            int idx = G->indices[k];
            __atomic_store_n((uint64_t*)slots[idx], values[idx], __ATOMIC_RELEASE);
            written++;
        }
    }
    return written;
}
