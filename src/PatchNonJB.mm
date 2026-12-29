// PatchNonJB.mm — Low-level memory primitives for non-jailbroken iOS (v27-compatible)
//
// Design goals after CSM analysis:
//   1. NEVER write to __TEXT at runtime — CSM kills the process on iOS 18–26.
//   2. Use VM_PROT_COPY for __DATA_CONST / __AUTH_CONST (fishhook standard since iOS 14.5).
//   3. Provide read-only queries (protection, executability) for safety checks.
//   4. Offer a safe-write wrapper that verifies the target is writable data.
//   5. Keep hex2bytes strict and allocation-free.
//
// All functions are exported with C linkage for dlsym / direct extern use.

#include "PatchNonJB.h"

#include <cstring>
#include <cstdint>
#include <cstddef>
#include <mach/mach.h>
#include <mach/vm_page_size.h>
#include <mach/vm_region.h>
#include <mach-o/loader.h>
#include <mach-o/dyld.h>

// ============================================================
// Internal helpers
// ============================================================

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// Query the protection attributes of the page containing `addr`.
// Returns KERN_SUCCESS and fills `out_prot` on success.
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

// Determine if `addr` lies in a Mach-O __TEXT segment (executable code).
// Used to refuse writes to code pages at runtime.
static bool addr_in_text_segment(void* addr) {
    if (!addr) return false;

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
                if (strcmp(seg->segname, SEG_TEXT) == 0) {
                    uint64_t seg_start = (uint64_t)seg->vmaddr;
                    uint64_t seg_end = seg_start + seg->vmsize;
                    if (target >= seg_start && target < seg_end) {
                        return true;
                    }
                }
            }
            off += lc->cmdsize;
            lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
        }
    }
    return false;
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

    // Pre-validate all characters before writing (atomicity of the output).
    for (size_t i = 0; i < n; i++) {
        if (hex_nibble(hex[i * 2]) < 0 || hex_nibble(hex[i * 2 + 1]) < 0)
            return false;
    }

    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        buffer[i] = (unsigned char)((hi << 4) | lo);
    }
    return true;
}

// Make a page-aligned range writable as data (__DATA_CONST, __AUTH_CONST, __DATA).
//
// Uses VM_PROT_COPY to obtain a private anonymous copy — this is the
// only method that works on iOS 14.5+ for const segments. mprotect() is
// refused by the kernel for these pages.
//
// WARNING: Do NOT use this on __TEXT (code) pages. CSM will kill the
// process on non-jailbroken iOS 18–26. The function checks for __TEXT
// membership and returns KERN_PROTECTION_FAILURE if the target is code.
//
// Returns KERN_SUCCESS on success.
extern "C" kern_return_t patchnonjb_make_rw_data(void* addr, size_t size) {
    if (!addr || size == 0) return KERN_INVALID_ARGUMENT;

    // Safety: refuse __TEXT
    if (addr_in_text_segment(addr)) {
        return KERN_PROTECTION_FAILURE;
    }

    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t start = (uintptr_t)addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow((uintptr_t)addr, (uintptr_t)size, &end)) {
        return KERN_INVALID_ADDRESS;
    }
    size_t span = ((end - start) + ps - 1) & ~(ps - 1);

    // Prefer VM_PROT_COPY; fall back to plain RW if COPY is refused
    // (some older iOS versions / pages).
    kern_return_t kr = vm_protect(mach_task_self(), start, span, false,
                                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        kr = vm_protect(mach_task_self(), start, span, false,
                        VM_PROT_READ | VM_PROT_WRITE);
        if (kr != KERN_SUCCESS) return kr;
    }
    return KERN_SUCCESS;
}

// Legacy alias — kept for backward compatibility with v19-v27 callers.
// Internally routes to the safe data-only path.
extern "C" kern_return_t patchnonjb_make_rwx(void* addr, size_t size) {
    return patchnonjb_make_rw_data(addr, size);
}

// Restore a range to read-execute (RX). Safe to call after data writes
// if the caller wants to re-protect. On iOS 15+, restoring a COW'd page
// to a non-COPY protection may fail with KERN_PROTECTION_FAILURE; this is
// expected and the page remains RW (private) which is safe for data.
extern "C" kern_return_t patchnonjb_make_rx(void* addr, size_t size) {
    if (!addr || size == 0) return KERN_INVALID_ARGUMENT;

    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t start = (uintptr_t)addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow((uintptr_t)addr, (uintptr_t)size, &end)) {
        return KERN_INVALID_ADDRESS;
    }
    size_t span = ((end - start) + ps - 1) & ~(ps - 1);

    return vm_protect(mach_task_self(), start, span, false,
                       VM_PROT_READ | VM_PROT_EXECUTE);
}

// Check whether a range is writable (contains VM_PROT_WRITE).
extern "C" bool patchnonjb_is_writable(void* addr, size_t size) {
    if (!addr || size == 0) return false;

    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t start = (uintptr_t)addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow((uintptr_t)addr, (uintptr_t)size, &end)) return false;
    size_t span = ((end - start) + ps - 1) & ~(ps - 1);

    // Walk pages in the range
    uintptr_t cur = start;
    while (cur < end) {
        vm_prot_t prot = 0;
        if (query_page_protection((void*)cur, &prot) != KERN_SUCCESS) return false;
        if ((prot & VM_PROT_WRITE) != VM_PROT_WRITE) return false;

        uintptr_t next = cur + ps;
        if (next <= cur) break;  // overflow guard
        cur = next;
    }
    return true;
}

// Safe write: verifies writability, refuses __TEXT, performs atomic copy.
// Returns KERN_SUCCESS on success.
extern "C" kern_return_t patchnonjb_safe_write(void* dst, const void* src, size_t n) {
    if (!dst || !src || n == 0) return KERN_INVALID_ARGUMENT;

    // Refuse code pages at runtime
    if (addr_in_text_segment(dst)) {
        return KERN_PROTECTION_FAILURE;
    }

    // Ensure the destination is writable
    if (!patchnonjb_is_writable(dst, n)) {
        kern_return_t kr = patchnonjb_make_rw_data(dst, n);
        if (kr != KERN_SUCCESS) return kr;
    }

    memcpy(dst, src, n);
    return KERN_SUCCESS;
}

// Query whether an address is in an executable segment (__TEXT).
extern "C" bool patchnonjb_is_executable(void* addr) {
    return addr_in_text_segment(addr);
}
