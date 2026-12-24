// PatchNonJB.mm — memory utilities for the AnoHook dylib (v27-compatible)
//
// Exports two extern "C" utilities:
//   - hex2bytes()           — hex string → byte buffer (strict, no partial writes)
//   - patchnonjb_make_rwx() — mprotect a page-aligned range as RWX + COW
//
// Resolution: both are exported with C linkage so they can be looked up
// via dlsym(RTLD_DEFAULT, "hex2bytes") or a direct extern declaration
// from any translation unit in the dylib.
//
// Current status vs ano_hook.mm v27:
//   ano_hook.mm does its own vm_protect(R|W|COPY) inline in patch_got(),
//   install_page_batch(), and scan_st_callsites(). It also has its own
//   static hex2bytes_sized(). Neither of the exports below is called by
//   v27 — they are provided for API stability and for any future module
//   that wants the same primitives without duplicating the code.
//
// The earlier pnjb_resolve() indirection was removed in v19 when ano_hook
// started doing vm_protect inline. The exports remain for backward
// compatibility with any external tools that dlsym them.

#include "PatchNonJB.h"
#include <cstring>
#include <cstdint>
#include <cstddef>
#include <mach/mach.h>
#include <mach/vm_page_size.h>

// Strict single-char hex nibble decode. Returns -1 for invalid input.
static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

// hex2bytes — hex string → byte buffer.
//
// Returns false on:
//   - null hex or buffer argument
//   - empty hex string
//   - odd-length hex string
//   - any invalid hex character (validated BEFORE write, so a bad char
//     never leaves the destination buffer half-filled)
//   - destination buffer too small
//
// On success, writes exactly `strlen(hex) / 2` bytes and returns true.
extern "C" bool hex2bytes(const char* hex, unsigned char* buffer, size_t buffer_size) {
    if (!hex || !buffer) return false;
    size_t len = strlen(hex);
    if (len == 0 || (len % 2) != 0) return false;

    size_t n = len / 2;
    if (n > buffer_size) return false;

    // Pre-validate all chars so we don't half-write the destination on error.
    for (size_t i = 0; i < n; i++) {
        if (hex_nibble(hex[i*2]) < 0 || hex_nibble(hex[i*2+1]) < 0) return false;
    }

    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble(hex[i*2]);
        int lo = hex_nibble(hex[i*2+1]);
        buffer[i] = (unsigned char)((hi << 4) | lo);
    }
    return true;
}

// patchnonjb_make_rwx — mark a page-aligned range as RWX with COW.
//
// VM_PROT_COPY forces the kernel to allocate a private anonymous copy of
// the target pages. This is the standard technique on non-jailbroken iOS
// to make __TEXT pages writable without violating code signing — the
// copy is no longer backed by the signed image, so the kernel permits
// RWX on it.
//
// Page alignment: start = addr & ~(vm_page_size - 1); span covers the
// full range from `start` through `addr + size`, rounded up to the next
// page boundary.
//
// Returns:
//   KERN_SUCCESS             — success
//   KERN_INVALID_ARGUMENT    — addr == nullptr or size == 0
//   KERN_INVALID_ADDRESS     — (addr + size) integer overflow
//   (other)                  — propagated from vm_protect
//
// Callers typically follow this with raw memory writes and then re-protect
// via vm_protect(..., orig_prot). Note: on iOS 15+, restoring to a
// non-COPY protection after the COW break may return KERN_PROTECTION_FAILURE
// (kr=3). ano_hook.mm v27 works around this by skipping the restore — the
// page stays RW+X (private) which is safe because the copy is anonymous.
extern "C" kern_return_t patchnonjb_make_rwx(void* addr, size_t size) {
    if (!addr || size == 0) return KERN_INVALID_ARGUMENT;

    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t start = (uintptr_t)addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow((uintptr_t)addr, (uintptr_t)size, &end)) {
        return KERN_INVALID_ADDRESS;
    }
    size_t span = ((end - start) + ps - 1) & ~(ps - 1);

    return vm_protect(mach_task_self(), start, span, false,
                       VM_PROT_READ | VM_PROT_WRITE |
                       VM_PROT_EXECUTE | VM_PROT_COPY);
}
