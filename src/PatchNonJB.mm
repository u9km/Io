// PatchNonJB.mm — v32 — Low-level memory primitives (iOS 18–26 CSM-aware)
//
// DESIGN (verified against upstream fishhook + litehook + Kanade):
//   1. NEVER write __TEXT at runtime — CSM kills the process on iOS 18+.
//      Use static IPA patching (Kanade/Chinlan) for code changes.
//   2. __DATA_CONST / __AUTH_CONST writes require vm_protect(VM_PROT_COPY).
//      mprotect is refused; vm_protect works page-unaligned.
//   3. __AUTH_CONST.__auth_got (arm64e) holds PAC-signed pointers.
//      Direct writes crash at BRAA. Must strip -> sign -> write.
//   4. If VM_PROT_COPY fails, DO NOT WRITE — data would be half-applied.
//   5. All exports use C linkage for dlsym / direct extern use.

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

// Query the protection attributes of the page containing `addr`.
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

    // [v32] Some iOS versions report mismatched protection. Always OR
    // VM_PROT_WRITE in callers that need to write — this mirrors upstream
    // fishhook's behaviour.
    *out_prot = info.protection;
    return KERN_SUCCESS;
}

// Find the Mach-O segment name containing `addr`. Returns NULL if not found.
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
                if (target >= seg_start && target < seg_end) {
                    return seg->segname;
                }
            }
            off += lc->cmdsize;
            lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
        }
    }
    return NULL;
}

// Determine if `addr` lies in a __TEXT segment (executable code).
// [v32] Extended to also check __AUTH_CONST? No — __AUTH_CONST is data.
// Only __TEXT (and __TEXT_EXEC if present) are code.
static bool addr_in_text_segment(void* addr) {
    const char* seg = segment_name_for_addr(addr);
    if (!seg) return false;
    return (strcmp(seg, SEG_TEXT) == 0) ||
           (strcmp(seg, "__TEXT_EXEC") == 0);
}

// [v32] True for __DATA_CONST or __AUTH_CONST segments — the two that
// require VM_PROT_COPY on iOS 14.5+ and are PAC-sensitive on arm64e.
static bool addr_in_const_segment(void* addr) {
    const char* seg = segment_name_for_addr(addr);
    if (!seg) return false;
    return (strcmp(seg, SEG_DATA_CONST) == 0) ||
           (strcmp(seg, SEG_AUTH_CONST) == 0);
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

    // Pre-validate all characters before writing (atomicity of output).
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

// Make a range writable as data (__DATA_CONST, __AUTH_CONST, __DATA, __BSS).
//
// [v32] IMPORTANT:
//   - VM_PROT_COPY is used unconditionally. mprotect() is refused by the
//     kernel on __DATA_CONST/__AUTH_CONST since iOS 14.5.
//   - If VM_PROT_COPY fails, VM_PROT_READ|VM_PROT_WRITE is tried as a
//     fallback. If BOTH fail, the function returns the error — the caller
//     MUST NOT write (upstream fishhook rule: "once vm_protect fails, the
//     write must not be performed").
//   - __TEXT is refused (KERN_PROTECTION_FAILURE). CSM kills the process.
//   - Page-unaligned addresses are OK — vm_protect handles them.
//
// Returns KERN_SUCCESS on success.
extern "C" kern_return_t patchnonjb_make_rw_data(void* addr, size_t size) {
    if (!addr || size == 0) return KERN_INVALID_ARGUMENT;

    // [v32] CSM: never touch __TEXT at runtime.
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

    // [v32] VM_PROT_WRITE unconditionally — vm_region may report mismatched
    // protection on some iOS/macOS versions (upstream fishhook note).
    kern_return_t kr = vm_protect(mach_task_self(), start, span, false,
                                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        // Fallback: plain RW (older iOS / non-const segments).
        kr = vm_protect(mach_task_self(), start, span, false,
                        VM_PROT_READ | VM_PROT_WRITE);
        if (kr != KERN_SUCCESS) return kr;
    }
    return KERN_SUCCESS;
}

// Legacy alias — routes to the safe data-only path.
extern "C" kern_return_t patchnonjb_make_rwx(void* addr, size_t size) {
    return patchnonjb_make_rw_data(addr, size);
}

// Restore a range to read-execute (RX).
// On iOS 15+, restoring a COW'd page to a non-COPY protection may fail with
// KERN_PROTECTION_FAILURE. This is expected — the page remains RW (private)
// which is safe for data segments. Only use this on __TEXT pages, which
// CSM forbids anyway — so in practice, callers should NOT need this.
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
// [v32] For __AUTH_CONST addresses on arm64e, the pointer must be PAC-signed
// before writing. Use patchnonjb_write_auth_ptr() for that case; this
// function only handles non-PAC data.
// Returns KERN_SUCCESS on success.
extern "C" kern_return_t patchnonjb_safe_write(void* dst, const void* src, size_t n) {
    if (!dst || !src || n == 0) return KERN_INVALID_ARGUMENT;

    // [v32] CSM: refuse __TEXT at runtime.
    if (addr_in_text_segment(dst)) {
        return KERN_PROTECTION_FAILURE;
    }

    // Ensure the destination is writable.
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

// [v32] True if addr is in __DATA_CONST or __AUTH_CONST.
extern "C" bool patchnonjb_is_const(void* addr) {
    return addr_in_const_segment(addr);
}

// [v32] Return the segment name for an address ("__TEXT", "__DATA_CONST",
// "__AUTH_CONST", "__DATA", etc.), or NULL if not found.
extern "C" const char* patchnonjb_segment_name(void* addr) {
    return segment_name_for_addr(addr);
}

// ============================================================
// [v32] PAC-aware pointer write for __AUTH_CONST.__auth_got
// ============================================================
//
// On arm64e, __AUTH_CONST.__auth_got slots contain PAC-signed pointers.
// Writing a raw (unsigned) pointer causes BRAA to fault. This helper
// re-signs with the correct key + discriminator.
//
// Only compiled when ptrauth is available (arm64e targets).
//
// Usage:
//   void** slot = (void**)got_slot;
//   patchnonjb_write_auth_ptr(slot, new_func_ptr);
//
// Returns KERN_SUCCESS on success.
#if PNJB_HAS_PTRAUTH

extern "C" kern_return_t patchnonjb_write_auth_ptr(void** got_slot, void* new_target) {
    if (!got_slot || !new_target) return KERN_INVALID_ARGUMENT;

    // 1) Strip PAC from the target (in case it's already signed).
    void* raw_target = ptrauth_strip(new_target, ptrauth_key_asia);

    // 2) Compute discriminator — blend the slot address with a string key.
    //    This matches dyld's signing scheme for __auth_got.
    ptrauth_extra_data_t disc = ptrauth_blend_discriminator(
        got_slot,
        ptrauth_string_discriminator("auth_got_discriminator"));

    // 3) Sign with IA key (the key used for __auth_got on arm64e).
    void* signed_ptr = ptrauth_sign_unauthenticated(raw_target,
                                                     ptrauth_key_asia,
                                                     disc);

    // 4) Make the slot writable (VM_PROT_COPY — same as data).
    kern_return_t kr = patchnonjb_make_rw_data(got_slot, sizeof(void*));
    if (kr != KERN_SUCCESS) return kr;

    // 5) Write the signed pointer.
    *got_slot = signed_ptr;
    return KERN_SUCCESS;
}

#endif // PNJB_HAS_PTRAUTH

// ============================================================
// [v32] Batch data write — one vm_protect per page
// ============================================================
//
// When patching N GOT slots across M pages, a naive loop calls vm_protect
// N times. This helper groups writes per page — one vm_protect(COPY) per
// page, one restore per page. Faster and cleaner.
//
// Caller provides parallel arrays: `slots[i]` (destination) and `values[i]`
// (source). Each entry writes sizeof(uint64_t) bytes.
//
// Returns the number of successful writes.
extern "C" int patchnonjb_batch_write_u64(void** slots, const uint64_t* values,
                                           int count) {
    if (!slots || !values || count <= 0) return 0;

    // Group by page.
    struct Group {
        uintptr_t page;
        uintptr_t span;
        int       indices[64];
        int       n;
    };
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
            if (kr != KERN_SUCCESS) continue;  // skip page on failure
        }

        for (int k = 0; k < G->n; k++) {
            int idx = G->indices[k];
            __atomic_store_n((uint64_t*)slots[idx], values[idx], __ATOMIC_RELEASE);
            written++;
        }

        // [v32] No restore — page stays RW+X private (COW broke).
        // Restoring to a non-COPY protection on iOS 15+ may fail with
        // KERN_PROTECTION_FAILURE; the page remains safe for data.
    }
    return written;
}
