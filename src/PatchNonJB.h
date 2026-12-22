// PatchNonJB.h — minimal after zero-disk refactor
// The static inline hook framework (dobby) has been removed — ano_hook.mm
// now patches live memory directly (vm_protect + memcpy + sys_icache_invalidate).
// Only hex2bytes is retained from the old API.

#ifndef PATCH_NON_JB_H
#define PATCH_NON_JB_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// Kept for ABI compat — unused in the current runtime-patch flow.
// Safe to delete if no other module references the type.
typedef struct {
    uint64_t hook_vaddr;
    uint64_t hook_size;
    uint64_t code_vaddr;
    uint64_t code_size;
    uint64_t patched_vaddr;
    uint64_t original_vaddr;
    uint64_t instrument_vaddr;
    uint64_t patch_size;
    uint64_t patch_hash;
    void *target_replace;
    void *instrument_handler;
} StaticInlineHookBlock;

// Decode hex string → bytes. buffer_size = capacity in bytes.
// Returns false on invalid hex, odd length, or overflow.
// Matches ano_hook.mm's call: hex2bytes(patch_hex, bytes, sizeof(bytes))
bool hex2bytes(const char* hex, unsigned char* buffer, size_t buffer_size);

#ifdef __cplusplus
}
#endif

#endif
