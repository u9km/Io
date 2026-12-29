#ifndef PATCH_NON_JB_H
#define PATCH_NON_JB_H

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stddef.h>
#include <mach/mach.h>

#ifdef __cplusplus
extern "C" {
#endif

// Strict hex decode. Returns false on any invalid input.
bool hex2bytes(const char* hex, unsigned char* buffer, size_t buffer_size);

// Make a data range writable using VM_PROT_COPY (safe for __DATA_CONST/__AUTH_CONST).
// Refuses __TEXT pages (returns KERN_PROTECTION_FAILURE).
kern_return_t patchnonjb_make_rw_data(void* addr, size_t size);

// Legacy alias for patchnonjb_make_rw_data.
kern_return_t patchnonjb_make_rwx(void* addr, size_t size);

// Restore a range to RX (read-execute).
kern_return_t patchnonjb_make_rx(void* addr, size_t size);

// Returns true if the entire range is writable.
bool patchnonjb_is_writable(void* addr, size_t size);

// Safe write: validates target is writable data (not __TEXT), then copies.
kern_return_t patchnonjb_safe_write(void* dst, const void* src, size_t n);

// Returns true if the address lies in a __TEXT segment.
bool patchnonjb_is_executable(void* addr);

#ifdef __cplusplus
}
#endif

#endif // PATCH_NON_JB_H
