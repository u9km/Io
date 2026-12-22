// PatchNonJB.h — static inline hook framework for non-jailbroken iOS
// Compile: PatchNonJB.mm + dobby (arm64) + ano_hook.mm + log_overlay.mm together

#ifndef PATCH_NON_JB_H
#define PATCH_NON_JB_H

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdbool.h>
#include <mach-o/loader.h>

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================
// Static inline hook block — lives in the injected __HOOK_DATA segment.
// One instance per hooked function. Written on disk in run 1 by
// InitOffsetForPatchHook, read back at runtime in run 2 by HookOffset.
// ============================================================
typedef struct {
    uint64_t hook_vaddr;         // original function RVA
    uint64_t hook_size;          // bytes consumed by the trampoline
    uint64_t code_vaddr;         // RVA of the injected code chunk
    uint64_t code_size;          // bytes used by the injected code

    uint64_t patched_vaddr;      // RVA of the patched branch target
    uint64_t original_vaddr;     // RVA of the trampoline that calls the original
    uint64_t instrument_vaddr;   // RVA of the instrument bridge (callback mode)

    uint64_t patch_size;         // inline byte patch size (0 = hook-only)
    uint64_t patch_hash;         // hash of original bytes for verification

    void *target_replace;        // runtime callback pointer
    void *instrument_handler;    // reserved
} StaticInlineHookBlock;

// ============================================================
// Public API
// ============================================================

// Patch a function on disk. Caches the modified Mach-O in memory;
// call FlushPatchHook() once at the end of the install loop to write.
//
// Returns nil on success, or a human-readable error message on failure.
//
//   machoPath  — basename (e.g. "ShadowTrackerExtra", "anogs"),
//                framework-relative ("Frameworks/anogs.dylib"),
//                or an absolute path
//   vaddr      — RVA of the function (must be 4-byte aligned)
//   patch      — hex string, e.g. "000080D2C0035FD6" (movz x0,#0; ret).
//                NULL or "" = hook-only (callback mode, no inline bytes)
NSString* InitOffsetForPatchHook(const char* machoPath, uint64_t vaddr, const char* patch);

// Write every cached, patched Mach-O to Documents/PATCH-NONJB/<rel path>.
// Call once after all Init calls. Returns the number of files written.
int FlushPatchHook(void);

// Runtime toggle for an already-installed inline patch (run 2+).
// patch_hash must match. Returns YES on success.
BOOL PatchOffset(const char* machoPath, uint64_t vaddr, const char* patch, bool isOn);

// Bind a callback to an already-patched hook block (run 2+).
// Returns the original trampoline pointer, or NULL if not found.
void* HookOffset(const char* machoPath, uint64_t vaddr, void* replace);

// ============================================================
// Internals — not for external use.
// ============================================================
uint64_t va2rva(struct mach_header_64* header, uint64_t va);
void*    rva2data(struct mach_header_64* header, uint64_t rva);
NSMutableData* load_macho_data(NSString* path);
NSMutableData* add_hook_section(NSMutableData* macho);
bool     hex2bytes(const char* bytes, unsigned char* buffer);
uint64_t calc_patch_hash(uint64_t vaddr, const char* patch);
void*    find_module_by_path(const char* machoPath);
StaticInlineHookBlock* find_hook_block(void* base, uint64_t vaddr);

#ifdef __cplusplus
}
#endif

#endif
