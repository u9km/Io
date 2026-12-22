// PatchNonJB.h — static inline hook framework for non-jailbroken iOS
// Matches the implementation you pasted (InitOffsetForPatchHook et al.)
// Compile: PatchNonJB.mm + dobbylib (arm64) + ano_hook.mm together

#ifndef PATCH_NON_JB_H
#define PATCH_NON_JB_H

#import <Foundation/Foundation.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

// ============================================================
// Static inline hook block — lives in the injected __HOOK_DATA segment.
// One instance per hooked function. The framework writes this struct into
// the binary's __HOOK_DATA section on disk (InitOffsetForPatchHook) and
// reads it back at runtime (HookOffset).
// ============================================================
typedef struct {
    uint64_t hook_vaddr;         // original function RVA
    uint64_t hook_size;          // bytes consumed by the trampoline
    uint64_t code_vaddr;         // RVA of the injected code chunk
    uint64_t code_size;          // bytes used by the injected code

    uint64_t patched_vaddr;      // RVA of the "patched" branch target (patch mode)
    uint64_t original_vaddr;     // RVA of the trampoline that calls the original
    uint64_t instrument_vaddr;   // RVA of the instrument bridge (callback mode)

    uint64_t patch_size;         // inline byte patch size (0 = hook mode only)
    uint64_t patch_hash;         // hash of the original bytes for verification

    void *target_replace;        // runtime pointer: callback to invoke
    void *instrument_handler;    // unused, reserved
} StaticInlineHookBlock;

// ============================================================
// Public API
// ============================================================

// Patch a function on disk. Returns a human-readable status string
// (NSSENCRYPT'd message). Run this on first launch, then the app must be
// restarted so the modified binary is loaded.
//
//   machoPath  — name of the dylib/binary under .app/, e.g. "ShadowTrackerExtra"
//   vaddr      — RVA of the function (0-relative to __TEXT.vmaddr), must be 4-byte aligned
//   patch      — optional hex string (e.g. "000080D2C0035FD6" = movz x0,#0; ret)
//                NULL or "" = hook mode only (no inline bytes; relies on target_replace)
//
// On success the patched binary is saved under Documents/PATCH-NONJB/<machoPath>.
NSString* InitOffsetForPatchHook(const char* machoPath, uint64_t vaddr, const char* patch);

// Toggle an already-installed patch at runtime (after relaunch on patched binary).
// patch_hash must match the one passed to InitOffsetForPatchHook.
BOOL PatchOffset(const char* machoPath, uint64_t vaddr, const char* patch, bool isOn);

// Set the callback for a hooked function. Returns the original function
// pointer (useful if you want to call through) or NULL if the block isn't found.
//
//   vaddr   — RVA of the function (0-relative to __TEXT.vmaddr)
//   replace — callback address to invoke when the function is called
void* HookOffset(const char* machoPath, uint64_t vaddr, void* replace);

// ============================================================
// Internals (exposed because PatchNonJB.mm splits across TUs; only used
// by the framework itself — don't call from your own code)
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
