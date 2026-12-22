// PatchNonJB.h — static inline hook framework for non-jailbroken iOS
// Compile: PatchNonJB.mm + dobby (arm64) + ano_hook.mm + log_overlay.mm + anticheat_hooks.mm

#ifndef PATCH_NON_JB_H
#define PATCH_NON_JB_H

#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdbool.h>
#include <mach-o/loader.h>

#ifdef __cplusplus
extern "C" {
#endif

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

// Returns nil on success, error message on failure.
NSString* InitOffsetForPatchHook(const char* machoPath, uint64_t vaddr, const char* patch);

// Write all cached patched machos to Documents/PATCH-NONJB/<rel>.
// Call once after all Init calls. Returns files written.
int FlushPatchHook(void);

BOOL PatchOffset(const char* machoPath, uint64_t vaddr, const char* patch, bool isOn);
void* HookOffset(const char* machoPath, uint64_t vaddr, void* replace);

// Internals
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
