// PatchNonJB.mm — minimal (only hex2bytes; everything else was dead code)
// The static inline hook framework (dobby_create_instrument_bridge,
// dobby_static_inline_hook, add_hook_section, InitOffsetForPatchHook,
// FlushPatchHook, PatchOffset, HookOffset, load_macho_data, va2rva, rva2data,
// calc_patch_hash, find_module_by_path, find_hook_block) is removed.
// ano_hook.mm no longer calls any of it — patches live memory instead.
//
// The Makefile may still link libdobby.a (unused symbols, harmless).

#include "PatchNonJB.h"
#include <cstring>
#include <cstdint>
#include <cstddef>

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

bool hex2bytes(const char* hex, unsigned char* buffer, size_t buffer_size) {
    if (!hex || !buffer) return false;
    size_t len = strlen(hex);
    if (len == 0 || (len % 2) != 0) return false;

    size_t n = len / 2;
    if (n > buffer_size) return false;

    for (size_t i = 0; i < n; i++) {
        int hi = hex_nibble(hex[i * 2]);
        int lo = hex_nibble(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) return false;
        buffer[i] = (unsigned char)((hi << 4) | lo);
    }
    return true;
}
