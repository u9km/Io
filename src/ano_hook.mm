// ano_hook.mm — complete AnoSDK hook via PatchNonJB framework
// Persistent monitor:
//   - initial pass: resolve + patch/hook everything available
//   - dyld image-added hook + 500ms poll: retries pending targets until
//     all resolve (e.g. _AnoSDK*3/4, InitEx etc. appear when anogs loads
//     later in the session)
//   - slots are tracked per target so already-installed hooks are not repeated
//   - new slots discovered when an image loads later (anogs stubs/exports)
//     are installed on the fly
// Run 1: patch disk + FlushPatchHook. Run 2: HookOffset on loaded images.

#import <Foundation/Foundation.h>
#import "PatchNonJB.h"
#import "ano_hook.h"
#import "log_overlay.h"

#include <cstring>
#include <cstdint>
#include <cstdlib>
#include <dlfcn.h>
#include <unistd.h>
#include <dispatch/dispatch.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach-o/dyld.h>

// ============================================================
// Safe return buffers
// ============================================================
static uint8_t g_empty_report[4096] __attribute__((aligned(16))) = {0};
static uint8_t g_empty_sig[512]     __attribute__((aligned(16))) = {0};

// ============================================================
// Callbacks
// ============================================================
extern "C" void* cb_zero(void)   { return nullptr; }
extern "C" void* cb_error(void)  { return (void*)(intptr_t)-1; }
extern "C" void* cb_sig(void)    { return nullptr; }

extern "C" void* cb_report(void* outSize) {
    uintptr_t p = (uintptr_t)outSize;
    if (p > 0x100000 && p < 0x7000000000ULL) {
        *(size_t*)outSize = 0;
    }
    return g_empty_report;
}

extern "C" int cb_vm_read(uint32_t target_task, uintptr_t address, size_t size,
                          uintptr_t* data_out, uint32_t* data_cnt) {
    if (size == 0 || size > 65536) return 5;
    void* buf = calloc(1, size);
    if (!buf) return 5;
    if (data_out) *data_out = (uintptr_t)buf;
    if (data_cnt) *data_cnt = (uint32_t)size;
    return 0;
}

extern "C" int cb_vm_read_overwrite(uint32_t target_task, uintptr_t address, size_t size,
                                     uintptr_t buffer, uintptr_t* out_size) {
    if (size == 0 || size > 65536) return 5;
    if (buffer) memset((void*)buffer, 0, size);
    if (out_size) *out_size = size;
    return 0;
}

// ============================================================
// Resolved slot + cache
// ============================================================
struct Resolved {
    uint64_t rva;
    char     image[64];
};

struct CacheEntry {
    char     name[64];
    Resolved res;
};

static CacheEntry g_cache[160];
static int        g_cache_n = 0;

static bool cache_get(const char* name, Resolved* out) {
    for (int i = 0; i < g_cache_n; i++) {
        if (strcmp(g_cache[i].name, name) == 0) {
            *out = g_cache[i].res;
            return true;
        }
    }
    return false;
}

static void cache_put(const char* name, uint64_t rva, const char* image) {
    if (g_cache_n >= 160) return;
    strncpy(g_cache[g_cache_n].name, name, 63);
    g_cache[g_cache_n].name[63] = 0;
    g_cache[g_cache_n].res.rva = rva;
    strncpy(g_cache[g_cache_n].res.image, image, 63);
    g_cache[g_cache_n].res.image[63] = 0;
    g_cache_n++;
}

static int add_slot(Resolved* arr, int* n, int max_n,
                    uint64_t rva, const char* image) {
    for (int i = 0; i < *n; i++) {
        if (arr[i].rva == rva && strcmp(arr[i].image, image) == 0)
            return 0;
    }
    if (*n >= max_n) return 0;
    arr[*n].rva = rva;
    strncpy(arr[*n].image, image, 63);
    arr[*n].image[63] = 0;
    (*n)++;
    return 1;
}

// ============================================================
// Image helpers
// ============================================================
static bool is_user_image(const char* path) {
    if (!path) return false;
    if (strncmp(path, "/usr/lib/", 9) == 0) return false;
    if (strncmp(path, "/System/", 8) == 0) return false;
    return true;
}

static bool image_loaded_by_name(const char* name) {
    size_t nlen = strlen(name);
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* p = _dyld_get_image_name(i);
        if (!p) continue;
        const char* b = strrchr(p, '/');
        b = b ? b + 1 : p;
        if (strcmp(b, name) == 0) return true;
        if (strncmp(b, name, nlen) == 0 &&
            strcmp(b + nlen, ".dylib") == 0) return true;
    }
    return false;
}

// address_to_image — address in user image → (rva, image basename)
static bool address_to_image(uint64_t a, Resolved* out) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* path = _dyld_get_image_name(i);
        if (!is_user_image(path)) continue;
        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uint64_t text_vmaddr = 0, text_vmsize = 0;
        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* seg =
                    (const struct segment_command_64*)cmd;
                if (seg->fileoff == 0 && seg->filesize > 0) {
                    text_vmaddr = seg->vmaddr;
                    text_vmsize = seg->vmsize;
                    break;
                }
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
        if (!text_vmaddr) continue;

        uint64_t start = text_vmaddr + slide;
        if (a >= start && a < start + text_vmsize) {
            out->rva = a - start;
            const char* base = strrchr(path, '/');
            strncpy(out->image, base ? base + 1 : path, 63);
            out->image[63] = 0;
            return true;
        }
    }
    return false;
}

// per-image dlopen handles (RTLD_NOLOAD) for RTLD_LOCAL images
struct HandleEntry { char path[256]; void* h; };
static HandleEntry g_handles[16];
static int g_handle_n = 0;

static void* handle_for_path(const char* path) {
    for (int i = 0; i < g_handle_n; i++)
        if (strcmp(g_handles[i].path, path) == 0) return g_handles[i].h;
    void* h = dlopen(path, RTLD_NOLOAD | RTLD_LAZY);
    if (!h) return NULL;
    if (g_handle_n < 16) {
        strncpy(g_handles[g_handle_n].path, path, 255);
        g_handles[g_handle_n].path[255] = 0;
        g_handles[g_handle_n].h = h;
        g_handle_n++;
    }
    return h;
}

// ============================================================
// resolve_defined — dlsym (global), per-image handle dlsym
// (RTLD_LOCAL), then symtab walk if allow_symtab.
// ============================================================
static bool resolve_defined(const char* sym_name, Resolved* out, bool allow_symtab)
{
    if (cache_get(sym_name, out)) return true;

    const char* plain = (sym_name[0] == '_') ? sym_name + 1 : sym_name;

    // 1) global dlsym
    void* addr = dlsym(RTLD_DEFAULT, plain);
    if (addr && address_to_image((uint64_t)addr, out)) {
        cache_put(sym_name, out->rva, out->image);
        return true;
    }

    // 2) per-image handle dlsym (handles RTLD_LOCAL dlopen)
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* path = _dyld_get_image_name(i);
        if (!is_user_image(path)) continue;
        void* h = handle_for_path(path);
        if (!h) continue;
        void* a = dlsym(h, plain);
        if (a && address_to_image((uint64_t)a, out)) {
            cache_put(sym_name, out->rva, out->image);
            return true;
        }
    }

    if (!allow_symtab) return false;

    // 3) symtab walk (N_SECT) across user images
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* path = _dyld_get_image_name(i);
        if (!is_user_image(path)) continue;
        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uint64_t text_vmaddr = 0;
        struct symtab_command* symtab = nullptr;
        struct segment_command_64* linkedit = nullptr;

        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                struct segment_command_64* seg = (struct segment_command_64*)cmd;
                if (seg->fileoff == 0 && seg->filesize > 0)
                    text_vmaddr = seg->vmaddr;
                else if (strcmp(seg->segname, "__LINKEDIT") == 0)
                    linkedit = seg;
            } else if (cmd->cmd == LC_SYMTAB) {
                symtab = (struct symtab_command*)cmd;
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
        if (!symtab || !linkedit || !text_vmaddr) continue;

        const char* linkedit_base = (const char*)(linkedit->vmaddr + slide);
        const struct nlist_64* syms = (const struct nlist_64*)
            (linkedit_base + (symtab->symoff - linkedit->fileoff));
        const char* strs = linkedit_base + (symtab->stroff - linkedit->fileoff);

        for (uint32_t k = 0; k < symtab->nsyms; k++) {
            if (syms[k].n_un.n_strx == 0) continue;
            if ((syms[k].n_type & N_TYPE) != N_SECT) continue;
            if (strcmp(strs + syms[k].n_un.n_strx, sym_name) == 0) {
                out->rva = syms[k].n_value - text_vmaddr;
                const char* base = strrchr(path, '/');
                strncpy(out->image, base ? base + 1 : path, 63);
                out->image[63] = 0;
                cache_put(sym_name, out->rva, out->image);
                return true;
            }
        }
    }
    return false;
}

// ============================================================
// resolve_import_stubs — runtime scan (__stubs + __auth_stubs)
// ============================================================
static int resolve_import_stubs(const char* sym_name, Resolved* out, int max_out)
{
    int found = 0;

    for (uint32_t i = 0; i < _dyld_image_count() && found < max_out; i++) {
        const char* path = _dyld_get_image_name(i);
        if (!is_user_image(path)) continue;

        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uint64_t text_vmaddr = 0;
        struct symtab_command* symtab = nullptr;
        struct dysymtab_command* dysymtab = nullptr;
        struct segment_command_64* linkedit = nullptr;

        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* seg =
                    (const struct segment_command_64*)cmd;
                if (seg->fileoff == 0 && seg->filesize > 0)
                    text_vmaddr = seg->vmaddr;
                if (strcmp(seg->segname, "__LINKEDIT") == 0)
                    linkedit = (struct segment_command_64*)seg;
            } else if (cmd->cmd == LC_SYMTAB) {
                symtab = (struct symtab_command*)cmd;
            } else if (cmd->cmd == LC_DYSYMTAB) {
                dysymtab = (struct dysymtab_command*)cmd;
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
        if (!symtab || !dysymtab || !linkedit || !text_vmaddr) continue;

        const char* linkedit_base = (const char*)(linkedit->vmaddr + slide);
        const struct nlist_64* syms = (const struct nlist_64*)
            (linkedit_base + (symtab->symoff - linkedit->fileoff));
        const char* strs = linkedit_base + (symtab->stroff - linkedit->fileoff);
        const uint32_t* indirect = (const uint32_t*)
            (linkedit_base + (dysymtab->indirectsymoff - linkedit->fileoff));

        cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds && found < max_out; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                struct segment_command_64* seg = (struct segment_command_64*)cmd;
                struct section_64* sec = (struct section_64*)(seg + 1);

                for (uint32_t s = 0; s < seg->nsects && found < max_out; s++) {
                    const char* sname = sec[s].sectname;
                    bool is_stub = (strcmp(sname, "__stubs") == 0) ||
                                   (strcmp(sname, "__auth_stubs") == 0);
                    if (!is_stub) continue;

                    uint32_t stub_size = sec[s].reserved2;
                    if (stub_size < 8 || stub_size > 32)
                        stub_size = (strcmp(sname, "__auth_stubs") == 0) ? 16 : 12;

                    uint32_t stub_count = (uint32_t)(sec[s].size / stub_size);
                    uint32_t base_idx = sec[s].reserved1;

                    for (uint32_t idx = 0; idx < stub_count && found < max_out; idx++) {
                        uint32_t ind_idx = base_idx + idx;
                        if (ind_idx >= dysymtab->nindirectsyms) break;
                        uint32_t sym_idx = indirect[ind_idx];
                        if (sym_idx & 0xC0000000) continue;
                        if (sym_idx >= symtab->nsyms) continue;

                        const char* ename = strs + syms[sym_idx].n_un.n_strx;
                        if (strcmp(ename, sym_name) != 0) continue;

                        out[found].rva = (sec[s].addr + idx * stub_size) - text_vmaddr;
                        const char* base = strrchr(path, '/');
                        strncpy(out[found].image, base ? base + 1 : path, 63);
                        out[found].image[63] = 0;
                        found++;
                    }
                }
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
    }
    return found;
}

// ============================================================
// Disk resolve for anogs before it is dlopen'd
// ============================================================
static NSString* disk_image_path(const char* name) {
    NSString* bundle = NSBundle.mainBundle.bundlePath;
    NSString* n = [NSString stringWithUTF8String:name];
    NSArray<NSString*>* pats = @[
        [NSString stringWithFormat:@"Frameworks/%@.framework/%@", n, n],
        [NSString stringWithFormat:@"Frameworks/%@.dylib", n],
        [NSString stringWithFormat:@"Frameworks/lib%@.dylib", n],
        [NSString stringWithFormat:@"Frameworks/%@", n],
        n,
    ];
    for (NSString* p in pats) {
        NSString* full = [bundle stringByAppendingPathComponent:p];
        if ([NSFileManager.defaultManager fileExistsAtPath:full]) return full;
    }
    return nil;
}

static int disk_resolve_import_stubs(const char* image_name,
                                     const char* sym_name,
                                     Resolved* out, int max_out)
{
    NSString* path = disk_image_path(image_name);
    if (!path) return 0;

    NSMutableData* macho = load_macho_data(path);
    if (!macho) return 0;

    const uint8_t* bytes = (const uint8_t*)macho.bytes;
    size_t len = macho.length;
    if (len < sizeof(struct mach_header_64)) return 0;

    const struct mach_header_64* hdr = (const struct mach_header_64*)bytes;
    if (hdr->magic != MH_MAGIC_64) return 0;

    uint64_t text_vmaddr = 0;
    struct symtab_command* symtab = nullptr;
    struct dysymtab_command* dysymtab = nullptr;

    const struct load_command* cmd =
        (const struct load_command*)(bytes + sizeof(*hdr));
    for (uint32_t i = 0; i < hdr->ncmds; i++) {
        if (cmd->cmd == LC_SEGMENT_64) {
            const struct segment_command_64* seg =
                (const struct segment_command_64*)cmd;
            if (seg->fileoff == 0 && seg->filesize > 0)
                text_vmaddr = seg->vmaddr;
        } else if (cmd->cmd == LC_SYMTAB) {
            symtab = (struct symtab_command*)cmd;
        } else if (cmd->cmd == LC_DYSYMTAB) {
            dysymtab = (struct dysymtab_command*)cmd;
        }
        cmd = (const struct load_command*)((const uint8_t*)cmd + cmd->cmdsize);
    }
    if (!symtab || !dysymtab || !text_vmaddr) return 0;

    if ((size_t)symtab->symoff +
        (size_t)symtab->nsyms * sizeof(struct nlist_64) > len) return 0;
    if ((size_t)symtab->stroff + (size_t)symtab->strsize > len) return 0;
    if ((size_t)dysymtab->indirectsymoff +
        (size_t)dysymtab->nindirectsyms * sizeof(uint32_t) > len) return 0;

    const struct nlist_64* syms = (const struct nlist_64*)(bytes + symtab->symoff);
    const char* strs = (const char*)(bytes + symtab->stroff);
    const uint32_t* indirect = (const uint32_t*)(bytes + dysymtab->indirectsymoff);

    int found = 0;
    cmd = (const struct load_command*)(bytes + sizeof(*hdr));
    for (uint32_t i = 0; i < hdr->ncmds && found < max_out; i++) {
        if (cmd->cmd == LC_SEGMENT_64) {
            const struct segment_command_64* seg =
                (const struct segment_command_64*)cmd;
            const struct section_64* sec = (const struct section_64*)(seg + 1);

            for (uint32_t s = 0; s < seg->nsects && found < max_out; s++) {
                const char* sname = sec[s].sectname;
                bool is_stub = (strcmp(sname, "__stubs") == 0) ||
                               (strcmp(sname, "__auth_stubs") == 0);
                if (!is_stub) continue;

                uint32_t stub_size = sec[s].reserved2;
                if (stub_size < 8 || stub_size > 32)
                    stub_size = (strcmp(sname, "__auth_stubs") == 0) ? 16 : 12;

                uint32_t stub_count = (uint32_t)(sec[s].size / stub_size);
                uint32_t base_idx = sec[s].reserved1;

                for (uint32_t idx = 0; idx < stub_count && found < max_out; idx++) {
                    uint32_t ind_idx = base_idx + idx;
                    if (ind_idx >= dysymtab->nindirectsyms) break;
                    uint32_t sym_idx = indirect[ind_idx];
                    if (sym_idx & 0xC0000000) continue;
                    if (sym_idx >= symtab->nsyms) continue;

                    uint32_t strx = syms[sym_idx].n_un.n_strx;
                    if (strx >= symtab->strsize) continue;
                    const char* ename = strs + strx;
                    if (strcmp(ename, sym_name) != 0) continue;

                    out[found].rva = (sec[s].addr + idx * stub_size) - text_vmaddr;
                    strncpy(out[found].image, image_name, 63);
                    out[found].image[63] = 0;
                    found++;
                }
            }
        }
        cmd = (const struct load_command*)((const uint8_t*)cmd + cmd->cmdsize);
    }
    return found;
}

// ============================================================
// has_hook_data
// ============================================================
static bool has_hook_data(void) {
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* path = _dyld_get_image_name(i);
        if (!is_user_image(path)) continue;
        const struct mach_header_64* hdr =
            (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        const struct load_command* cmd = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds; j++) {
            if (cmd->cmd == LC_SEGMENT_64) {
                struct segment_command_64* seg = (struct segment_command_64*)cmd;
                if (strcmp(seg->segname, "__HOOK_DATA") == 0) return true;
            }
            cmd = (const struct load_command*)((const char*)cmd + cmd->cmdsize);
        }
    }
    return false;
}

// ============================================================
// Patch byte strings
// ============================================================
static const char* PATCH_ZERO   = "000080D2C0035FD6";  // movz x0,#0 ; ret
static const char* PATCH_MINUS1 = "00008092C0035FD6";  // movn x0,#0 ; ret

// ============================================================
// Target table
// ============================================================
struct Target {
    const char* name;
    const char* image;
    const char* patch;
    void*       callback;
    bool        is_import;
    uint64_t    direct_rva;
};

static const Target kTargets[] = {
    // ── AnoSDK exports (ST imports via BL -> stub) ────────────────
    { "_AnoSDKGetReportData",          nullptr, nullptr,        (void*)&cb_report, false, 0 },
    { "_AnoSDKGetReportData2",         nullptr, nullptr,        (void*)&cb_report, false, 0 },
    { "_AnoSDKGetReportData3",         nullptr, nullptr,        (void*)&cb_report, false, 0 },
    { "_AnoSDKGetReportData4",         nullptr, nullptr,        (void*)&cb_report, false, 0 },
    { "_AnoSDKOnRecvSignature",        nullptr, nullptr,        (void*)&cb_sig,    false, 0 },

    { "_AnoSDKDelReportData",          nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKDelReportData3",         nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKDelReportData4",         nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKSetUserInfo",            nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKSetUserInfoWithLicense", nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKOnPause",                nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKOnResume",               nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKRegistInfoListener",     nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKFree",                   nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKInit",                   nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKInitEx",                 nullptr, PATCH_ZERO,     (void*)&cb_zero,   false, 0 },
    { "_AnoSDKOnRecvData",             nullptr, PATCH_ZERO,     (void*)&cb_sig,    false, 0 },
    { "_AnoSDKIoctl",                  nullptr, PATCH_MINUS1,   (void*)&cb_error,  false, 0 },
    { "_AnoSDKIoctlOld",               nullptr, PATCH_MINUS1,   (void*)&cb_error,  false, 0 },

    // ── Imports (ST + anogs) ──────────────────────────────────────
    { "_ptrace",                       nullptr, PATCH_ZERO,     (void*)&cb_zero,              true, 0 },
    { "_vm_read",                      nullptr, nullptr,        (void*)&cb_vm_read,           true, 0 },
    { "_vm_read_overwrite",            nullptr, nullptr,        (void*)&cb_vm_read_overwrite, true, 0 },
    { "_vm_region_64",                 nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_vm_region_recurse_64",         nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_mach_vm_region_recurse",       nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_task_info",                    nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_pid_for_task",                 nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_task_get_special_port",        nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_getmntinfo",                   nullptr, PATCH_ZERO,     (void*)&cb_zero,              true, 0 },
    { "_proc_regionfilename",          nullptr, PATCH_MINUS1,   (void*)&cb_error,             true, 0 },
    { "_dladdr",                       nullptr, PATCH_ZERO,     (void*)&cb_zero,              true, 0 },

    // ── Direct RVAs in anogs ───────────────────────────────────────
    { "sub_3D2B8",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x3D2B8  },
    { "sub_F11E4",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0xF11E4  },
    { "sub_222474",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x222474 },
    { "sub_22ADE4",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x22ADE4 },
    { "sub_23387C",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x23387C },
    { "sub_23F818",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x23F818 },
    { "sub_2479AC",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x2479AC },
    { "sub_AC224",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0xAC224  },
    { "sub_1576F4",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x1576F4 },
    { "sub_215D88",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x215D88 },
    { "sub_2169B0",  "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x2169B0 },
    { "sub_E1E44",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0xE1E44  },
    { "sub_ED22C",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0xED22C  },
    { "sub_7E360",   "anogs", PATCH_ZERO, (void*)&cb_zero, false, 0x7E360  },
};

static constexpr size_t kTargetCount = sizeof(kTargets) / sizeof(kTargets[0]);

// ============================================================
// Per-target installed slots + monitor state
// ============================================================
static Resolved g_installed[kTargetCount][8];
static int      g_installed_n[kTargetCount];

static bool slot_installed(int ti, uint64_t rva, const char* img) {
    for (int i = 0; i < g_installed_n[ti]; i++)
        if (g_installed[ti][i].rva == rva &&
            strcmp(g_installed[ti][i].image, img) == 0)
            return true;
    return false;
}

static void slot_mark(int ti, uint64_t rva, const char* img) {
    int n = g_installed_n[ti];
    if (n >= 8) return;
    g_installed[ti][n].rva = rva;
    strncpy(g_installed[ti][n].image, img, 63);
    g_installed[ti][n].image[63] = 0;
    g_installed_n[ti] = n + 1;
}

static bool          g_all_resolved = false;
static dispatch_queue_t g_queue = NULL;
static uint32_t      g_last_image_count = 0;

// ============================================================
// run_pass — returns true when pending == 0
// ============================================================
static bool run_pass(bool initial)
{
    bool patched_run = has_hook_data();
    if (initial) {
        HUDLog(patched_run ? 'O' : 'I',
               "===== start -- %s run (__HOOK_DATA=%s) =====",
               patched_run ? "PATCHED" : "FRESH",
               patched_run ? "yes" : "no");
    }

    uint32_t img_count = _dyld_image_count();
    bool full_rescan = initial || (img_count != g_last_image_count);
    if (full_rescan) g_last_image_count = img_count;

    int slots_new = 0, patched_new = 0, hooked_new = 0;

    for (size_t i = 0; i < kTargetCount; i++) {
        const Target& t = kTargets[i];
        Resolved cand[8];
        int cn = 0;

        if (t.direct_rva) {
            add_slot(cand, &cn, 8, t.direct_rva, t.image);
        } else if (t.is_import) {
            if (full_rescan) {
                Resolved tmp[8];
                int rt = resolve_import_stubs(t.name, tmp, 4);
                for (int k = 0; k < rt; k++)
                    add_slot(cand, &cn, 8, tmp[k].rva, tmp[k].image);
                if (!patched_run && cn < 8) {
                    Resolved dtmp[4];
                    int dk = disk_resolve_import_stubs("anogs", t.name, dtmp, 4);
                    for (int k = 0; k < dk; k++)
                        add_slot(cand, &cn, 8, dtmp[k].rva, dtmp[k].image);
                }
            }
        } else {
            // export/defined symbols: ST stubs (if any) + dlsym/handle + symtab
            if (full_rescan) {
                Resolved tmp[8];
                int rt = resolve_import_stubs(t.name, tmp, 4);
                for (int k = 0; k < rt; k++)
                    add_slot(cand, &cn, 8, tmp[k].rva, tmp[k].image);
            }
            if (full_rescan || g_installed_n[i] == 0) {
                Resolved r;
                if (resolve_defined(t.name, &r, initial)) {
                    add_slot(cand, &cn, 8, r.rva, r.image);
                }
            }
        }

        for (int k = 0; k < cn; k++) {
            uint64_t rva = cand[k].rva & ~3ULL;
            const char* img = cand[k].image;

            if (slot_installed((int)i, rva, img)) continue;

            if (patched_run) {
                if (!find_module_by_path(img)) continue;   // image not loaded yet
                void* orig = HookOffset(img, rva, t.callback);
                if (orig) {
                    HUDLog('O', "HOOK  %-32s [%s] rva=0x%llx%s", t.name, img, rva,
                           initial ? "" : " (late)");
                    hooked_new++; slots_new++;
                    slot_mark((int)i, rva, img);
                } else {
                    NSString* res = InitOffsetForPatchHook(img, rva, t.patch);
                    if (!res) {
                        HUDLog('O', "PATCH %-32s [%s] rva=0x%llx (disk, restart needed)",
                               t.name, img, rva);
                        patched_new++; slots_new++;
                        slot_mark((int)i, rva, img);
                    } else {
                        HUDLog('E', "FAIL  %-32s [%s] rva=0x%llx -- %s",
                               t.name, img, rva, res.UTF8String);
                        slot_mark((int)i, rva, img);
                    }
                }
            } else {
                NSString* res = InitOffsetForPatchHook(img, rva, t.patch);
                if (!res) {
                    HUDLog('O', "PATCH %-32s [%s] rva=0x%llx%s", t.name, img, rva,
                           initial ? "" : " (late)");
                    patched_new++; slots_new++;
                    slot_mark((int)i, rva, img);
                } else {
                    HUDLog('E', "FAIL  %-32s [%s] rva=0x%llx -- %s",
                           t.name, img, rva, res.UTF8String);
                    slot_mark((int)i, rva, img);
                }
            }
        }

        if (initial && g_installed_n[i] == 0) {
            HUDLog('W', "PEND  %-32s (%s) -- retrying",
                   t.name, t.direct_rva ? "rva" : (t.is_import ? "import" : "defined"));
        }
    }

    if (patched_new > 0) {
        int flushed = FlushPatchHook();
        HUDLog('I', "flush: %d file(s) -> Documents/PATCH-NONJB/", flushed);
    }

    int pending = 0;
    for (size_t i = 0; i < kTargetCount; i++)
        if (g_installed_n[i] == 0) pending++;

    if (initial) {
        HUDLog('I', "===== initial: slots=%d patched=%d hooked=%d pending=%d =====",
               slots_new, patched_new, hooked_new, pending);
    } else if (slots_new > 0) {
        HUDLog('I', "late pass: slots=%d patched=%d hooked=%d pending=%d",
               slots_new, patched_new, hooked_new, pending);
    }

    if (!patched_run && patched_new > 0) {
        HUDLog('W', "patches installed -- RESTART REQUIRED for hooks to activate");
    }

    if (pending == 0) {
        if (!initial) HUDLog('O', "all targets resolved -- monitor stopped");
        g_all_resolved = true;
    }
    return pending == 0;
}

// ============================================================
// Poll + dyld image-added callback
// ============================================================
static void poll_tick(void)
{
    if (g_all_resolved) return;
    bool all = run_pass(false);
    if (!all) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC),
                       g_queue, ^{
            poll_tick();
        });
    }
}

static void on_image_added(const struct mach_header* mh, intptr_t slide)
{
    if (!g_queue || g_all_resolved) return;
    const char* name = NULL;
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        if (_dyld_get_image_header(i) == mh) {
            name = _dyld_get_image_name(i);
            break;
        }
    }
    if (!name) return;
    const char* b = strrchr(name, '/');
    b = b ? b + 1 : name;
    if (strncmp(b, "anogs", 5) != 0 &&
        strncmp(b, "ShadowTrackerExtra", 18) != 0)
        return;
    dispatch_async(g_queue, ^{
        if (g_all_resolved) return;
        run_pass(false);
    });
}

// ============================================================
// Public entry
// ============================================================
void install_anosdk_hooks(void)
{
    static bool g_started = false;
    if (g_started) return;
    g_started = true;

    g_queue = dispatch_queue_create("anohook.monitor", DISPATCH_QUEUE_SERIAL);

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        for (int i = 0; i < 200; i++) {
            if (image_loaded_by_name("ShadowTrackerExtra") ||
                image_loaded_by_name("anogs"))
                break;
            usleep(50 * 1000);
        }
        dispatch_async(g_queue, ^{
            bool all = run_pass(true);
            if (!all) {
                _dyld_register_func_for_add_image(on_image_added);
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 500 * NSEC_PER_MSEC),
                               g_queue, ^{ poll_tick(); });
            }
        });
    });
}

bool anosdk_hooks_active(void) {
    return has_hook_data();
}

void anosdk_force_restart(void) {
    HUDLog('W', "force exit");
    exit(0);
}
