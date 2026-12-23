// ano_hook.mm — iOS arm64 non-jailbroken inline patch for AnoSDK
// v11 — v6 base + THREE targeted changes:
//   [A] Slot.is_stub — skip function_starts for stubs (fixes NOTFUNC)
//   [B] vm_protect pre-check OUTSIDE suspend (fail-fast, zero suspend if kr=2)
//   [C] Batched suspend — single cycle for all writes (45 → 1)
// Keeps v6's R|W|X|COPY (fails safely on __TEXT codesign — no SIGKILL).
// Does NOT add two-step R|W|COPY — that caused immediate crash in v9/v10.

#import <Foundation/Foundation.h>
#import "PatchNonJB.h"
#import "log_overlay.h"
#include "chacha20.h"
#include "enc_offsets.h"

#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/thread_act.h>
#include <mach/thread_info.h>
#include <mach/vm_page_size.h>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <atomic>
#include <unistd.h>
#include <dispatch/dispatch.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>
#include <dlfcn.h>

#define ARRAYSIZE(x) (sizeof(x) / sizeof((x)[0]))

static const char* PATCH_RET  = "C0035FD6";
static const char* PATCH_ZERO = "000080D2C0035FD6";

#define SLOT_CAP    4096
#define PER_KW_CAP  32

struct Slot {
    uint64_t    rva;
    char        image[32];
    char        tag[32];
    const char* patch;
    uint32_t    stub_size;
    bool        is_stub;    // [A] skip function_starts for stubs
    bool        done;
    bool        failed;
};
static Slot            g_slots[SLOT_CAP];
static int             g_slot_n = 0;
static int             g_slot_overflow = 0;
static pthread_mutex_t g_slots_lock = PTHREAD_MUTEX_INITIALIZER;

typedef enum {
    INSTALL_NONE = 0,
    INSTALL_PARTIAL = 1,
    INSTALL_COMPLETE = 2,
    INSTALL_FAILED = 3
} install_state_t;

static std::atomic<install_state_t> g_install_state{INSTALL_NONE};
static std::atomic<bool> g_install_running{false};
static std::atomic<bool> g_disc_anogs_done{false};
static std::atomic<bool> g_disc_st_done{false};
static std::atomic<int>  g_count_verified{0};
static std::atomic<int>  g_count_validated{0};

static uint8_t g_safe_report[4096] __attribute__((aligned(16))) = {0};

// ---------- PatchNonJB integration ----------
typedef kern_return_t (*pnjb_rwx_fn)(void*, size_t);
static pnjb_rwx_fn g_pnjb_rwx = NULL;
static bool g_pnjb_resolved = false;

static pnjb_rwx_fn pnjb_resolve(void) {
    if (g_pnjb_resolved) return g_pnjb_rwx;
    g_pnjb_resolved = true;
    void* h = dlopen(NULL, RTLD_LAZY);
    if (!h) return NULL;
    static const char* names[] = {
        "patchnonjb_make_rwx", "patch_nonjb_make_rwx",
        "patchnonjb_rwx", "pnjb_make_rwx", "pnjb_rwx",
        "make_rwx", "tj_make_rwx", NULL
    };
    for (int i = 0; names[i]; i++) {
        void* s = dlsym(h, names[i]);
        if (s) { g_pnjb_rwx = (pnjb_rwx_fn)s; break; }
    }
    return g_pnjb_rwx;
}

static kern_return_t make_page_rwx(uintptr_t page_start, size_t span) {
    pnjb_rwx_fn f = pnjb_resolve();
    if (f) {
        kern_return_t kr = f((void*)page_start, span);
        if (kr == KERN_SUCCESS) return KERN_SUCCESS;
    }
    return vm_protect(mach_task_self(), page_start, span, false,
                       VM_PROT_READ | VM_PROT_WRITE |
                       VM_PROT_EXECUTE | VM_PROT_COPY);
}

// ---------- hex ----------
static bool hex2bytes_sized(const char* hex, uint8_t* out, size_t out_size) {
    size_t len = strlen(hex);
    if (len == 0 || (len % 2) != 0) return false;
    size_t n = len / 2;
    if (n > out_size) return false;
    memset(out, 0, out_size);
    for (size_t i = 0; i < len; i++) {
        char c = hex[i];
        uint8_t v;
        if      (c >= '0' && c <= '9') v = (uint8_t)(c - '0');
        else if (c >= 'a' && c <= 'f') v = (uint8_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') v = (uint8_t)(c - 'A' + 10);
        else return false;
        if (i % 2 == 0) out[i/2]  = (uint8_t)(v << 4);
        else            out[i/2] |= v;
    }
    return true;
}

// ---------- encoders ----------
static bool encode_adrp_add_ret(uint8_t out[12], uint64_t pc, uint64_t target) {
    int64_t pc_page  = (int64_t)(pc     & ~0xFFFULL);
    int64_t tgt_page = (int64_t)(target & ~0xFFFULL);
    int64_t delta    = tgt_page - pc_page;
    int64_t imm21 = delta >> 12;
    if (imm21 < -(1LL << 20) || imm21 > ((1LL << 20) - 1)) return false;

    uint32_t immlo = (uint32_t)(imm21 & 3);
    uint32_t immhi = (uint32_t)((imm21 >> 2) & 0x7FFFF);
    uint32_t adrp  = 0x90000000u | (immlo << 29) | (immhi << 5);
    uint32_t page_off = (uint32_t)(target & 0xFFF);
    uint32_t add = 0x91000000u | (page_off << 10);
    uint32_t ret = 0xD65F03C0u;

    memcpy(out + 0, &adrp, 4);
    memcpy(out + 4, &add,  4);
    memcpy(out + 8, &ret,  4);
    return true;
}

static bool encode_ldr_lit_ret(uint8_t out[16], uint64_t target) {
    uint32_t ldr = 0x58000000u | (2u << 5) | 0u;
    uint32_t ret = 0xD65F03C0u;
    memcpy(out + 0, &ldr, 4);
    memcpy(out + 4, &ret, 4);
    memcpy(out + 8, &target, 8);
    return true;
}

// ---------- slot helpers ----------
static int add_slot(uint64_t rva, const char* image, const char* tag,
                    const char* patch, uint32_t stub_size, bool is_stub) {
    if (!image || !tag) return 0;
    if ((rva & 3ULL) != 0) return 0;
    if (patch && !patch[0]) return 0;

    pthread_mutex_lock(&g_slots_lock);
    int added = 0;
    bool found = false;
    for (int i = 0; i < g_slot_n; i++) {
        if (g_slots[i].rva == rva && strcmp(g_slots[i].image, image) == 0) {
            found = true; break;
        }
    }
    if (!found) {
        if (g_slot_n < SLOT_CAP) {
            g_slots[g_slot_n].rva  = rva;
            strlcpy(g_slots[g_slot_n].image, image, sizeof(g_slots[g_slot_n].image));
            strlcpy(g_slots[g_slot_n].tag,   tag,   sizeof(g_slots[g_slot_n].tag));
            g_slots[g_slot_n].patch = patch;
            g_slots[g_slot_n].stub_size = stub_size;
            g_slots[g_slot_n].is_stub = is_stub;
            g_slots[g_slot_n].done = false;
            g_slots[g_slot_n].failed = false;
            g_slot_n++;
            added = 1;
        } else {
            g_slot_overflow++;
        }
    }
    pthread_mutex_unlock(&g_slots_lock);
    return added;
}

static void decrypt_known(void) {
    if (kOffsetsCount == 0 || kOffsetsCount > 4096) return;
    size_t bytes = (size_t)kOffsetsCount * sizeof(uint32_t);
    uint32_t* known = (uint32_t*)calloc(kOffsetsCount, sizeof(uint32_t));
    if (!known) return;
    memcpy(known, kEncOffsets, bytes);
    chacha20_xor((uint8_t*)known, bytes, kOffsetsKey, kOffsetsNonce);
    for (uint32_t i = 0; i < kOffsetsCount; i++) {
        add_slot(known[i], "anogs", "known14", PATCH_RET, 4, false);
    }
    memset(known, 0, bytes);
    free(known);
}

// ---------- safe probe ----------
_Static_assert(sizeof(vm_address_t) == sizeof(uintptr_t), "vm_address_t width");
_Static_assert(sizeof(vm_size_t)   == sizeof(uintptr_t), "vm_size_t width");

static bool ptr_readable_safe(const void* p, size_t len) {
    if (!p || len == 0) return false;
    uintptr_t cur = (uintptr_t)p;
    uintptr_t end = 0;
    if (__builtin_add_overflow(cur, (uintptr_t)len, &end)) return false;

    while (cur < end) {
        vm_address_t raddr = (vm_address_t)cur;
        vm_size_t rsize = 0;
        mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
        vm_region_basic_info_data_64_t info;
        mach_port_t obj = MACH_PORT_NULL;
        kern_return_t kr = vm_region_64(mach_task_self(), &raddr, &rsize,
                                        VM_REGION_BASIC_INFO_64,
                                        (vm_region_info_t)&info, &cnt, &obj);
        if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
        if (kr != KERN_SUCCESS || rsize == 0) return false;
        if ((info.protection & VM_PROT_READ) != VM_PROT_READ) return false;
        uintptr_t rstart = (uintptr_t)raddr;
        uintptr_t rend = 0;
        if (__builtin_add_overflow(rstart, (uintptr_t)rsize, &rend)) rend = UINTPTR_MAX;
        if (cur < rstart) return false;
        cur = rend;
    }
    return true;
}

// ---------- ImageInfo ----------
struct ImageInfo {
    const struct mach_header_64* hdr;
    uint64_t base_vmaddr;
    uint64_t text_vmaddr;
    intptr_t slide;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    bool     has_function_starts;
    bool     valid;
};

static bool walk_load_commands(const struct mach_header_64* hdr,
                               bool (*cb)(const struct load_command*, void*),
                               void* ctx) {
    if (!hdr || hdr->magic != MH_MAGIC_64 || hdr->cputype != CPU_TYPE_ARM64) return false;
    if ((hdr->sizeofcmds % 8u) != 0) return false;
    if (hdr->ncmds == 0 || hdr->ncmds > 4096) return false;

    uint64_t cmds_end = 0;
    if (__builtin_add_overflow(sizeof(struct mach_header_64),
                               (uint64_t)hdr->sizeofcmds, &cmds_end)) return false;
    if (!ptr_readable_safe(hdr, (size_t)cmds_end)) return false;

    uint64_t off = sizeof(struct mach_header_64);
    uint32_t remaining = hdr->ncmds;
    while (remaining > 0 && off + sizeof(struct load_command) <= cmds_end) {
        const struct load_command* lc = (const struct load_command*)((const uint8_t*)hdr + off);
        if (lc->cmdsize < sizeof(struct load_command)) return false;
        if ((lc->cmdsize % 8u) != 0) return false;
        if (off + lc->cmdsize > cmds_end) return false;
        if (lc->cmd == LC_SEGMENT_64) {
            if (lc->cmdsize < sizeof(struct segment_command_64)) return false;
            const struct segment_command_64* seg = (const struct segment_command_64*)lc;
            uint64_t secs_bytes = 0;
            if (__builtin_mul_overflow((uint64_t)seg->nsects,
                                       (uint64_t)sizeof(struct section_64),
                                       &secs_bytes)) return false;
            if (sizeof(*seg) + secs_bytes > lc->cmdsize) return false;
        }
        if (cb) { if (!cb(lc, ctx)) return false; }
        off += lc->cmdsize;
        remaining--;
    }
    return remaining == 0 && off == cmds_end;
}

struct img_scan_ctx {
    uint64_t base_vmaddr, text_vmaddr;
    bool     found_base, found_text, found_fs;
};

static bool img_scan_cb(const struct load_command* lc, void* c) {
    struct img_scan_ctx* ctx = (struct img_scan_ctx*)c;
    if (lc->cmd == LC_SEGMENT_64) {
        const struct segment_command_64* seg = (const struct segment_command_64*)lc;
        if (seg->fileoff == 0 && seg->filesize > 0) {
            ctx->base_vmaddr = seg->vmaddr;
            ctx->found_base = true;
        }
        uint64_t secs_bytes = 0;
        if (!__builtin_mul_overflow((uint64_t)seg->nsects,
                                    (uint64_t)sizeof(struct section_64),
                                    &secs_bytes) &&
            sizeof(*seg) + secs_bytes <= lc->cmdsize) {
            const struct section_64* sec = (const struct section_64*)(seg + 1);
            for (uint32_t s = 0; s < seg->nsects; s++) {
                if (strcmp(sec[s].sectname, "__text") == 0) {
                    ctx->text_vmaddr = sec[s].addr;
                    ctx->found_text = true;
                }
            }
        }
    } else if (lc->cmd == LC_FUNCTION_STARTS) {
        ctx->found_fs = true;
    }
    return true;
}

static bool get_image_info(void* header, ImageInfo* out) {
    if (!header || !out) return false;
    if (!ptr_readable_safe(header, sizeof(struct mach_header_64))) return false;
    const struct mach_header_64* hdr = (const struct mach_header_64*)header;
    if (hdr->magic != MH_MAGIC_64) return false;

    struct img_scan_ctx ctx = {0};
    if (!walk_load_commands(hdr, img_scan_cb, &ctx)) return false;
    if (!ctx.found_base) return false;

    intptr_t slide = 0;
    bool found_slide = false;
    uint32_t img_count = _dyld_image_count();
    for (uint32_t i = 0; i < img_count; i++) {
        if (_dyld_get_image_header(i) == (const struct mach_header*)header) {
            slide = _dyld_get_image_vmaddr_slide(i);
            found_slide = true;
            break;
        }
    }
    if (!found_slide) return false;

    out->hdr = hdr;
    out->base_vmaddr = ctx.base_vmaddr;
    out->text_vmaddr = ctx.found_text ? ctx.text_vmaddr : ctx.base_vmaddr;
    out->slide = slide;
    out->ncmds = hdr->ncmds;
    out->sizeofcmds = hdr->sizeofcmds;
    out->has_function_starts = ctx.found_fs;
    out->valid = true;
    return true;
}

static bool get_image_uuid(const struct mach_header_64* hdr, uint8_t out[16]) {
    struct uuid_ctx { uint8_t uuid[16]; bool found; } u = {{0}, false};
    auto cb = [](const struct load_command* lc, void* c) -> bool {
        struct uuid_ctx* x = (struct uuid_ctx*)c;
        if (lc->cmd == LC_UUID) {
            memcpy(x->uuid, ((const struct uuid_command*)lc)->uuid, 16);
            x->found = true;
        }
        return true;
    };
    if (!walk_load_commands(hdr, cb, &u) || !u.found) return false;
    memcpy(out, u.uuid, 16);
    return true;
}

static void* find_loaded_image(const char* name, uint8_t uuid[16]) {
    if (!name || !name[0]) return NULL;
    size_t nlen = strlen(name);
    void* first_match = NULL;
    uint8_t first_uuid[16] = {0};
    bool have_first_uuid = false;

    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* p = _dyld_get_image_name(i);
        if (!p) continue;
        const char* b = strrchr(p, '/');
        b = b ? b + 1 : p;
        bool name_ok = (strcmp(b, name) == 0) ||
                       (strncmp(b, name, nlen) == 0 && strcmp(b + nlen, ".dylib") == 0);
        if (!name_ok) continue;

        void* hdr = (void*)_dyld_get_image_header(i);
        if (!ptr_readable_safe(hdr, sizeof(struct mach_header_64))) continue;

        uint8_t u[16] = {0};
        bool have_u = get_image_uuid((const struct mach_header_64*)hdr, u);
        if (!first_match) {
            first_match = hdr;
            if (have_u) { memcpy(first_uuid, u, 16); have_first_uuid = true; }
            continue;
        }
        if (have_u && have_first_uuid && memcmp(first_uuid, u, 16) == 0) continue;
        if (uuid && have_u) { memcpy(uuid, u, 16); return hdr; }
    }
    if (uuid && have_first_uuid) memcpy(uuid, first_uuid, 16);
    return first_match;
}

static void* fileoff_to_live(const ImageInfo* info, uint64_t fileoff) {
    const struct mach_header_64* hdr = info->hdr;
    const struct load_command* lc = (const struct load_command*)(hdr + 1);
    uint64_t rem = hdr->sizeofcmds;
    for (uint32_t i = 0; i < hdr->ncmds && rem >= sizeof(*lc); i++) {
        if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > rem) break;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64* seg = (const struct segment_command_64*)lc;
            uint64_t seg_end = 0;
            if (__builtin_add_overflow(seg->fileoff, seg->filesize, &seg_end)) continue;
            if (fileoff >= seg->fileoff && fileoff < seg_end) {
                uint64_t va = 0;
                if (__builtin_add_overflow(seg->vmaddr, fileoff - seg->fileoff, &va)) return NULL;
                if (va < info->base_vmaddr) return NULL;
                void* live = (void*)((const uint8_t*)hdr + (va - info->base_vmaddr));
                if (!ptr_readable_safe(live, 1)) return NULL;
                return live;
            }
        }
        rem -= lc->cmdsize;
        lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
    }
    return NULL;
}

static void* rva_to_live(const ImageInfo* info, uint64_t rva,
                         bool* out_exec, bool* out_in_any) {
    if (out_exec)  *out_exec = false;
    if (out_in_any) *out_in_any = false;
    if (!info || !info->valid || rva == 0) return NULL;

    uint64_t va = 0;
    if (__builtin_add_overflow(info->base_vmaddr, rva, &va)) return NULL;

    const struct mach_header_64* hdr = info->hdr;
    const struct load_command* lc = (const struct load_command*)(hdr + 1);
    uint64_t off = sizeof(struct mach_header_64);
    uint64_t cmds_end = sizeof(struct mach_header_64) + hdr->sizeofcmds;
    uint32_t remaining = hdr->ncmds;

    while (remaining > 0 && off + sizeof(*lc) <= cmds_end) {
        if (lc->cmdsize < sizeof(*lc) || off + lc->cmdsize > cmds_end) break;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64* seg = (const struct segment_command_64*)lc;
            uint64_t seg_end = 0;
            if (!__builtin_add_overflow(seg->vmaddr, seg->vmsize, &seg_end)) {
                if (va >= seg->vmaddr && va < seg_end) {
                    if (out_in_any) *out_in_any = true;
                    bool exec = ((seg->initprot | seg->maxprot) & VM_PROT_EXECUTE) == VM_PROT_EXECUTE;
                    if (out_exec) *out_exec = exec;
                    return (void*)((const uint8_t*)hdr + rva);
                }
            }
        }
        off += lc->cmdsize;
        lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
        remaining--;
    }
    return NULL;
}

static bool insn_not_garbage(uint32_t insn) {
    return insn != 0x00000000 && insn != 0xFFFFFFFF;
}

static bool heuristic_func_start(uint32_t insn) {
    if ((insn & 0xFFC07FFF) == 0xA9807BFD) return true;
    if (insn == 0xD503233F) return true;
    if (insn == 0xD503245F) return true;
    if (insn == 0xD503201F) return true;
    if ((insn & 0xFFC003E0) == 0xA98003E0) return true;
    if ((insn & 0xFFC003FF) == 0xD10003FF) return true;
    if (insn == 0x910003FD) return true;
    return false;
}

static uint64_t function_starts_containing(const ImageInfo* info, uint64_t rva) {
    if (!info || !info->valid || !info->has_function_starts) return 0;

    struct fs_ctx { uint32_t dataoff; uint32_t datasize; bool found; } fs = {0,0,false};
    auto cb = [](const struct load_command* lc, void* c) -> bool {
        struct fs_ctx* f = (struct fs_ctx*)c;
        if (lc->cmd == LC_FUNCTION_STARTS) {
            const struct linkedit_data_command* ld = (const struct linkedit_data_command*)lc;
            f->dataoff = ld->dataoff; f->datasize = ld->datasize; f->found = true;
        }
        return true;
    };
    if (!walk_load_commands(info->hdr, cb, &fs) || !fs.found || fs.datasize == 0) return 0;

    const uint8_t* p = (const uint8_t*)fileoff_to_live(info, fs.dataoff);
    if (!p || !ptr_readable_safe(p, fs.datasize)) return 0;

    uint64_t text_size = 0;
    { struct sz { uint64_t s; } x = {0};
      auto scb = [](const struct load_command* lc, void* cc) -> bool {
          struct sz* y = (struct sz*)cc;
          if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
              const struct segment_command_64* seg = (const struct segment_command_64*)lc;
              if (strcmp(seg->segname, SEG_TEXT) == 0) y->s = seg->vmsize;
          }
          return true;
      };
      walk_load_commands(info->hdr, scb, &x);
      text_size = x.s;
    }
    if (text_size == 0) return 0;

    const uint8_t* end = p + fs.datasize;
    uint64_t addr = 0, best = 0;
    while (p < end) {
        uint64_t delta = 0; int shift = 0; bool term = false;
        while (p < end) {
            uint8_t byte = *p++;
            if (shift >= 64) return 0;
            delta |= (uint64_t)(byte & 0x7F) << shift;
            if ((byte & 0x80) == 0) { term = true; break; }
            shift += 7;
        }
        if (!term) return 0;
        if (delta == 0) break;
        if (delta > text_size || addr > text_size - delta) return 0;
        addr += delta;
        if (addr > rva) break;
        best = addr;
    }
    return best;
}

static bool in_function_starts(const ImageInfo* info, uint64_t rva) {
    if (!info || !info->valid || !info->has_function_starts) return false;
    return function_starts_containing(info, rva) == rva;
}

// ---------- write bytes (called INSIDE suspend — NO logging) ----------
static bool write_patch_bytes(void* target, const char* patch_hex,
                              uint32_t stub_size, bool is_ptr, void* return_ptr) {
    if (is_ptr) {
        uint8_t bytes[16] = {0};
        size_t n;
        if (stub_size >= 16) {
            if (!encode_ldr_lit_ret(bytes, (uint64_t)(uintptr_t)return_ptr)) return false;
            n = 16;
        } else {
            if (!encode_adrp_add_ret(bytes, (uint64_t)(uintptr_t)target,
                                     (uint64_t)(uintptr_t)return_ptr)) return false;
            n = 12;
        }
        if (n == 16) {
            uint32_t ret_i, ldr_i;
            memcpy(&ret_i, bytes + 4, 4);
            memcpy(&ldr_i, bytes + 0, 4);
            __atomic_store_n((uint32_t*)target + 1, ret_i, __ATOMIC_RELEASE);
            if ((((uintptr_t)target + 8) & 7) == 0) {
                uint64_t lit; memcpy(&lit, bytes + 8, 8);
                __atomic_store_n((uint64_t*)((uint8_t*)target + 8), lit, __ATOMIC_RELEASE);
            } else {
                uint32_t lit_lo, lit_hi;
                memcpy(&lit_lo, bytes + 8, 4); memcpy(&lit_hi, bytes + 12, 4);
                __atomic_store_n((uint32_t*)((uint8_t*)target + 8),  lit_hi, __ATOMIC_RELEASE);
                __atomic_store_n((uint32_t*)((uint8_t*)target + 12), lit_lo, __ATOMIC_RELEASE);
            }
            __atomic_store_n((uint32_t*)target, ldr_i, __ATOMIC_RELEASE);
        } else {
            uint32_t i0, i1, i2;
            memcpy(&i0, bytes + 0, 4); memcpy(&i1, bytes + 4, 4); memcpy(&i2, bytes + 8, 4);
            __atomic_store_n((uint32_t*)target + 2, i2, __ATOMIC_RELEASE);
            if (((uintptr_t)target & 7) == 0) {
                uint64_t pair; memcpy(&pair, bytes, 8);
                __atomic_store_n((uint64_t*)target, pair, __ATOMIC_RELEASE);
            } else {
                __atomic_store_n((uint32_t*)target + 1, i1, __ATOMIC_RELEASE);
                __atomic_store_n((uint32_t*)target + 0, i0, __ATOMIC_RELEASE);
            }
        }
        sys_icache_invalidate(target, n);
        __builtin_arm_isb(0xf);
        return memcmp(target, bytes, n) == 0;
    } else {
        size_t hex_len = strlen(patch_hex);
        if (hex_len == 0 || (hex_len % 2) != 0) return false;
        size_t n = hex_len / 2;
        if (n != 4 && n != 8) return false;

        alignas(8) uint8_t bytes[8] = {0};
        if (!hex2bytes_sized(patch_hex, bytes, sizeof(bytes))) return false;

        if (n == 8 && (((uintptr_t)target & 7) == 0)) {
            uint64_t v; memcpy(&v, bytes, 8);
            __atomic_store_n((uint64_t*)target, v, __ATOMIC_RELEASE);
        } else if (n == 8) {
            uint32_t hi; memcpy(&hi, bytes + 4, 4);
            __atomic_store_n((uint32_t*)target + 1, hi, __ATOMIC_RELEASE);
            uint32_t lo; memcpy(&lo, bytes, 4);
            __atomic_store_n((uint32_t*)target,     lo, __ATOMIC_RELEASE);
        } else {
            uint32_t v; memcpy(&v, bytes, 4);
            __atomic_store_n((uint32_t*)target, v, __ATOMIC_RELEASE);
        }
        sys_icache_invalidate(target, n);
        __builtin_arm_isb(0xf);
        return memcmp(target, bytes, n) == 0;
    }
}

// ---------- MachO live view ----------
struct StubSec { uint64_t vmaddr; uint32_t count; uint32_t stub_size; uint32_t ind_base; };
struct StrSec  { uint64_t addr; uint64_t size; };

struct MachO {
    char image_name[32];
    const uint8_t* bytes;
    uint64_t base_vmaddr, text_vmaddr, text_size;
    intptr_t slide;
    StrSec   strings[8]; int n_strings;
    const struct nlist_64* syms;
    const char* strs;
    uint32_t strsize, nsyms;
    const uint32_t* indirect;
    uint32_t nindirect;
    StubSec stubs[4]; int n_stubs;
};

struct macho_scan_ctx {
    MachO* m;
    const struct symtab_command*   symtab;
    const struct dysymtab_command* dysymtab;
    const struct segment_command_64* linkedit;
    uint64_t text_vmaddr, text_size;
};

static bool macho_scan_cb(const struct load_command* lc, void* c) {
    struct macho_scan_ctx* ctx = (struct macho_scan_ctx*)c;
    MachO* m = ctx->m;
    if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
        const struct segment_command_64* seg = (const struct segment_command_64*)lc;
        if (strncmp(seg->segname, SEG_LINKEDIT, 16) == 0) ctx->linkedit = seg;
        uint64_t secs_bytes = 0;
        if (!__builtin_mul_overflow((uint64_t)seg->nsects, (uint64_t)sizeof(struct section_64), &secs_bytes) &&
            sizeof(*seg) + secs_bytes <= lc->cmdsize) {
            const struct section_64* sec = (const struct section_64*)(seg + 1);
            for (uint32_t s = 0; s < seg->nsects; s++) {
                const char* sn = sec[s].sectname;
                if (strcmp(sn, "__text") == 0) {
                    ctx->text_vmaddr = sec[s].addr;
                    ctx->text_size   = sec[s].size;
                } else if (strcmp(sn, "__cstring") == 0 ||
                           strcmp(sn, "__objc_methname") == 0 ||
                           strcmp(sn, "__objc_classname") == 0) {
                    if (m->n_strings < 8) {
                        StrSec* ss = &m->strings[m->n_strings++];
                        ss->addr = sec[s].addr; ss->size = sec[s].size;
                    }
                } else if (strcmp(sn, "__stubs") == 0 || strcmp(sn, "__auth_stubs") == 0) {
                    if (m->n_stubs < 4) {
                        StubSec* sb = &m->stubs[m->n_stubs++];
                        sb->vmaddr = sec[s].addr; sb->ind_base = sec[s].reserved1;
                        uint32_t ss = sec[s].reserved2;
                        if (ss < 8 || ss > 32) ss = (strcmp(sn, "__auth_stubs") == 0) ? 16 : 12;
                        sb->stub_size = ss; sb->count = (uint32_t)(sec[s].size / ss);
                    }
                }
            }
        }
    } else if (lc->cmd == LC_SYMTAB) {
        ctx->symtab = (const struct symtab_command*)lc;
    } else if (lc->cmd == LC_DYSYMTAB) {
        ctx->dysymtab = (const struct dysymtab_command*)lc;
    }
    return true;
}

static bool load_macho_from_image(const ImageInfo* info, MachO* m) {
    memset(m, 0, sizeof(*m));
    m->bytes = (const uint8_t*)info->hdr;
    m->base_vmaddr = info->base_vmaddr;
    m->slide = info->slide;

    struct macho_scan_ctx ctx = {0};
    ctx.m = m;
    if (!walk_load_commands(info->hdr, macho_scan_cb, &ctx)) return false;

    m->text_vmaddr = ctx.text_vmaddr;
    m->text_size   = ctx.text_size;

    if (ctx.symtab && ctx.linkedit) {
        uint64_t sym_bytes = 0, sym_end_fo = 0, str_end_fo = 0;
        bool sym_ok = !__builtin_mul_overflow((uint64_t)ctx.symtab->nsyms,
                                               (uint64_t)sizeof(struct nlist_64),
                                               &sym_bytes) &&
                      !__builtin_add_overflow((uint64_t)ctx.symtab->symoff,
                                               sym_bytes, &sym_end_fo) &&
                      ctx.symtab->symoff >= ctx.linkedit->fileoff &&
                      sym_end_fo <= ctx.linkedit->fileoff + ctx.linkedit->filesize &&
                      !__builtin_add_overflow((uint64_t)ctx.symtab->stroff,
                                               (uint64_t)ctx.symtab->strsize,
                                               &str_end_fo) &&
                      ctx.symtab->stroff >= ctx.linkedit->fileoff &&
                      str_end_fo <= ctx.linkedit->fileoff + ctx.linkedit->filesize;
        if (sym_ok) {
            void* sym_p = fileoff_to_live(info, ctx.symtab->symoff);
            void* str_p = fileoff_to_live(info, ctx.symtab->stroff);
            if (sym_p && str_p &&
                ptr_readable_safe(sym_p, sym_bytes) &&
                ptr_readable_safe(str_p, ctx.symtab->strsize)) {
                m->syms = (const struct nlist_64*)sym_p;
                m->strs = (const char*)str_p;
                m->strsize = ctx.symtab->strsize;
                m->nsyms = ctx.symtab->nsyms;
            }
        }
    }
    if (ctx.dysymtab && ctx.linkedit) {
        uint64_t ind_bytes = 0, ind_end_fo = 0;
        bool ind_ok = !__builtin_mul_overflow((uint64_t)ctx.dysymtab->nindirectsyms,
                                               (uint64_t)sizeof(uint32_t),
                                               &ind_bytes) &&
                      !__builtin_add_overflow((uint64_t)ctx.dysymtab->indirectsymoff,
                                               ind_bytes, &ind_end_fo) &&
                      ctx.dysymtab->indirectsymoff >= ctx.linkedit->fileoff &&
                      ind_end_fo <= ctx.linkedit->fileoff + ctx.linkedit->filesize;
        if (ind_ok) {
            void* ind_p = fileoff_to_live(info, ctx.dysymtab->indirectsymoff);
            if (ind_p && ptr_readable_safe(ind_p, ind_bytes)) {
                m->indirect = (const uint32_t*)ind_p;
                m->nindirect = ctx.dysymtab->nindirectsyms;
            }
        }
    }
    return m->text_size > 0;
}

static uint64_t mem_stub_for(const MachO* m, const char* sym_name, uint32_t* out_size) {
    if (!m->indirect || !m->syms || !m->strs) return 0;
    for (int s = 0; s < m->n_stubs; s++) {
        const StubSec* sb = &m->stubs[s];
        for (uint32_t idx = 0; idx < sb->count; idx++) {
            uint32_t ii = sb->ind_base + idx;
            if (ii >= m->nindirect) break;
            uint32_t si = m->indirect[ii];
            if ((si & 0xC0000000) || si >= m->nsyms) continue;
            uint32_t strx = m->syms[si].n_un.n_strx;
            if (strx >= m->strsize) continue;
            if (strcmp(m->strs + strx, sym_name) == 0) {
                if (out_size) *out_size = sb->stub_size;
                return sb->vmaddr + (uint64_t)idx * sb->stub_size;
            }
        }
    }
    return 0;
}

static inline uint32_t insn_at(const MachO* m, uint64_t va) {
    if (va < m->text_vmaddr) return 0;
    uint64_t delta = va - m->text_vmaddr;
    if (m->text_size < 4) return 0;
    if (delta > m->text_size - 4) return 0;
    const uint8_t* p = m->bytes + (va - m->base_vmaddr);
    uint32_t v = 0;
    memcpy(&v, p, 4);
    return v;
}

static uint64_t find_func_start(const MachO* m, uint64_t pc) {
    uint64_t cur = pc, lo = m->text_vmaddr;
    for (int i = 0; i < 32; i++) {
        if (cur < lo + 4) break;
        cur -= 4;
        uint32_t insn = insn_at(m, cur);
        if ((insn & 0xFFC07FFF) == 0xA9807BFD) return cur;
        if (insn == 0xD503233F) return cur;
    }
    return 0;
}

static int str_lookup_all(const MachO* m, const char* sub, uint64_t* out, int max) {
    if (!sub || !sub[0] || !out || max <= 0) return 0;
    int found = 0; size_t slen = strlen(sub);
    for (int s = 0; s < m->n_strings && found < max; s++) {
        const StrSec* ss = &m->strings[s];
        if (!ss->size || ss->addr < m->base_vmaddr) continue;
        const uint8_t* base = m->bytes + (ss->addr - m->base_vmaddr);
        if (!ptr_readable_safe(base, (size_t)ss->size)) continue;
        for (size_t i = 0; i + slen + 1 <= ss->size && found < max; i++) {
            if (base[i + slen] == 0 && memcmp(base + i, sub, slen) == 0) {
                out[found++] = ss->addr + i;
                i += slen;
            }
        }
    }
    return found;
}

static int find_string_refs(const MachO* m, const ImageInfo* info,
                            uint64_t target_va, const char* tag) {
    if (!target_va) return 0;
    int found = 0;
    uint64_t lo = m->text_vmaddr & ~3ULL;
    uint64_t end = 0;
    if (__builtin_add_overflow(m->text_vmaddr, m->text_size, &end)) return 0;

    for (uint64_t pc = lo; pc + 16 <= end; pc += 4) {
        uint32_t insn0 = insn_at(m, pc);
        if ((insn0 & 0x9F000000) != 0x90000000) continue;
        uint32_t adrp_rd = insn0 & 0x1F;

        int64_t immlo = (int64_t)((insn0 >> 29) & 3);
        int64_t immhi = (int64_t)((insn0 >> 5) & 0x7FFFF);
        int64_t imm21 = (immhi << 2) | immlo;
        if (imm21 & (1LL << 20)) imm21 |= ~((1LL << 21) - 1);
        int64_t imm = imm21 << 12;

        uint64_t aligned_pc = pc & ~0xFFFULL;
        uint64_t base;
        if (imm >= 0) {
            if (__builtin_add_overflow(aligned_pc, (uint64_t)imm, &base)) continue;
        } else {
            uint64_t mag = (uint64_t)(-imm);
            if (aligned_pc < mag) continue;
            base = aligned_pc - mag;
        }

        for (int d = 4; d <= 12; d += 4) {
            uint32_t insn1 = insn_at(m, pc + d);
            uint32_t kind = insn1 & 0xFF800000;
            if (kind != 0x91000000 && kind != 0x91400000) continue;
            uint32_t add_rn = (insn1 >> 5) & 0x1F;
            if (add_rn != adrp_rd) continue;

            uint32_t imm12 = (insn1 >> 10) & 0xFFF;
            uint64_t off = (kind == 0x91400000) ? ((uint64_t)imm12 << 12) : (uint64_t)imm12;
            uint64_t target;
            if (__builtin_add_overflow(base, off, &target)) continue;
            if (target == target_va) {
                uint64_t fs;
                if (info && info->has_function_starts) {
                    uint64_t fn_rva = function_starts_containing(info, pc - m->base_vmaddr);
                    if (fn_rva == 0) break;
                    fs = fn_rva + m->base_vmaddr;
                } else {
                    fs = find_func_start(m, pc);
                    if (fs == 0) break;
                }
                found += add_slot(fs - m->base_vmaddr, m->image_name, tag, PATCH_RET, 4, false);
                break;
            }
        }
    }
    return found;
}

static int find_calls_to(const MachO* m, const ImageInfo* info,
                         uint64_t stub_va, const char* tag) {
    if (!stub_va) return 0;
    int found = 0;
    uint64_t lo = m->text_vmaddr & ~3ULL;
    uint64_t end = 0;
    if (__builtin_add_overflow(m->text_vmaddr, m->text_size, &end)) return 0;

    for (uint64_t pc = lo; pc + 4 <= end; pc += 4) {
        uint32_t insn = insn_at(m, pc);
        uint32_t op = insn & 0xFC000000;
        if (op != 0x94000000 && op != 0x14000000) continue;

        int64_t imm26 = (int64_t)(insn & 0x03FFFFFF);
        if (imm26 & 0x02000000LL) imm26 |= ~((1LL << 26) - 1);
        int64_t off = imm26 << 2;

        uint64_t target;
        if (off >= 0) {
            if (__builtin_add_overflow(pc, (uint64_t)off, &target)) continue;
        } else {
            uint64_t mag = (uint64_t)(-off);
            if (pc < mag) continue;
            target = pc - mag;
        }
        if (target == stub_va) {
            uint64_t fs;
            if (info && info->has_function_starts) {
                uint64_t fn_rva = function_starts_containing(info, pc - m->base_vmaddr);
                if (fn_rva == 0) continue;
                fs = fn_rva + m->base_vmaddr;
            } else {
                fs = find_func_start(m, pc);
                if (fs == 0) continue;
            }
            found += add_slot(fs - m->base_vmaddr, m->image_name, tag, PATCH_RET, 4, false);
        }
    }
    return found;
}

static int runtime_stub_rvas(const char* image_filter, const char* sym_name,
                             uint64_t* out, uint32_t* out_sizes, int max_out) {
    if (!sym_name || !out || max_out <= 0) return 0;
    int found = 0;
    uint32_t img_count = _dyld_image_count();

    for (uint32_t i = 0; i < img_count && found < max_out; i++) {
        const char* path = _dyld_get_image_name(i);
        if (!path || strncmp(path, "/usr/lib/", 9) == 0 || strncmp(path, "/System/", 8) == 0) continue;
        if (image_filter && !strstr(path, image_filter)) continue;

        const struct mach_header_64* hdr = (const struct mach_header_64*)_dyld_get_image_header(i);
        if (!hdr || hdr->magic != MH_MAGIC_64) continue;

        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        uint64_t base_vmaddr = 0;
        const struct symtab_command*   symtab = nullptr;
        const struct dysymtab_command* dysymtab = nullptr;
        const struct segment_command_64* linkedit = nullptr;

        const struct load_command* lc = (const struct load_command*)(hdr + 1);
        uint64_t rem = hdr->sizeofcmds;
        for (uint32_t j = 0; j < hdr->ncmds && rem >= sizeof(*lc); j++) {
            if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > rem) break;
            if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                const struct segment_command_64* seg = (const struct segment_command_64*)lc;
                if (seg->fileoff == 0 && seg->filesize > 0) base_vmaddr = seg->vmaddr;
                if (strcmp(seg->segname, SEG_LINKEDIT) == 0) linkedit = seg;
            } else if (lc->cmd == LC_SYMTAB)   symtab   = (const struct symtab_command*)lc;
            else if (lc->cmd == LC_DYSYMTAB)   dysymtab = (const struct dysymtab_command*)lc;
            rem -= lc->cmdsize;
            lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
        }
        if (!symtab || !dysymtab || !linkedit || !base_vmaddr) continue;
        if (symtab->nsyms == 0)           continue;
        if (symtab->strsize < 1)          continue;
        if (dysymtab->nindirectsyms == 0) continue;

        uint64_t link_start = linkedit->fileoff;
        uint64_t link_end = 0;
        if (__builtin_add_overflow(link_start, (uint64_t)linkedit->filesize, &link_end)) continue;
        if (link_end <= link_start) continue;

        uint64_t sym_bytes = 0, sym_end = 0;
        if (__builtin_mul_overflow((uint64_t)symtab->nsyms,
