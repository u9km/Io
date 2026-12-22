// ano_hook.mm — runtime memory patch (zero disk access on discovery & patch)
// Discovery: keywords/stubs/symtab read from live loaded images.
// Patch: vm_protect + memcpy + sys_icache_invalidate on live memory.
// Honest naming: verified (LC_FUNCTION_STARTS) / validated (prologue) / discovered (heuristic).
// Re-entrant init: atomic flag (no dispatch_once) — reinstall via anosdk_reinstall().

#import <Foundation/Foundation.h>
#import "PatchNonJB.h"
#import "log_overlay.h"
#include "chacha20.h"
#include "enc_offsets.h"

#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/vm_page_size.h>
#include <libkern/OSCacheControl.h>
#include <pthread.h>
#include <stdatomic.h>
#include <unistd.h>
#include <dispatch/dispatch.h>
#include <string.h>
#include <stdint.h>

static const char* PATCH_RET  = "C0035FD6";
static const char* PATCH_ZERO = "000080D2C0035FD6";

// ============================================================
// Slot table
// ============================================================
struct Slot {
    uint64_t    rva;
    char        image[32];
    char        tag[32];
    const char* patch;
    bool        done;
    bool        failed;
};
static Slot g_slots[512];
static int  g_slot_n = 0;
static pthread_mutex_t g_slots_lock = PTHREAD_MUTEX_INITIALIZER;

// ---- Installation state ----
typedef enum {
    INSTALL_NONE = 0,
    INSTALL_PARTIAL = 1,
    INSTALL_COMPLETE = 2,
    INSTALL_FAILED = 3
} install_state_t;

static _Atomic(install_state_t) g_install_state = INSTALL_NONE;
static _Atomic(bool) g_install_running = false;
static _Atomic bool  g_disc_anogs_done = false;
static _Atomic bool  g_disc_st_done    = false;

// ---- Honest classification counters ----
static _Atomic int g_count_verified   = 0;   // LC_FUNCTION_STARTS matched
static _Atomic int g_count_validated  = 0;   // prologue heuristic matched
static _Atomic int g_count_discovered = 0;   // heuristic failed, patched anyway

static int add_slot(uint64_t rva, const char* image, const char* tag, const char* patch) {
    if (!image || !tag || !patch || !patch[0]) return 0;
    if ((rva & 3ULL) != 0) return 0;

    pthread_mutex_lock(&g_slots_lock);
    int added = 0;
    bool found = false;
    for (int i = 0; i < g_slot_n; i++) {
        if (g_slots[i].rva == rva && strcmp(g_slots[i].image, image) == 0) {
            found = true;
            break;
        }
    }
    if (!found && g_slot_n < 512) {
        g_slots[g_slot_n].rva = rva;
        strlcpy(g_slots[g_slot_n].image, image, sizeof(g_slots[g_slot_n].image));
        strlcpy(g_slots[g_slot_n].tag, tag, sizeof(g_slots[g_slot_n].tag));
        g_slots[g_slot_n].patch = patch;
        g_slots[g_slot_n].done = false;
        g_slots[g_slot_n].failed = false;
        g_slot_n++;
        added = 1;
    }
    pthread_mutex_unlock(&g_slots_lock);
    return added;
}

static void decrypt_known(void) {
    uint32_t known[kOffsetsCount];
    memcpy(known, kEncOffsets, sizeof(known));
    chacha20_xor((uint8_t*)known, sizeof(known), kOffsetsKey, kOffsetsNonce);
    for (uint32_t i = 0; i < kOffsetsCount; i++) {
        add_slot(known[i], "anogs", "known14", PATCH_RET);
    }
    memset(known, 0, sizeof(known));
}

// ============================================================
// ImageInfo
// ============================================================
struct ImageInfo {
    const struct mach_header_64* hdr;
    uint64_t base_vmaddr;
    intptr_t slide;
    uint32_t ncmds;
    uint32_t sizeofcmds;
    bool     has_function_starts;
    bool     valid;
};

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

static bool walk_load_commands(const struct mach_header_64* hdr,
                               bool (*cb)(const struct load_command*, void*),
                               void* ctx)
{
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
        const struct load_command* lc =
            (const struct load_command*)((const uint8_t*)hdr + off);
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
            uint64_t vm_end = 0, file_end = 0;
            if (__builtin_add_overflow(seg->vmaddr, seg->vmsize, &vm_end)) return false;
            if (__builtin_add_overflow(seg->fileoff, seg->filesize, &file_end)) return false;
        }
        if (cb) { if (!cb(lc, ctx)) return false; }
        off += lc->cmdsize;
        remaining--;
    }
    return remaining == 0 && off == cmds_end;
}

struct img_scan_ctx {
    uint64_t base_vmaddr;
    bool     found_base;
    bool     found_fs;
};

static bool img_scan_cb(const struct load_command* lc, void* c) {
    struct img_scan_ctx* ctx = (struct img_scan_ctx*)c;
    if (lc->cmd == LC_SEGMENT_64) {
        const struct segment_command_64* seg = (const struct segment_command_64*)lc;
        if (seg->fileoff == 0 && seg->filesize > 0) {
            ctx->base_vmaddr = seg->vmaddr;
            ctx->found_base = true;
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
    out->slide = slide;
    out->ncmds = hdr->ncmds;
    out->sizeofcmds = hdr->sizeofcmds;
    out->has_function_starts = ctx.found_fs;
    out->valid = true;
    return true;
}

// ============================================================
// UUID + image lookup
// ============================================================
static bool get_image_uuid(const struct mach_header_64* hdr, uint8_t out[16]) {
    struct uuid_ctx { uint8_t uuid[16]; bool found; } u = {0, false};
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
        if (uuid && have_u) {
            memcpy(uuid, u, 16);
            return hdr;
        }
    }
    if (uuid && have_first_uuid) memcpy(uuid, first_uuid, 16);
    return first_match;
}

// ============================================================
// fileoff → live pointer (with post-readability check)
// ============================================================
static void* fileoff_to_live(const ImageInfo* info, uint64_t fileoff) {
    const struct mach_header_64* hdr = info->hdr;
    const struct load_command* lc = (const struct load_command*)(hdr + 1);
    uint64_t rem = hdr->sizeofcmds;
    for (uint32_t i = 0; i < hdr->ncmds && rem >= sizeof(*lc); i++) {
        if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > rem) break;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64* seg = (const struct segment_command_64*)lc;
            uint64_t seg_file_end = 0;
            if (__builtin_add_overflow(seg->fileoff, seg->filesize, &seg_file_end)) continue;
            if (fileoff >= seg->fileoff && fileoff < seg_file_end) {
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

// ============================================================
// RVA → live pointer, exec segment check
// ============================================================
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

    while (remaining > 0 && off + sizeof(struct load_command) <= cmds_end) {
        if (lc->cmdsize < sizeof(struct load_command)) break;
        if (off + lc->cmdsize > cmds_end) break;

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

// ============================================================
// Instruction classification
// ============================================================
static bool insn_not_garbage(uint32_t insn) {
    if (insn == 0x00000000 || insn == 0xFFFFFFFF) return false;
    return true;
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

static bool in_function_starts(const ImageInfo* info, uint64_t rva) {
    if (!info || !info->valid || !info->has_function_starts) return false;

    struct fs_ctx { uint32_t dataoff; uint32_t datasize; bool found; } fs = {0, 0, false};
    auto cb = [](const struct load_command* lc, void* c) -> bool {
        struct fs_ctx* f = (struct fs_ctx*)c;
        if (lc->cmd == LC_FUNCTION_STARTS) {
            const struct linkedit_data_command* ld = (const struct linkedit_data_command*)lc;
            f->dataoff = ld->dataoff;
            f->datasize = ld->datasize;
            f->found = true;
        }
        return true;
    };
    if (!walk_load_commands(info->hdr, cb, &fs) || !fs.found) return false;
    if (fs.datasize == 0) return false;

    const uint8_t* p = (const uint8_t*)fileoff_to_live(info, fs.dataoff);
    if (!p) return false;
    if (!ptr_readable_safe(p, fs.datasize)) return false;

    const uint8_t* end = p + fs.datasize;
    uint64_t addr = 0;
    while (p < end) {
        uint64_t delta = 0;
        int shift = 0;
        while (p < end) {
            uint8_t byte = *p++;
            delta |= (uint64_t)(byte & 0x7F) << shift;
            if ((byte & 0x80) == 0) break;
            shift += 7;
            if (shift > 63) return false;
        }
        if (delta == 0) break;
        addr += delta;
        if (addr == rva) return true;
        if (addr > rva) return false;
    }
    return false;
}

// ============================================================
// patch_live_bytes
// ============================================================
static bool patch_live_bytes(void* target, const char* patch_hex) {
    if (!target || !patch_hex) return false;
    if (((uintptr_t)target & 3) != 0) return false;

    size_t hex_len = strlen(patch_hex);
    if (hex_len == 0 || (hex_len % 2) != 0) return false;
    size_t n = hex_len / 2;
    if (n > 16) return false;

    uint8_t bytes[16] = {0};
    if (!hex2bytes(patch_hex, bytes, sizeof(bytes))) return false;

    uintptr_t addr = (uintptr_t)target;
    uintptr_t page_start = addr & ~(uintptr_t)(PAGE_SIZE - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow(addr, (uintptr_t)n, &end)) return false;
    size_t span = ((end - page_start) + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1);

    kern_return_t kr = vm_protect(mach_task_self(), page_start, span, false,
                                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) return false;

    memcpy(target, bytes, n);
    sys_icache_invalidate(target, n);

    vm_protect(mach_task_self(), page_start, span, false,
               VM_PROT_READ | VM_PROT_EXECUTE);

    return memcmp(target, bytes, n) == 0;
}

// ============================================================
// MachO — live view
// ============================================================
struct StubSec { uint64_t vmaddr; uint32_t count; uint32_t stub_size; uint32_t ind_base; };
struct StrSec  { uint64_t addr; uint64_t size; };

struct MachO {
    char image_name[32];
    const uint8_t* bytes;
    uint64_t base_vmaddr;
    intptr_t slide;
    uint64_t text_vmaddr, text_size;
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
        if (strncmp(seg->segname, SEG_LINKEDIT, 16) == 0) {
            ctx->linkedit = seg;
        }
        uint64_t secs_bytes = 0;
        if (!__builtin_mul_overflow((uint64_t)seg->nsects, (uint64_t)sizeof(struct section_64), &secs_bytes) &&
            sizeof(*seg) + secs_bytes <= lc->cmdsize) {
            const struct section_64* sec = (const struct section_64*)(seg + 1);
            for (uint32_t s = 0; s < seg->nsects; s++) {
                const char* sn = sec[s].sectname;
                if (strcmp(sn, "__text") == 0) {
                    ctx->text_vmaddr = sec[s].addr;
                    ctx->text_size = sec[s].size;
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
    if (delta + 4 > m->text_size) return 0;
    const uint8_t* p = (const uint8_t*)m->bytes + (va - m->base_vmaddr);
    uint32_t v = 0;
    memcpy(&v, p, 4);
    return v;
}

static uint64_t find_func_start(const MachO* m, uint64_t pc) {
    uint64_t cur = pc, lo = m->text_vmaddr;
    for (int i = 0; i < 128; i++) {
        if (cur < lo + 4) break;
        cur -= 4;
        uint32_t insn = insn_at(m, cur);
        if ((insn & 0xFFC07FFF) == 0xA9807BFD || insn == 0xD503233F) return cur;
    }
    return 0;
}

static int str_lookup_all(const MachO* m, const char* sub, uint64_t* out, int max) {
    if (!sub || !sub[0] || !out || max <= 0) return 0;
    int found = 0; size_t slen = strlen(sub);
    for (int s = 0; s < m->n_strings && found < max; s++) {
        const StrSec* ss = &m->strings[s];
        if (!ss->size || ss->addr < m->base_vmaddr) continue;
        const uint8_t* base = (const uint8_t*)m->bytes + (ss->addr - m->base_vmaddr);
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

static int find_string_refs(const MachO* m, uint64_t target_va, const char* tag) {
    if (!target_va) return 0;
    int found = 0;
    uint64_t lo = m->text_vmaddr & ~3ULL;
    uint64_t end = m->text_vmaddr + m->text_size;
    for (uint64_t pc = lo; pc + 12 <= end; pc += 4) {
        uint32_t insn0 = insn_at(m, pc);
        if ((insn0 & 0x9F000000) != 0x90000000) continue;
        uint64_t immlo = (insn0 >> 29) & 3, immhi = (insn0 >> 5) & 0x7FFFF;
        int64_t imm21 = (int64_t)((immhi << 2) | immlo);
        int64_t imm = imm21 << 12;
        if (imm & (1LL << 32)) imm |= ~((1LL << 33) - 1);
        uint64_t base = (pc & ~0xFFFULL) + (uint64_t)imm;
        for (int d = 4; d <= 12; d += 4) {
            uint32_t insn1 = insn_at(m, pc + d);
            uint32_t kind = insn1 & 0xFF800000;
            if (kind == 0x91000000 || kind == 0x91400000) {
                uint32_t imm12 = (insn1 >> 10) & 0xFFF;
                uint64_t off = (kind == 0x91400000) ? ((uint64_t)imm12 << 12) : (uint64_t)imm12;
                if (base + off == target_va) {
                    uint64_t fs = find_func_start(m, pc);
                    if (fs) found += add_slot(fs - m->text_vmaddr, m->image_name, tag, PATCH_RET);
                    break;
                }
            }
        }
    }
    return found;
}

static int find_calls_to(const MachO* m, uint64_t stub_va, const char* tag) {
    if (!stub_va) return 0;
    int found = 0;
    uint64_t lo = m->text_vmaddr & ~3ULL;
    uint64_t end = m->text_vmaddr + m->text_size;
    for (uint64_t pc = lo; pc + 4 <= end; pc += 4) {
        uint32_t insn = insn_at(m, pc);
        uint32_t op = insn & 0xFC000000;
        if (op != 0x94000000 && op != 0x14000000) continue;
        int32_t imm26 = (int32_t)(insn & 0x03FFFFFF);
        if (imm26 & 0x02000000) imm26 |= (int32_t)0xFC000000;
        uint64_t target = 0;
        if (__builtin_add_overflow(pc, (uint64_t)((int64_t)imm26 << 2), &target)) continue;
        if (target == stub_va) {
            uint64_t fs = find_func_start(m, pc);
            if (fs) found += add_slot(fs - m->text_vmaddr, m->image_name, tag, PATCH_RET);
        }
    }
    return found;
}

// ============================================================
// runtime_stub_rvas — memory only
// ============================================================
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
        uint64_t text_vmaddr = 0;
        const struct symtab_command* symtab = nullptr;
        const struct dysymtab_command* dysymtab = nullptr;
        const struct segment_command_64* linkedit = nullptr;

        const struct load_command* lc = (const struct load_command*)(hdr + 1);
        uint64_t rem = hdr->sizeofcmds;
        for (uint32_t j = 0; j < hdr->ncmds && rem >= sizeof(*lc); j++) {
            if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > rem) break;
            if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                const struct segment_command_64* seg = (const struct segment_command_64*)lc;
                if (strcmp(seg->segname, SEG_TEXT) == 0) text_vmaddr = seg->vmaddr;
                if (strcmp(seg->segname, SEG_LINKEDIT) == 0) linkedit = seg;
            } else if (lc->cmd == LC_SYMTAB) symtab = (const struct symtab_command*)lc;
            else if (lc->cmd == LC_DYSYMTAB) dysymtab = (const struct dysymtab_command*)lc;
            rem -= lc->cmdsize;
            lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
        }
        if (!symtab || !dysymtab || !linkedit || !text_vmaddr) continue;

        uint64_t link_start = linkedit->fileoff;
        uint64_t link_end = 0;
        if (__builtin_add_overflow(link_start, (uint64_t)linkedit->filesize, &link_end)) continue;
        if (link_end <= link_start) continue;

        uint64_t sym_bytes = 0, sym_end = 0;
        if (__builtin_mul_overflow((uint64_t)symtab->nsyms, (uint64_t)sizeof(struct nlist_64), &sym_bytes)) continue;
        if (__builtin_add_overflow((uint64_t)symtab->symoff, sym_bytes, &sym_end)) continue;
        if (symtab->symoff < link_start || sym_end > link_end) continue;

        uint64_t str_end = 0;
        if (__builtin_add_overflow((uint64_t)symtab->stroff, (uint64_t)symtab->strsize, &str_end)) continue;
        if (symtab->stroff < link_start || str_end > link_end) continue;

        uint64_t ind_bytes = 0, ind_end = 0;
        if (__builtin_mul_overflow((uint64_t)dysymtab->nindirectsyms, (uint64_t)sizeof(uint32_t), &ind_bytes)) continue;
        if (__builtin_add_overflow((uint64_t)dysymtab->indirectsymoff, ind_bytes, &ind_end)) continue;
        if (dysymtab->indirectsymoff < link_start || ind_end > link_end) continue;

        uintptr_t lbase = 0;
        if (__builtin_add_overflow((uintptr_t)linkedit->vmaddr, (uintptr_t)slide, &lbase)) continue;

        const struct nlist_64* syms = (const struct nlist_64*)
            (lbase + ((uint64_t)symtab->symoff - link_start));
        const char* strs = (const char*)(lbase + ((uint64_t)symtab->stroff - link_start));
        const uint32_t* indirect = (const uint32_t*)
            (lbase + ((uint64_t)dysymtab->indirectsymoff - link_start));

        rem = hdr->sizeofcmds;
        lc = (const struct load_command*)(hdr + 1);
        for (uint32_t j = 0; j < hdr->ncmds && found < max_out && rem >= sizeof(*lc); j++) {
            if (lc->cmdsize < sizeof(*lc) || lc->cmdsize > rem) break;
            if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                const struct segment_command_64* seg = (const struct segment_command_64*)lc;
                if (sizeof(*seg) + (uint64_t)seg->nsects * sizeof(struct section_64) > lc->cmdsize) {
                    rem -= lc->cmdsize;
                    lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
                    continue;
                }
                const struct section_64* sec = (const struct section_64*)(seg + 1);
                for (uint32_t s = 0; s < seg->nsects && found < max_out; s++) {
                    const char* sn = sec[s].sectname;
                    if (strcmp(sn, "__stubs") != 0 && strcmp(sn, "__auth_stubs") != 0) continue;
                    uint32_t ss = sec[s].reserved2;
                    if (ss < 8 || ss > 32) ss = (strcmp(sn, "__auth_stubs") == 0) ? 16 : 12;
                    uint32_t cnt = (uint32_t)(sec[s].size / ss);
                    for (uint32_t k = 0; k < cnt && found < max_out; k++) {
                        uint32_t ii = sec[s].reserved1 + k;
                        if (ii >= dysymtab->nindirectsyms) break;
                        uint32_t si = indirect[ii];
                        if ((si & 0xC0000000) || si >= symtab->nsyms) continue;
                        uint32_t strx = syms[si].n_un.n_strx;
                        if (strx >= symtab->strsize) continue;
                        if (strcmp(strs + strx, sym_name) != 0) continue;
                        uint64_t va = sec[s].addr + (uint64_t)k * ss;
                        if (va >= text_vmaddr) {
                            if (out_sizes) out_sizes[found] = ss;
                            out[found++] = va - text_vmaddr;
                        }
                    }
                }
            }
            rem -= lc->cmdsize;
            lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
        }
    }
    return found;
}

// ============================================================
// Keyword / import lists
// ============================================================
static const char* kStrKeywords[] = {
    "TuringShieldWrapper", "TuringShield", "ReportAntiCheat", "AntiCheat",
    "SecItemCopyMatching", "SecItemAdd", "Keychain", "keychain",
    "deviceId", "DeviceID", "device_id",
    "signature", "Signature",
    "SHA256", "SHA-256", "sha256", "sha-256",
    "SHA1", "SHA-1", "sha1", "sha-1",
    "MD5", "md5",
    "AFK", "afk", "IdleCheck", "idle_check",
    "abandon", "Abandon", "desert", "Desert",
    "quitGame", "leaveMatch",
};

static const char* kStubSymbols[] = {
    "_SecItemCopyMatching", "_SecItemAdd", "_SecItemDelete", "_SecItemUpdate",
    "_SecKeyCreateRandomKey", "_SecKeyCopyExternalRepresentation",
    "_CC_MD5", "_CC_SHA1", "_CC_SHA256", "_CC_SHA512",
    "_CCCrypt", "_CCCryptorCreate",
};

static const char* kAnoSDKNames[] = {
    "_AnoSDKGetReportData", "_AnoSDKGetReportData2", "_AnoSDKGetReportData3",
    "_AnoSDKGetReportData4", "_AnoSDKOnRecvSignature",
    "_AnoSDKDelReportData", "_AnoSDKDelReportData3", "_AnoSDKDelReportData4",
    "_AnoSDKSetUserInfo", "_AnoSDKSetUserInfoWithLicense",
    "_AnoSDKOnPause", "_AnoSDKOnResume", "_AnoSDKRegistInfoListener",
    "_AnoSDKFree", "_AnoSDKInit", "_AnoSDKInitEx", "_AnoSDKOnRecvData",
    "_AnoSDKIoctl", "_AnoSDKIoctlOld",
};

static const char* kImportNames[] = {
    "_ptrace", "_vm_read", "_vm_read_overwrite",
    "_vm_region_64", "_vm_region_recurse_64", "_mach_vm_region_recurse",
    "_task_info", "_pid_for_task", "_task_get_special_port",
    "_getmntinfo", "_proc_regionfilename", "_dladdr",
};

// ============================================================
// Discovery — memory only
// ============================================================
static void discover_anogs_live(const MachO* m) {
    int str_hits = 0, stub_hits = 0;

    for (size_t i = 0; i < sizeof(kStrKeywords) / sizeof(kStrKeywords[0]); i++) {
        uint64_t vas[16];
        int n = str_lookup_all(m, kStrKeywords[i], vas, 16);
        for (int j = 0; j < n; j++) str_hits += find_string_refs(m, vas[j], kStrKeywords[i]);
    }
    for (size_t i = 0; i < sizeof(kStubSymbols) / sizeof(kStubSymbols[0]); i++) {
        uint32_t stub_sz = 0;
        uint64_t sva = mem_stub_for(m, kStubSymbols[i], &stub_sz);
        if (sva) stub_hits += find_calls_to(m, sva, kStubSymbols[i]);
    }
    for (size_t i = 0; i < sizeof(kImportNames) / sizeof(kImportNames[0]); i++) {
        uint32_t stub_sz = 0;
        uint64_t sva = mem_stub_for(m, kImportNames[i], &stub_sz);
        if (sva) {
            const char* p = (stub_sz >= 8) ? PATCH_ZERO : PATCH_RET;
            add_slot(sva - m->text_vmaddr, "anogs", kImportNames[i], p);
        }
    }
    HUDLog('I', "anogs discovery (live): %d str + %d stub", str_hits, stub_hits);
}

static void discover_st_live(void) {
    uint32_t img_count = _dyld_image_count();
    for (size_t i = 0; i < sizeof(kImportNames) / sizeof(kImportNames[0]); i++) {
        for (uint32_t j = 0; j < img_count; j++) {
            const char* p = _dyld_get_image_name(j);
            if (!p || strncmp(p, "/usr/lib/", 9) == 0 || strncmp(p, "/System/", 8) == 0) continue;
            const char* base = strrchr(p, '/');
            base = base ? base + 1 : p;
            uint64_t rvas[4];
            uint32_t sizes[4] = {0};
            int n = runtime_stub_rvas(base, kImportNames[i], rvas, sizes, 4);
            for (int k = 0; k < n; k++)
                add_slot(rvas[k], base, kImportNames[i], (sizes[k] >= 8) ? PATCH_ZERO : PATCH_RET);
        }
    }
    for (size_t i = 0; i < sizeof(kAnoSDKNames) / sizeof(kAnoSDKNames[0]); i++) {
        uint64_t rvas[4];
        uint32_t sizes[4] = {0};
        int n = runtime_stub_rvas("ShadowTrackerExtra", kAnoSDKNames[i], rvas, sizes, 4);
        for (int k = 0; k < n; k++)
            add_slot(rvas[k], "ShadowTrackerExtra", kAnoSDKNames[i], (sizes[k] >= 8) ? PATCH_ZERO : PATCH_RET);
    }
    HUDLog('I', "ST discovery: %d total slots so far", g_slot_n);
}

// ============================================================
// install_all
// ============================================================
static void install_all(void) {
    decrypt_known();
    HUDLog('I', "runtime patch: %d known slots, polling...", g_slot_n);

    int last_ok = -1, last_fail = -1, last_pend = -1;
    int final_ok = 0, final_fail = 0, final_pend = 0;

    for (int round = 0; round < 600; round++) {
        // Discovery from anogs once loaded
        if (!atomic_load_explicit(&g_disc_anogs_done, memory_order_acquire)) {
            uint8_t uuid[16] = {0};
            void* hdr = find_loaded_image("anogs", uuid);
            if (hdr) {
                ImageInfo info;
                if (get_image_info(hdr, &info)) {
                    MachO anogs;
                    if (load_macho_from_image(&info, &anogs)) {
                        discover_anogs_live(&anogs);
                        atomic_store_explicit(&g_disc_anogs_done, true, memory_order_release);
                    }
                }
            }
        }
        // Discovery from ShadowTrackerExtra
        if (!atomic_load_explicit(&g_disc_st_done, memory_order_acquire)) {
            uint8_t uuid[16] = {0};
            void* hdr = find_loaded_image("ShadowTrackerExtra", uuid);
            if (hdr) {
                ImageInfo info;
                if (get_image_info(hdr, &info)) {
                    discover_st_live();
                    atomic_store_explicit(&g_disc_st_done, true, memory_order_release);
                }
            }
        }

        pthread_mutex_lock(&g_slots_lock);

        for (int i = 0; i < g_slot_n; i++) {
            if (g_slots[i].done) continue;

            uint8_t uuid[16] = {0};
            void* header = find_loaded_image(g_slots[i].image, uuid);
            if (!header) continue;

            ImageInfo info;
            if (!get_image_info(header, &info)) continue;

            bool exec = false, in_any = false;
            void* target = rva_to_live(&info, g_slots[i].rva, &exec, &in_any);
            if (!target) continue;

            if (!exec) {
                g_slots[i].done = true; g_slots[i].failed = true;
                HUDLog('E', "NOEXEC [%s] 0x%llx [%s] in_any=%d",
                       g_slots[i].image, g_slots[i].rva, g_slots[i].tag, in_any);
                continue;
            }
            if (!ptr_readable_safe(target, 4)) {
                g_slots[i].done = true; g_slots[i].failed = true;
                HUDLog('E', "UNMAP  [%s] 0x%llx [%s]",
                       g_slots[i].image, g_slots[i].rva, g_slots[i].tag);
                continue;
            }

            uint32_t insn = 0;
            memcpy(&insn, target, 4);
            if (!insn_not_garbage(insn)) {
                g_slots[i].done = true; g_slots[i].failed = true;
                HUDLog('E', "BADINS [%s] 0x%llx [%s] insn=0x%08x",
                       g_slots[i].image, g_slots[i].rva, g_slots[i].tag, insn);
                continue;
            }

            bool in_fs = in_function_starts(&info, g_slots[i].rva);
            bool heuristic = heuristic_func_start(insn);
            const char* proof = in_fs ? "verified" :
                                (heuristic ? "validated" : "discovered");

            if (!in_fs && !heuristic) {
                HUDLog('W', "UNVERIFIED [%s] 0x%llx [%s] insn=0x%08x",
                       g_slots[i].image, g_slots[i].rva, g_slots[i].tag, insn);
            }

            if (patch_live_bytes(target, g_slots[i].patch)) {
                g_slots[i].done = true;
                if (in_fs)         atomic_fetch_add(&g_count_verified, 1);
                else if (heuristic) atomic_fetch_add(&g_count_validated, 1);
                else                atomic_fetch_add(&g_count_discovered, 1);
                HUDLog('O', "PATCH  [%s] 0x%llx [%s] insn=0x%08x proof=%s",
                       g_slots[i].image, g_slots[i].rva, g_slots[i].tag, insn, proof);
            } else {
                g_slots[i].done = true; g_slots[i].failed = true;
                HUDLog('E', "FAIL   [%s] 0x%llx [%s]",
                       g_slots[i].image, g_slots[i].rva, g_slots[i].tag);
            }
        }

        int done_ok = 0, done_fail = 0, pending = 0;
        for (int i = 0; i < g_slot_n; i++) {
            if (!g_slots[i].done) pending++;
            else if (g_slots[i].failed) done_fail++;
            else done_ok++;
        }
        pthread_mutex_unlock(&g_slots_lock);

        final_ok = done_ok; final_fail = done_fail; final_pend = pending;

        if (done_ok != last_ok || done_fail != last_fail || pending != last_pend) {
            if (round < 5 || round % 20 == 0) {
                HUDLog('I', "round %d: ok=%d fail=%d pending=%d",
                       round, done_ok, done_fail, pending);
            }
            last_ok = done_ok; last_fail = done_fail; last_pend = pending;
        }

        if (pending == 0) {
            install_state_t st;
            if (done_fail == 0 && done_ok > 0) st = INSTALL_COMPLETE;
            else if (done_ok > 0)              st = INSTALL_PARTIAL;
            else                               st = INSTALL_FAILED;
            atomic_store_explicit(&g_install_state, st, memory_order_release);

            const char* st_s = (st == INSTALL_COMPLETE) ? "COMPLETE" :
                               (st == INSTALL_PARTIAL) ? "PARTIAL" : "FAILED";
            HUDLog(st == INSTALL_COMPLETE ? 'O' : 'W',
                   "===== %s: ok=%d fail=%d pending=0 =====",
                   st_s, done_ok, done_fail);
            break;
        }
        usleep(500 * 1000);
    }

    // Timeout path — ensure state is set (was NONE if we exited by loop end)
    if (atomic_load_explicit(&g_install_state, memory_order_acquire) == INSTALL_NONE) {
        install_state_t st;
        if (final_ok > 0 && final_fail == 0) st = INSTALL_PARTIAL;
        else if (final_ok > 0)               st = INSTALL_PARTIAL;
        else                                  st = INSTALL_FAILED;
        atomic_store_explicit(&g_install_state, st, memory_order_release);
        HUDLog('W', "===== TIMEOUT: ok=%d fail=%d pending=%d state=%s =====",
               final_ok, final_fail, final_pend,
               st == INSTALL_PARTIAL ? "PARTIAL" : "FAILED");
    }

    HUDLog('I', "===== verified=%d validated=%d discovered=%d =====",
           atomic_load(&g_count_verified),
           atomic_load(&g_count_validated),
           atomic_load(&g_count_discovered));
}

// ============================================================
// Public API
// ============================================================
extern "C" void install_anosdk_hooks(void) {
    bool expected = false;
    if (!atomic_compare_exchange_strong_explicit(&g_install_running, &expected, true,
                                                  memory_order_acq_rel,
                                                  memory_order_acquire)) return;
    atomic_store_explicit(&g_install_state, INSTALL_NONE, memory_order_release);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        install_all();
        atomic_store_explicit(&g_install_running, false, memory_order_release);
    });
}

extern "C" void anosdk_reinstall(void) {
    atomic_store_explicit(&g_install_running, false, memory_order_release);
    install_anosdk_hooks();
}

extern "C" bool anosdk_hooks_active(void) {
    return atomic_load_explicit(&g_install_state, memory_order_acquire) == INSTALL_COMPLETE;
}

extern "C" void anosdk_force_restart(void) {
    HUDLog('W', "force exit");
    exit(0);
}

__attribute__((constructor))
static void ano_ctor(void) { install_anosdk_hooks(); }
