// ano_hook.mm — iOS arm64 non-jailbroken — v20
// Fixes over v19:
//   [1]  rva_to_live / patch_bl_calls_in_image: explicit va + slide, bounds check
//   [2]  patch_bl_calls_in_image: 4-byte patches (MOV W0,#0 / MOVN W0,#0) —
//        v19 wrote 8 bytes and stomped the instruction after BL, breaking flow
//   [3]  patch_bl_calls_in_image: text_base bounds check (lo >= base_vmaddr)
//   [4]  decode_stub_got: ADRP+LDR target readability check (was missing)
//   [5]  mem_stub_for / runtime_stub_rvas: verify string null-terminated within strsize
//   [6]  find_loaded_image: prefer exact basename match over prefix.dylib
//   [7]  install_all: minimal mutex hold (snapshot slot → unlock → patch → relock)
//   [8]  g_count_skipped: actually incremented (was always 0)
//   [9]  HUDLog / diag_bc called outside g_slots_lock
//   [10] load_macho_from_image: verify linkedit fileoff+offset <= fileoff+vmsize
//   [11] 8-byte unaligned write: suspend other threads during the 2×4B window

#import <Foundation/Foundation.h>
#import "log_overlay.h"
#import "crash_diagnostics.h"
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
#include <stdarg.h>
#include <stdlib.h>

#define ARRAYSIZE(x) (sizeof(x) / sizeof((x)[0]))
#define MAX_SUSPEND_THREADS 64

// ---------- Patch byte constants ----------
static const char* PATCH_RET      = "C0035FD6";              // RET (4B)
static const char* PATCH_ZERO     = "000080D2C0035FD6";      // MOVZ X0,#0 ; RET (8B)
static const char* PATCH_MINUS1   = "00008012C0035FD6";      // MOVN W0,#0 ; RET (8B) → W0 = -1
static const char* PATCH_BL_W0_0  = "00008052";              // MOV W0,#0 (4B, for BL sites)
static const char* PATCH_BL_W0_M1 = "00008012";              // MOVN W0,#0 (4B, for BL sites)

// ---------- Fake functions ----------
extern "C" uint64_t ano_fake_return_zero(void) { return 0; }

static uint8_t g_safe_report[4096] __attribute__((aligned(16))) = {0};

extern "C" void* ano_fake_get_report_data(void* out_size) {
    uintptr_t p = (uintptr_t)out_size;
    if (p > 0x100000 && p < 0x7000000000ULL) {
        *(size_t*)out_size = 0;
    }
    return g_safe_report;
}

extern "C" int ano_fake_vm_read(uint32_t task, uintptr_t addr, size_t size,
                                 uintptr_t* out_data, uint32_t* out_cnt) {
    if (size == 0 || size > 65536) return 5;
    void* buf = calloc(1, size);
    if (!buf) return 5;
    if (out_data) *out_data = (uintptr_t)buf;
    if (out_cnt)  *out_cnt  = (uint32_t)size;
    return 0;
}

extern "C" int ano_fake_vm_read_overwrite(uint32_t task, uintptr_t addr, size_t size,
                                           uintptr_t buffer, uintptr_t* out_size) {
    if (size == 0 || size > 65536) return 5;
    if (buffer) memset((void*)buffer, 0, size);
    if (out_size) *out_size = size;
    return 0;
}

// ---------- diagnostics ----------
static std::atomic<uint64_t> g_diag_seq{0};
static inline void diag_bc(const char* level, const char* fmt, ...) {
    char buf[192];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    uint64_t seq = g_diag_seq.fetch_add(1, std::memory_order_relaxed) + 1;
    CrashDiag_RecordBreadcrumb(seq, level, "install", buf);
}

// ---------- slot table ----------
#define SLOT_CAP 4096
struct Slot {
    uint64_t    rva;
    char        image[32];
    char        tag[32];
    const char* patch;
    uint32_t    stub_size;
    bool        is_stub;
    bool        done;
    bool        failed;
};
static Slot            g_slots[SLOT_CAP];
static int             g_slot_n = 0;
static int             g_slot_overflow = 0;
static pthread_mutex_t g_slots_lock = PTHREAD_MUTEX_INITIALIZER;

typedef enum {
    INSTALL_NONE = 0, INSTALL_PARTIAL = 1,
    INSTALL_COMPLETE = 2, INSTALL_FAILED = 3
} install_state_t;

static std::atomic<install_state_t> g_install_state{INSTALL_NONE};
static std::atomic<bool> g_install_running{false};
static std::atomic<bool> g_disc_anogs_done{false};
static std::atomic<bool> g_disc_st_done{false};
static std::atomic<int>  g_count_got{0};
static std::atomic<int>  g_count_inline{0};
static std::atomic<int>  g_count_bl{0};
static std::atomic<int>  g_count_skipped{0};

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

// ---------- [11] thread suspend for 8B unaligned write ----------
static bool suspend_other_threads(thread_act_array_t* out_thr,
                                  mach_msg_type_number_t* out_cnt) {
    *out_thr = NULL; *out_cnt = 0;
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t count = 0;
    kern_return_t kr = task_threads(mach_task_self(), &threads, &count);
    if (kr != KERN_SUCCESS) return false;
    if (count == 0) {
        vm_deallocate(mach_task_self(), (vm_address_t)threads, 0);
        return true;
    }
    if (count > MAX_SUSPEND_THREADS) {
        vm_deallocate(mach_task_self(), (vm_address_t)threads,
                      count * sizeof(thread_act_t));
        return false;
    }
    thread_t self = mach_thread_self();
    for (mach_msg_type_number_t i = 0; i < count; i++) {
        if (threads[i] == self) continue;
        struct thread_basic_info tbi;
        mach_msg_type_number_t tbi_cnt = THREAD_BASIC_INFO_COUNT;
        if (thread_info(threads[i], THREAD_BASIC_INFO,
                        (thread_info_t)&tbi, &tbi_cnt) != KERN_SUCCESS) continue;
        if (tbi.suspend_count != 0) continue;  // already suspended by someone else
        if (thread_suspend(threads[i]) != KERN_SUCCESS) {
            // Rollback
            for (mach_msg_type_number_t j = 0; j < i; j++) {
                if (threads[j] != self) {
                    struct thread_basic_info tbi2;
                    mach_msg_type_number_t c2 = THREAD_BASIC_INFO_COUNT;
                    if (thread_info(threads[j], THREAD_BASIC_INFO,
                                    (thread_info_t)&tbi2, &c2) == KERN_SUCCESS &&
                        tbi2.suspend_count > 0)
                        thread_resume(threads[j]);
                }
            }
            for (mach_msg_type_number_t j = 0; j < count; j++)
                mach_port_deallocate(mach_task_self(), threads[j]);
            vm_deallocate(mach_task_self(), (vm_address_t)threads,
                          count * sizeof(thread_act_t));
            mach_port_deallocate(mach_task_self(), self);
            return false;
        }
    }
    mach_port_deallocate(mach_task_self(), self);
    *out_thr = threads;
    *out_cnt = count;
    return true;
}

static void resume_and_free_threads(thread_act_array_t thr,
                                    mach_msg_type_number_t cnt) {
    if (!thr) return;
    thread_t self = mach_thread_self();
    for (mach_msg_type_number_t i = 0; i < cnt; i++) {
        if (thr[i] != self) thread_resume(thr[i]);
    }
    mach_port_deallocate(mach_task_self(), self);
    for (mach_msg_type_number_t i = 0; i < cnt; i++)
        mach_port_deallocate(mach_task_self(), thr[i]);
    vm_deallocate(mach_task_self(), (vm_address_t)thr, cnt * sizeof(thread_act_t));
}

// ---------- decode_stub_got: [4] ADRP+LDR readability check ----------
static uint64_t decode_stub_got(uint64_t stub_va) {
    if (!ptr_readable_safe((void*)stub_va, 12)) return 0;
    uint32_t i0, i1, i2;
    memcpy(&i0, (void*)stub_va, 4);
    memcpy(&i1, (void*)(stub_va + 4), 4);
    memcpy(&i2, (void*)(stub_va + 8), 4);

    // Pattern A: NOP + LDR literal + BR
    if (i0 == 0xD503201Fu && (i1 & 0xFF000000u) == 0x58000000u) {
        uint32_t ldr_rt = i1 & 0x1Fu;
        if (ldr_rt != 16u && ldr_rt != 17u) return 0;
        if ((i2 & 0xFFFFFC1Fu) != 0xD61F0000u) return 0;
        if (((i2 >> 5) & 0x1Fu) != ldr_rt) return 0;

        int64_t imm19 = (int64_t)((i1 >> 5) & 0x7FFFFu);
        if (imm19 & (1LL << 18)) imm19 |= ~((1LL << 19) - 1);
        uint64_t ldr_pc = stub_va + 4;
        uint64_t target;
        if (imm19 >= 0) target = ldr_pc + ((uint64_t)imm19 << 2);
        else {
            uint64_t mag = (uint64_t)(-imm19) << 2;
            if (ldr_pc < mag) return 0;
            target = ldr_pc - mag;
        }
        if (!ptr_readable_safe((void*)target, 8)) return 0;
        return target;
    }

    // Pattern B: ADRP + LDR-immediate + BR
    if ((i0 & 0x9F000000u) != 0x90000000u) return 0;
    uint32_t adrp_rd = i0 & 0x1Fu;
    if (adrp_rd != 16u && adrp_rd != 17u) return 0;

    int64_t immlo = (i0 >> 29) & 3u;
    int64_t immhi = (i0 >> 5) & 0x7FFFFu;
    int64_t imm21 = (immhi << 2) | immlo;
    if (imm21 & (1LL << 20)) imm21 |= ~((1LL << 21) - 1);
    int64_t imm = imm21 << 12;

    uint64_t pc_page = stub_va & ~0xFFFULL;
    uint64_t page;
    if (imm >= 0) page = pc_page + (uint64_t)imm;
    else {
        uint64_t mag = (uint64_t)(-imm);
        if (pc_page < mag) return 0;
        page = pc_page - mag;
    }

    if ((i1 & 0xFFC00000u) != 0xF9400000u) return 0;
    if ((i1 & 0x1Fu) != adrp_rd) return 0;
    if (((i1 >> 5) & 0x1Fu) != adrp_rd) return 0;
    uint64_t off = ((i1 >> 10) & 0xFFFu) << 3;

    if ((i2 & 0xFFFFFC1Fu) != 0xD61F0000u) return 0;
    if (((i2 >> 5) & 0x1Fu) != adrp_rd) return 0;

    // [4] Verify readability of GOT slot before returning
    uint64_t got_va = 0;
    if (__builtin_add_overflow(page, off, &got_va)) return 0;
    if (!ptr_readable_safe((void*)got_va, 8)) return 0;
    return got_va;
}

// ---------- patch_got ----------
static bool patch_got(void* got_slot, void* new_fn) {
    if (!got_slot || !new_fn) return false;
    if (((uintptr_t)got_slot & 7) != 0) return false;
    if (!ptr_readable_safe(got_slot, 8)) return false;

    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t page_start = (uintptr_t)got_slot & ~(ps - 1);

    vm_address_t raddr = (vm_address_t)page_start;
    vm_size_t rsize = 0;
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    vm_region_basic_info_data_64_t info;
    mach_port_t obj = MACH_PORT_NULL;
    vm_prot_t orig_prot = VM_PROT_READ;
    kern_return_t kr = vm_region_64(mach_task_self(), &raddr, &rsize,
                                     VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
                                     &count, &obj);
    if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
    if (kr == KERN_SUCCESS && rsize > 0) orig_prot = info.protection;

    kr = vm_protect(mach_task_self(), page_start, ps, false,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        kr = vm_protect(mach_task_self(), page_start, ps, false,
                        VM_PROT_READ | VM_PROT_WRITE);
        if (kr != KERN_SUCCESS) return false;
    }

    __atomic_store_n((uint64_t*)got_slot, (uint64_t)(uintptr_t)new_fn, __ATOMIC_RELEASE);

    vm_protect(mach_task_self(), page_start, ps, false, orig_prot);
    return true;
}

// ---------- [11] inline patch with suspend for 8B unaligned ----------
static bool patch_live_bytes(void* target, const char* patch_hex) {
    if (!target || !patch_hex) return false;
    if (((uintptr_t)target & 3) != 0) return false;

    size_t hex_len = strlen(patch_hex);
    if (hex_len == 0 || (hex_len % 2) != 0) return false;
    size_t n = hex_len / 2;
    if (n != 4 && n != 8) return false;

    alignas(8) uint8_t bytes[8] = {0};
    if (!hex2bytes_sized(patch_hex, bytes, sizeof(bytes))) return false;
    if (!ptr_readable_safe(target, n)) return false;

    uintptr_t addr = (uintptr_t)target;
    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t page_start = addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow(addr, (uintptr_t)n, &end)) return false;
    size_t span = ((end - page_start) + ps - 1) & ~(ps - 1);

    kern_return_t kr = vm_protect(mach_task_self(), page_start, span, false,
                                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) {
        kr = vm_protect(mach_task_self(), page_start, span, false,
                        VM_PROT_READ | VM_PROT_WRITE);
        if (kr != KERN_SUCCESS) return false;
    }

    if (n == 8 && (((uintptr_t)target & 7) == 0)) {
        // Aligned — atomic 8-byte store, no suspend needed
        uint64_t v; memcpy(&v, bytes, 8);
        __atomic_store_n((uint64_t*)target, v, __ATOMIC_RELEASE);
    } else if (n == 8) {
        // Unaligned — suspend other threads during the two 4-byte writes
        thread_act_array_t thr = NULL;
        mach_msg_type_number_t tc = 0;
        bool suspended = suspend_other_threads(&thr, &tc);
        if (suspended) {
            // Safe: no concurrent reader, plain memcpy fine
            memcpy(target, bytes, 8);
            sys_icache_invalidate(target, 8);
            __builtin_arm_isb(0xf);
            // Restore RX BEFORE resume — page must be executable when threads run
            vm_protect(mach_task_self(), page_start, span, false,
                       VM_PROT_READ | VM_PROT_EXECUTE);
            resume_and_free_threads(thr, tc);
        } else {
            // Suspend failed (too many threads or already-held lock) —
            // best-effort writes. Write high-half first so torn read sees
            // (old[0], new[1]) → returns cleanly to caller.
            uint32_t hi; memcpy(&hi, bytes + 4, 4);
            __atomic_store_n((uint32_t*)target + 1, hi, __ATOMIC_RELEASE);
            uint32_t lo; memcpy(&lo, bytes, 4);
            __atomic_store_n((uint32_t*)target,     lo, __ATOMIC_RELEASE);
            sys_icache_invalidate(target, 8);
            __builtin_arm_isb(0xf);
            vm_protect(mach_task_self(), page_start, span, false,
                       VM_PROT_READ | VM_PROT_EXECUTE);
        }
    } else {
        // n == 4 — single atomic store
        uint32_t v; memcpy(&v, bytes, 4);
        __atomic_store_n((uint32_t*)target, v, __ATOMIC_RELEASE);
        sys_icache_invalidate(target, 4);
        __builtin_arm_isb(0xf);
        vm_protect(mach_task_self(), page_start, span, false,
                   VM_PROT_READ | VM_PROT_EXECUTE);
    }

    return memcmp(target, bytes, n) == 0;
}

// ---------- ImageInfo + Mach-O ----------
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
    bool found_base, found_text, found_fs;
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

    struct img_scan_ctx ctx = {};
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

// [6] Prefer exact basename over prefix.dylib
static void* find_loaded_image(const char* name, uint8_t uuid[16]) {
    if (!name || !name[0]) return NULL;
    size_t nlen = strlen(name);
    void* exact_match = NULL;
    uint8_t exact_uuid[16] = {0};
    bool have_exact_uuid = false;
    void* prefix_match = NULL;
    uint8_t prefix_uuid[16] = {0};
    bool have_prefix_uuid = false;

    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char* p = _dyld_get_image_name(i);
        if (!p) continue;
        const char* b = strrchr(p, '/');
        b = b ? b + 1 : p;

        bool is_exact = (strcmp(b, name) == 0);
        bool is_prefix = (!is_exact) &&
                         (strncmp(b, name, nlen) == 0) &&
                         (strcmp(b + nlen, ".dylib") == 0);
        if (!is_exact && !is_prefix) continue;

        void* hdr = (void*)_dyld_get_image_header(i);
        if (!ptr_readable_safe(hdr, sizeof(struct mach_header_64))) continue;
        uint8_t u[16] = {0};
        bool have_u = get_image_uuid((const struct mach_header_64*)hdr, u);

        if (is_exact && !exact_match) {
            exact_match = hdr;
            if (have_u) { memcpy(exact_uuid, u, 16); have_exact_uuid = true; }
        } else if (is_prefix && !prefix_match) {
            prefix_match = hdr;
            if (have_u) { memcpy(prefix_uuid, u, 16); have_prefix_uuid = true; }
        }
    }

    if (exact_match) {
        if (uuid && have_exact_uuid) memcpy(uuid, exact_uuid, 16);
        return exact_match;
    }
    if (prefix_match) {
        if (uuid && have_prefix_uuid) memcpy(uuid, prefix_uuid, 16);
        return prefix_match;
    }
    return NULL;
}

// ---------- [1] rva_to_live with explicit slide ----------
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
                    uintptr_t live_va = 0;
                    if (__builtin_add_overflow((uintptr_t)va,
                                                (uintptr_t)info->slide,
                                                &live_va)) return NULL;
                    return (void*)live_va;
                }
            }
        }
        off += lc->cmdsize;
        lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
        remaining--;
    }
    return NULL;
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

// [10] Verify linkedit fileoff+vmsize bounds
static bool load_macho_from_image(const ImageInfo* info, MachO* m) {
    memset(m, 0, sizeof(*m));
    m->bytes = (const uint8_t*)info->hdr;
    m->base_vmaddr = info->base_vmaddr;
    m->slide = info->slide;

    struct macho_scan_ctx ctx = {};
    ctx.m = m;
    if (!walk_load_commands(info->hdr, macho_scan_cb, &ctx)) return false;

    m->text_vmaddr = ctx.text_vmaddr;
    m->text_size   = ctx.text_size;

    if (ctx.symtab && ctx.linkedit) {
        uint64_t link_vm_end = 0;
        if (__builtin_add_overflow(ctx.linkedit->vmaddr,
                                    ctx.linkedit->vmsize, &link_vm_end)) {
            ctx.symtab = nullptr;
        }
        uint64_t link_fo_end = 0;
        if (ctx.symtab && __builtin_add_overflow(ctx.linkedit->fileoff,
                                                   ctx.linkedit->filesize,
                                                   &link_fo_end)) {
            ctx.symtab = nullptr;
        }
        if (ctx.symtab) {
            uint64_t sym_bytes = 0, sym_end_fo = 0, str_end_fo = 0;
            uint64_t sym_vm_off = 0, str_vm_off = 0;
            bool sym_ok =
                !__builtin_mul_overflow((uint64_t)ctx.symtab->nsyms,
                                         (uint64_t)sizeof(struct nlist_64),
                                         &sym_bytes) &&
                !__builtin_add_overflow((uint64_t)ctx.symtab->symoff,
                                         sym_bytes, &sym_end_fo) &&
                ctx.symtab->symoff >= ctx.linkedit->fileoff &&
                sym_end_fo <= link_fo_end &&
                !__builtin_add_overflow((uint64_t)ctx.symtab->stroff,
                                         (uint64_t)ctx.symtab->strsize,
                                         &str_end_fo) &&
                ctx.symtab->stroff >= ctx.linkedit->fileoff &&
                str_end_fo <= link_fo_end;
            // [10] additional: verify vm coverage (linkedit->vmsize may be < filesize)
            if (sym_ok) {
                sym_vm_off = (uint64_t)(ctx.symtab->symoff - ctx.linkedit->fileoff);
                str_vm_off = (uint64_t)(ctx.symtab->stroff - ctx.linkedit->fileoff);
                if (sym_vm_off + sym_bytes > ctx.linkedit->vmsize) sym_ok = false;
                if (str_vm_off + ctx.symtab->strsize > ctx.linkedit->vmsize) sym_ok = false;
            }
            if (sym_ok) {
                const uint8_t* hdr_bytes = (const uint8_t*)info->hdr;
                const uint8_t* linkedit_live =
                    hdr_bytes + (ctx.linkedit->vmaddr - info->base_vmaddr);
                const void* sym_p = linkedit_live + sym_vm_off;
                const void* str_p = linkedit_live + str_vm_off;
                if (ptr_readable_safe(sym_p, sym_bytes) &&
                    ptr_readable_safe(str_p, ctx.symtab->strsize)) {
                    m->syms = (const struct nlist_64*)sym_p;
                    m->strs = (const char*)str_p;
                    m->strsize = ctx.symtab->strsize;
                    m->nsyms = ctx.symtab->nsyms;
                }
            }
        }
    }
    if (ctx.dysymtab && ctx.linkedit) {
        uint64_t link_fo_end = 0;
        if (__builtin_add_overflow(ctx.linkedit->fileoff,
                                     ctx.linkedit->filesize, &link_fo_end)) {
            ctx.dysymtab = nullptr;
        }
        if (ctx.dysymtab) {
            uint64_t ind_bytes = 0, ind_end_fo = 0;
            bool ind_ok =
                !__builtin_mul_overflow((uint64_t)ctx.dysymtab->nindirectsyms,
                                         (uint64_t)sizeof(uint32_t),
                                         &ind_bytes) &&
                !__builtin_add_overflow((uint64_t)ctx.dysymtab->indirectsymoff,
                                         ind_bytes, &ind_end_fo) &&
                ctx.dysymtab->indirectsymoff >= ctx.linkedit->fileoff &&
                ind_end_fo <= link_fo_end;
            if (ind_ok) {
                uint64_t ind_vm_off =
                    (uint64_t)(ctx.dysymtab->indirectsymoff - ctx.linkedit->fileoff);
                if (ind_vm_off + ind_bytes > ctx.linkedit->vmsize) ind_ok = false;
            }
            if (ind_ok) {
                const uint8_t* hdr_bytes = (const uint8_t*)info->hdr;
                uint64_t ind_vm_off =
                    (uint64_t)(ctx.dysymtab->indirectsymoff - ctx.linkedit->fileoff);
                const uint8_t* linkedit_live =
                    hdr_bytes + (ctx.linkedit->vmaddr - info->base_vmaddr);
                const void* ind_p = linkedit_live + ind_vm_off;
                if (ptr_readable_safe(ind_p, ind_bytes)) {
                    m->indirect = (const uint32_t*)ind_p;
                    m->nindirect = ctx.dysymtab->nindirectsyms;
                }
            }
        }
    }
    return m->text_size > 0;
}

static uint64_t macho_symtab_lookup(const MachO* m, const char* sym_name) {
    if (!m || !m->syms || !m->strs || !sym_name) return 0;
    if (m->nsyms == 0 || m->strsize == 0) return 0;
    for (uint32_t i = 0; i < m->nsyms; i++) {
        uint32_t strx = m->syms[i].n_un.n_strx;
        if (strx == 0 || strx >= m->strsize) continue;
        if ((m->syms[i].n_type & N_TYPE) != N_SECT) continue;
        if (strcmp(m->strs + strx, sym_name) != 0) continue;
        uint64_t n_value = m->syms[i].n_value;
        if (n_value == 0) continue;
        if (n_value < m->base_vmaddr) continue;
        uint64_t rva = n_value - m->base_vmaddr;
        if ((rva & 3ULL) != 0) continue;
        return rva;
    }
    return 0;
}

// [5] strcmp bounds — verify null terminator within strsize
static bool strs_valid_str(const MachO* m, uint32_t strx) {
    if (!m || !m->strs || strx >= m->strsize) return false;
    size_t avail = m->strsize - strx;
    if (avail == 0) return false;
    if (!memchr(m->strs + strx, '\0', avail)) return false;
    return true;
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
            if (!strs_valid_str(m, strx)) continue;
            if (strcmp(m->strs + strx, sym_name) == 0) {
                if (out_size) *out_size = sb->stub_size;
                return sb->vmaddr + (uint64_t)idx * sb->stub_size;
            }
        }
    }
    return 0;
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
        if (symtab->nsyms == 0 || symtab->strsize < 1) continue;
        if (dysymtab->nindirectsyms == 0) continue;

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

        uint64_t link_vm_end = 0;
        if (__builtin_add_overflow(linkedit->vmaddr, linkedit->vmsize, &link_vm_end)) continue;
        // [10] verify vm coverage
        if ((uint64_t)(symtab->symoff - link_start) + sym_bytes > linkedit->vmsize) continue;
        if ((uint64_t)(symtab->stroff - link_start) + symtab->strsize > linkedit->vmsize) continue;
        if ((uint64_t)(dysymtab->indirectsymoff - link_start) + ind_bytes > linkedit->vmsize) continue;

        uintptr_t lbase = 0;
        if (__builtin_add_overflow((uintptr_t)linkedit->vmaddr, (uintptr_t)slide, &lbase)) continue;
        const struct nlist_64* syms = (const struct nlist_64*)
            (lbase + ((uint64_t)symtab->symoff - link_start));
        const char* strs = (const char*)
            (lbase + ((uint64_t)symtab->stroff - link_start));
        const uint32_t* indirect = (const uint32_t*)
            (lbase + ((uint64_t)dysymtab->indirectsymoff - link_start));
        if (!ptr_readable_safe(syms, (size_t)sym_bytes)) continue;
        if (!ptr_readable_safe(strs, (size_t)symtab->strsize)) continue;
        if (!ptr_readable_safe(indirect, (size_t)ind_bytes)) continue;
        if (strs[0] != '\0') continue;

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
                        // [5] verify null-terminated before strcmp
                        if (!memchr(strs + strx, '\0', symtab->strsize - strx)) continue;
                        if (strcmp(strs + strx, sym_name) != 0) continue;
                        uint64_t va = sec[s].addr + (uint64_t)k * ss;
                        if (va >= base_vmaddr) {
                            if (out_sizes) out_sizes[found] = ss;
                            out[found++] = va - base_vmaddr;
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

// ---------- keyword lists ----------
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

static const char* kPtrReturnNames[] = {
    "_AnoSDKGetReportData", "_AnoSDKGetReportData2",
    "_AnoSDKGetReportData3", "_AnoSDKGetReportData4",
};

static const char* kInitNames[] = {
    "_AnoSDKInit", "_AnoSDKInitEx",
};

static bool is_ptr_return_name(const char* name) {
    for (size_t i = 0; i < ARRAYSIZE(kPtrReturnNames); i++) {
        if (strcmp(kPtrReturnNames[i], name) == 0) return true;
    }
    return false;
}

static bool is_init_name(const char* name) {
    for (size_t i = 0; i < ARRAYSIZE(kInitNames); i++) {
        if (strcmp(kInitNames[i], name) == 0) return true;
    }
    return false;
}

static const char* kImportNames[] = {
    "_ptrace", "_vm_read", "_vm_read_overwrite",
    "_vm_region_64", "_vm_region_recurse_64", "_mach_vm_region_recurse",
    "_task_info", "_pid_for_task", "_task_get_special_port",
    "_getmntinfo", "_proc_regionfilename", "_dladdr",
};

// ============================================================
// AnoSDK slot discovery
// ============================================================
static void add_ano_sdk_slots_from_macho(const MachO* m,
                                         const char* image_tag,
                                         int* out_stub, int* out_sym) {
    int stub_cnt = 0, sym_cnt = 0;
    for (size_t i = 0; i < ARRAYSIZE(kAnoSDKNames); i++) {
        const char* name = kAnoSDKNames[i];
        bool ptr_return = is_ptr_return_name(name);
        bool is_init    = is_init_name(name);

        // Path A: stub — GOT patch
        uint32_t stub_sz = 0;
        uint64_t sva = mem_stub_for(m, name, &stub_sz);
        if (sva) {
            const char* patch = ptr_return ? NULL
                : ((stub_sz >= 8) ? PATCH_ZERO : PATCH_RET);
            if (add_slot(sva - m->base_vmaddr, image_tag, name, patch, stub_sz, true))
                stub_cnt++;
        }

        // Path B: symtab — inline 8-byte MOV
        uint64_t rva = macho_symtab_lookup(m, name);
        if (rva) {
            const char* patch = is_init ? PATCH_MINUS1 : PATCH_ZERO;
            if (add_slot(rva, image_tag, name, patch, 16, false))
                sym_cnt++;
        }
    }
    if (out_stub) *out_stub = stub_cnt;
    if (out_sym)  *out_sym  = sym_cnt;
}

// ---------- discovery ----------
static void discover_anogs_live(const MachO* m, const ImageInfo* info) {
    int stub_hits = 0, sdk_stub = 0, sdk_sym = 0;
    (void)info;

    for (size_t i = 0; i < ARRAYSIZE(kStubSymbols); i++) {
        uint32_t stub_sz = 0;
        uint64_t sva = mem_stub_for(m, kStubSymbols[i], &stub_sz);
        if (sva) {
            add_slot(sva - m->base_vmaddr, "anogs", kStubSymbols[i],
                     PATCH_ZERO, stub_sz, true);
            stub_hits++;
        }
    }
    for (size_t i = 0; i < ARRAYSIZE(kImportNames); i++) {
        uint32_t stub_sz = 0;
        uint64_t sva = mem_stub_for(m, kImportNames[i], &stub_sz);
        if (sva) {
            const char* p = (stub_sz >= 8) ? PATCH_ZERO : PATCH_RET;
            add_slot(sva - m->base_vmaddr, "anogs", kImportNames[i], p, stub_sz, true);
            stub_hits++;
        }
    }

    add_ano_sdk_slots_from_macho(m, "anogs", &sdk_stub, &sdk_sym);

    HUDLog('I', "anogs: crypto_stub=%d SDK_stub=%d SDK_sym=%d (slots=%d ovf=%d)",
           stub_hits, sdk_stub, sdk_sym, g_slot_n, g_slot_overflow);
    diag_bc("INF", "anogs: crypto=%d sdk_stub=%d sdk_sym=%d",
            stub_hits, sdk_stub, sdk_sym);
}

static void discover_st_live(void) {
    int sdk_stub = 0, sdk_sym = 0, st_imports = 0;

    uint32_t img_count = _dyld_image_count();
    for (uint32_t j = 0; j < img_count; j++) {
        const char* p = _dyld_get_image_name(j);
        if (!p || strncmp(p, "/usr/lib/", 9) == 0 || strncmp(p, "/System/", 8) == 0) continue;
        const char* base = strrchr(p, '/');
        base = base ? base + 1 : p;
        for (size_t i = 0; i < ARRAYSIZE(kImportNames); i++) {
            uint64_t rvas[4];
            uint32_t sizes[4] = {0};
            int n = runtime_stub_rvas(base, kImportNames[i], rvas, sizes, 4);
            for (int k = 0; k < n; k++) {
                const char* patch = (sizes[k] >= 8) ? PATCH_ZERO : PATCH_RET;
                add_slot(rvas[k], base, kImportNames[i], patch, sizes[k], true);
                st_imports++;
            }
        }
    }

    uint8_t uuid[16] = {0};
    void* hdr = find_loaded_image("ShadowTrackerExtra", uuid);
    if (hdr) {
        ImageInfo info;
        if (get_image_info(hdr, &info)) {
            MachO st_macho;
            if (load_macho_from_image(&info, &st_macho)) {
                strlcpy(st_macho.image_name, "ShadowTrackerExtra", sizeof(st_macho.image_name));
                add_ano_sdk_slots_from_macho(&st_macho, "ShadowTrackerExtra",
                                              &sdk_stub, &sdk_sym);
            }
        }
    }

    HUDLog('I', "ST: imports=%d SDK_stub=%d SDK_sym=%d (slots=%d ovf=%d)",
           st_imports, sdk_stub, sdk_sym, g_slot_n, g_slot_overflow);
    diag_bc("INF", "ST: imports=%d sdk_stub=%d sdk_sym=%d",
            st_imports, sdk_stub, sdk_sym);
}

// ---------- select fake ----------
static void* pick_fake(const Slot& s) {
    const char* tag = s.tag;
    if (strcmp(tag, "_vm_read") == 0) return (void*)&ano_fake_vm_read;
    if (strcmp(tag, "_vm_read_overwrite") == 0) return (void*)&ano_fake_vm_read_overwrite;
    if (s.patch == NULL) return (void*)&ano_fake_get_report_data;
    return (void*)&ano_fake_return_zero;
}

// ============================================================
// [2][3] BL fallback — 4-byte patches, bounds-checked
// ============================================================
static int patch_bl_calls_in_image(const ImageInfo* info, const MachO* m,
                                    const uint64_t* targets,
                                    const char* const* return_hex,
                                    int target_count) {
    if (!info || !m || !targets || !return_hex || target_count <= 0) return 0;
    if (m->text_size < 4) return 0;

    uint64_t lo = m->text_vmaddr;
    uint64_t hi = 0;
    if (__builtin_add_overflow(lo, m->text_size, &hi)) return 0;
    if (lo < m->base_vmaddr) return 0;  // [3] underflow guard
    if (hi <= lo) return 0;

    // [3] verify text region readable
    size_t span = (size_t)(hi - lo);
    const uint8_t* text_base = m->bytes + (lo - m->base_vmaddr);
    if (!ptr_readable_safe(text_base, span)) return 0;

    int patched = 0;
    for (uint64_t pc = lo; pc + 4 <= hi; pc += 4) {
        uint32_t insn = 0;
        memcpy(&insn, text_base + (pc - lo), 4);
        if ((insn & 0xFC000000u) != 0x94000000u) continue;  // BL

        int64_t imm26 = (int64_t)(insn & 0x03FFFFFFu);
        if (imm26 & 0x02000000LL) imm26 |= ~((1LL << 26) - 1);
        int64_t off = imm26 << 2;

        uint64_t tgt;
        if (off >= 0) {
            if (__builtin_add_overflow(pc, (uint64_t)off, &tgt)) continue;
        } else {
            uint64_t mag = (uint64_t)(-off);
            if (pc < mag) continue;
            tgt = pc - mag;
        }

        for (int k = 0; k < target_count; k++) {
            if (tgt == targets[k]) {
                // [1] explicit slide conversion
                uint64_t va = pc;
                uintptr_t live_va = 0;
                if (__builtin_add_overflow((uintptr_t)va,
                                            (uintptr_t)info->slide,
                                            &live_va)) break;
                // [2] 4-byte patch — return_hex[k] is now MOV W0,#0 / MOVN W0,#0
                if (patch_live_bytes((void*)live_va, return_hex[k])) {
                    patched++;
                }
                break;
            }
        }
    }
    return patched;
}

static void bl_fallback_pass(void) {
    uint64_t targets[128];
    const char* ret_hex[128];
    int tn = 0;

    // anogs symtab targets
    {
        uint8_t uuid[16] = {0};
        void* hdr = find_loaded_image("anogs", uuid);
        if (hdr) {
            ImageInfo info;
            if (get_image_info(hdr, &info)) {
                MachO m;
                if (load_macho_from_image(&info, &m)) {
                    for (size_t i = 0; i < ARRAYSIZE(kAnoSDKNames) && tn < 128; i++) {
                        uint64_t rva = macho_symtab_lookup(&m, kAnoSDKNames[i]);
                        if (!rva) continue;
                        targets[tn] = info.base_vmaddr + rva;
                        // [2] 4-byte constants for BL patch
                        ret_hex[tn] = is_init_name(kAnoSDKNames[i])
                            ? PATCH_BL_W0_M1 : PATCH_BL_W0_0;
                        tn++;
                    }
                }
            }
        }
    }

    // ST stub targets
    {
        uint8_t uuid[16] = {0};
        void* hdr = find_loaded_image("ShadowTrackerExtra", uuid);
        if (hdr) {
            ImageInfo info;
            if (get_image_info(hdr, &info)) {
                MachO m;
                if (load_macho_from_image(&info, &m)) {
                    for (size_t i = 0; i < ARRAYSIZE(kAnoSDKNames) && tn < 128; i++) {
                        uint32_t sz = 0;
                        uint64_t sva = mem_stub_for(&m, kAnoSDKNames[i], &sz);
                        if (!sva) continue;
                        uint64_t abs = sva;  // already VA (not rva)
                        bool dup = false;
                        for (int k = 0; k < tn; k++) if (targets[k] == abs) { dup = true; break; }
                        if (dup) continue;
                        targets[tn] = abs;
                        ret_hex[tn] = is_init_name(kAnoSDKNames[i])
                            ? PATCH_BL_W0_M1 : PATCH_BL_W0_0;
                        tn++;
                    }
                }
            }
        }
    }

    if (tn == 0) {
        HUDLog('W', "BL fallback: no targets");
        return;
    }
    HUDLog('I', "BL fallback: %d targets", tn);

    uint32_t img_count = _dyld_image_count();
    int total = 0;
    for (uint32_t i = 0; i < img_count; i++) {
        const char* p = _dyld_get_image_name(i);
        if (!p) continue;
        const char* base = strrchr(p, '/');
        base = base ? base + 1 : p;
        bool is_st = strstr(base, "ShadowTrackerExtra") != NULL;
        bool is_anogs = strstr(base, "anogs") != NULL;
        if (!is_st && !is_anogs) continue;

        void* hdr = (void*)_dyld_get_image_header(i);
        if (!hdr) continue;
        ImageInfo info;
        if (!get_image_info(hdr, &info)) continue;
        MachO m;
        if (!load_macho_from_image(&info, &m)) continue;

        int n = patch_bl_calls_in_image(&info, &m, targets, ret_hex, tn);
        if (n > 0) {
            total += n;
            g_count_bl.fetch_add(n);
            HUDLog('O', "BL_PATCH [%s] %d sites (4B MOVs)", base, n);
            diag_bc("OK", "BL_PATCH [%s] %d sites", base, n);
        }
    }
    HUDLog('I', "BL fallback: total=%d patches", total);
    diag_bc("INF", "BL fallback: %d patches", total);
}

// ============================================================
// [7] Snapshot slot under lock, release, patch, re-lock update
// ============================================================
struct SlotSnap {
    uint64_t    rva;
    char        image[32];
    char        tag[32];
    const char* patch;
    uint32_t    stub_size;
    bool        is_stub;
};

static bool snapshot_slot(int i, SlotSnap* out) {
    if (i < 0 || i >= g_slot_n) return false;
    pthread_mutex_lock(&g_slots_lock);
    if (g_slots[i].done) {
        pthread_mutex_unlock(&g_slots_lock);
        return false;
    }
    out->rva = g_slots[i].rva;
    strlcpy(out->image, g_slots[i].image, sizeof(out->image));
    strlcpy(out->tag, g_slots[i].tag, sizeof(out->tag));
    out->patch = g_slots[i].patch;
    out->stub_size = g_slots[i].stub_size;
    out->is_stub = g_slots[i].is_stub;
    pthread_mutex_unlock(&g_slots_lock);
    return true;
}

static void mark_slot(int i, bool failed) {
    pthread_mutex_lock(&g_slots_lock);
    if (i >= 0 && i < g_slot_n) {
        g_slots[i].done = true;
        g_slots[i].failed = failed;
    }
    pthread_mutex_unlock(&g_slots_lock);
}

// ============================================================
// install — slot-by-slot, minimal lock, HUDLog outside
// ============================================================
static void install_one_slot(int i, int* out_state) {
    // out_state: 1 = success, -1 = fail, 0 = pending
    *out_state = 0;

    SlotSnap s;
    if (!snapshot_slot(i, &s)) { *out_state = 0; return; }

    uint8_t uuid[16] = {0};
    void* header = find_loaded_image(s.image, uuid);
    if (!header) return;  // image not loaded yet — stay pending

    ImageInfo info;
    if (!get_image_info(header, &info)) return;

    bool exec = false, in_any = false;
    void* target = rva_to_live(&info, s.rva, &exec, &in_any);
    if (!target) return;

    if (!exec) {
        mark_slot(i, true);
        HUDLog('E', "NOEXEC [%s] 0x%llx [%s]", s.image, s.rva, s.tag);
        diag_bc("ERR", "NOEXEC [%s] 0x%llx [%s]", s.image, s.rva, s.tag);
        *out_state = -1;
        return;
    }

    // === INLINE PATH ===
    if (!s.is_stub) {
        if (!ptr_readable_safe(target, 4)) {
            mark_slot(i, true);
            HUDLog('E', "UNMAP [%s] 0x%llx [%s]", s.image, s.rva, s.tag);
            *out_state = -1;
            return;
        }
        // [8] Skip obviously-garbage entry bytes
        uint32_t first_insn = 0;
        memcpy(&first_insn, target, 4);
        if (first_insn == 0x00000000 || first_insn == 0xFFFFFFFF) {
            mark_slot(i, true);
            g_count_skipped.fetch_add(1);
            HUDLog('W', "SKIP_GARBAGE [%s] 0x%llx [%s] first=0x%08x",
                   s.image, s.rva, s.tag, first_insn);
            *out_state = -1;
            return;
        }

        bool ok = patch_live_bytes(target, s.patch);
        if (ok) {
            mark_slot(i, false);
            g_count_inline.fetch_add(1);
            const char* method = (s.patch == PATCH_MINUS1) ? "inline_-1" : "inline_0";
            HUDLog('O', "INLINE_PATCH [%s] 0x%llx [%s] -> %s",
                   s.image, s.rva, s.tag, method);
            diag_bc("OK", "INLINE_PATCH [%s] 0x%llx [%s] -> %s",
                    s.image, s.rva, s.tag, method);
            *out_state = 1;
        } else {
            mark_slot(i, true);
            HUDLog('E', "INLINE_FAIL [%s] 0x%llx [%s] avail=%u",
                   s.image, s.rva, s.tag, s.stub_size);
            diag_bc("ERR", "INLINE_FAIL [%s] 0x%llx [%s]",
                    s.image, s.rva, s.tag);
            *out_state = -1;
        }
        return;
    }

    // === GOT PATH ===
    uint64_t stub_va = (uint64_t)(uintptr_t)target;
    uint64_t got_slot = decode_stub_got(stub_va);
    if (!got_slot) {
        mark_slot(i, true);
        uint32_t d0 = 0, d1 = 0, d2 = 0;
        if (ptr_readable_safe(target, 12)) {
            memcpy(&d0, target, 4);
            memcpy(&d1, (uint8_t*)target + 4, 4);
            memcpy(&d2, (uint8_t*)target + 8, 4);
        }
        HUDLog('E', "DECODE_FAIL [%s] stub=0x%llx [%s] insns=[%08x %08x %08x]",
               s.image, stub_va, s.tag, d0, d1, d2);
        diag_bc("ERR", "DECODE_FAIL [%s] stub=0x%llx [%s]",
                s.image, stub_va, s.tag);
        *out_state = -1;
        return;
    }

    Slot dummy;
    memset(&dummy, 0, sizeof(dummy));
    strlcpy(dummy.tag, s.tag, sizeof(dummy.tag));
    dummy.patch = s.patch;
    void* new_fn = pick_fake(dummy);

    bool ok = patch_got((void*)got_slot, new_fn);
    if (ok) {
        mark_slot(i, false);
        g_count_got.fetch_add(1);
        const char* fn_name =
            (new_fn == (void*)&ano_fake_vm_read)           ? "vm_read" :
            (new_fn == (void*)&ano_fake_vm_read_overwrite) ? "vm_read_overwrite" :
            (new_fn == (void*)&ano_fake_get_report_data)   ? "get_report_data" :
                                                             "return_zero";
        HUDLog('O', "GOT_PATCH [%s] stub=0x%llx got=0x%llx [%s] -> %s",
               s.image, stub_va, got_slot, s.tag, fn_name);
        diag_bc("OK", "GOT_PATCH [%s] stub=0x%llx [%s] -> %s",
                s.image, stub_va, s.tag, fn_name);
        *out_state = 1;
    } else {
        mark_slot(i, true);
        HUDLog('E', "GOT_FAIL [%s] stub=0x%llx got=0x%llx [%s]",
               s.image, stub_va, got_slot, s.tag);
        diag_bc("ERR", "GOT_FAIL [%s] stub=0x%llx got=0x%llx [%s]",
                s.image, stub_va, got_slot, s.tag);
        *out_state = -1;
    }
}

static void install_all(void) {
    CrashDiag_EnsureThreadAltStack();
    CrashDiag_SetPhase("install_start");
    CrashDiag_InspectRuntimeHandlers("pre_patch");

    decrypt_known();
    HUDLog('I', "runtime patch: %d known slots, polling...", g_slot_n);
    diag_bc("INF", "install_all start: %d slots", g_slot_n);

    int last_ok = -1, last_fail = -1, last_pend = -1;
    int final_ok = 0, final_fail = 0, final_pend = 0;
    bool drained = false;

    for (int round = 0; round < 600; round++) {
        if (!g_disc_anogs_done.load(std::memory_order_acquire)) {
            CrashDiag_SetPhase("discover_anogs");
            uint8_t uuid[16] = {0};
            void* hdr = find_loaded_image("anogs", uuid);
            if (hdr) {
                ImageInfo info;
                if (get_image_info(hdr, &info)) {
                    MachO anogs;
                    if (load_macho_from_image(&info, &anogs)) {
                        strlcpy(anogs.image_name, "anogs", sizeof(anogs.image_name));
                        discover_anogs_live(&anogs, &info);
                        g_disc_anogs_done.store(true, std::memory_order_release);
                    }
                }
            }
        }
        if (!g_disc_st_done.load(std::memory_order_acquire)) {
            CrashDiag_SetPhase("discover_st");
            uint8_t uuid[16] = {0};
            void* hdr = find_loaded_image("ShadowTrackerExtra", uuid);
            if (hdr) {
                ImageInfo info;
                if (get_image_info(hdr, &info)) {
                    discover_st_live();
                    g_disc_st_done.store(true, std::memory_order_release);
                }
            }
        }

        CrashDiag_SetPhase("patching");

        // [7] snapshot slot count once, iterate outside lock
        pthread_mutex_lock(&g_slots_lock);
        int slot_n = g_slot_n;
        pthread_mutex_unlock(&g_slots_lock);

        for (int i = 0; i < slot_n; i++) {
            int state = 0;
            install_one_slot(i, &state);
        }

        // Tally under lock
        pthread_mutex_lock(&g_slots_lock);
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
                HUDLog('I', "round %d: ok=%d fail=%d pending=%d anogs=%d st=%d",
                       round, done_ok, done_fail, pending,
                       g_disc_anogs_done.load() ? 1 : 0,
                       g_disc_st_done.load() ? 1 : 0);
            }
            last_ok = done_ok; last_fail = done_fail; last_pend = pending;
        }

        bool both_disc = g_disc_anogs_done.load(std::memory_order_acquire) &&
                         g_disc_st_done.load(std::memory_order_acquire);
        if (pending == 0 && both_disc) {
            CrashDiag_SetPhase("bl_fallback");
            bl_fallback_pass();

            install_state_t st;
            if (done_fail == 0 && done_ok > 0) st = INSTALL_COMPLETE;
            else if (done_ok > 0)              st = INSTALL_PARTIAL;
            else                               st = INSTALL_FAILED;
            g_install_state.store(st, std::memory_order_release);

            const char* st_s = (st == INSTALL_COMPLETE) ? "COMPLETE" :
                               (st == INSTALL_PARTIAL)  ? "PARTIAL"  : "FAILED";
            HUDLog(st == INSTALL_COMPLETE ? 'O' : 'W',
                   "===== %s: ok=%d fail=%d pending=0 =====", st_s, done_ok, done_fail);
            drained = true;
            break;
        }
        usleep(500 * 1000);
    }

    if (!drained &&
        g_install_state.load(std::memory_order_acquire) == INSTALL_NONE) {
        CrashDiag_SetPhase("bl_fallback");
        bl_fallback_pass();

        install_state_t st = (final_ok > 0) ? INSTALL_PARTIAL : INSTALL_FAILED;
        g_install_state.store(st, std::memory_order_release);
        HUDLog('W', "===== TIMEOUT: ok=%d fail=%d pending=%d =====",
               final_ok, final_fail, final_pend);
    }

    HUDLog('I', "===== GOT=%d inline=%d bl=%d skipped=%d =====",
           g_count_got.load(), g_count_inline.load(),
           g_count_bl.load(), g_count_skipped.load());
    diag_bc("INF", "install_all done: GOT=%d inline=%d bl=%d skipped=%d",
            g_count_got.load(), g_count_inline.load(),
            g_count_bl.load(), g_count_skipped.load());

    CrashDiag_SetPhase("done");
}

// ---------- reset ----------
static void reset_install_state(void) {
    g_disc_anogs_done.store(false, std::memory_order_release);
    g_disc_st_done.store(false, std::memory_order_release);
    g_count_got.store(0, std::memory_order_release);
    g_count_inline.store(0, std::memory_order_release);
    g_count_bl.store(0, std::memory_order_release);
    g_count_skipped.store(0, std::memory_order_release);
    pthread_mutex_lock(&g_slots_lock);
    for (int i = 0; i < g_slot_n; i++) {
        g_slots[i].done = false;
        g_slots[i].failed = false;
    }
    pthread_mutex_unlock(&g_slots_lock);
}

// ---------- public API ----------
extern "C" void install_anosdk_hooks(void) {
    bool expected = false;
    if (!g_install_running.compare_exchange_strong(expected, true,
            std::memory_order_acq_rel, std::memory_order_acquire)) return;
    g_install_state.store(INSTALL_NONE, std::memory_order_release);
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        install_all();
        g_install_running.store(false, std::memory_order_release);
    });
}

extern "C" void anosdk_reinstall(void) {
    int spins = 0;
    while (g_install_running.load(std::memory_order_acquire)) {
        usleep(10 * 1000);
        if (++spins > 600) {
            HUDLog('E', "reinstall: timeout");
            return;
        }
    }
    reset_install_state();
    install_anosdk_hooks();
}

extern "C" bool anosdk_hooks_active(void) {
    return g_install_state.load(std::memory_order_acquire) != INSTALL_FAILED;
}

extern "C" void anosdk_force_restart(void) {
    HUDLog('W', "force exit");
    _exit(0);
}

__attribute__((constructor))
static void ano_ctor(void) { install_anosdk_hooks(); }
