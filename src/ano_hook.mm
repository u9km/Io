// ano_hook.mm — v29 — crash fixes:
//   [1] 6 output-param imports now return KERN_INVALID_ADDRESS (1) or KERN_FAILURE (5)
//       instead of 0 (success) with uninitialized outputs — SDK reads garbage otherwise.
//   [2] ano_fake_AnoSDKInit/InitEx return 0 (consistent with callsite patch).
//   [3] batch_ptr uses LDR x16, #8; BR x16 — actually jumps to stub (was LDR x0, #8; RET
//       which returned target address as buffer pointer).
//   [4] scan_st_callsites skips ptr-return targets — GOT fake handles them properly.

#import <Foundation/Foundation.h>
#import "log_overlay.h"
#import "crash_diagnostics.h"
#include "chacha20.h"
#include "enc_offsets.h"
#include "enc_st_offsets.h"

#ifndef CD_SDK_ID_GETREPORTDATA
#define CD_SDK_ID_GETREPORTDATA       1
#define CD_SDK_ID_GETREPORTDATA2      2
#define CD_SDK_ID_GETREPORTDATA3      3
#define CD_SDK_ID_GETREPORTDATA4      4
#define CD_SDK_ID_ONRECVSIG           5
#define CD_SDK_ID_DELREPORTDATA       6
#define CD_SDK_ID_DELREPORTDATA3      7
#define CD_SDK_ID_DELREPORTDATA4      8
#define CD_SDK_ID_SETUSERINFO         9
#define CD_SDK_ID_SETUSERINFOLIC      10
#define CD_SDK_ID_ONPAUSE             11
#define CD_SDK_ID_ONRESUME            12
#define CD_SDK_ID_REGINFO             13
#define CD_SDK_ID_FREE                14
#define CD_SDK_ID_INIT                15
#define CD_SDK_ID_INITEX              16
#define CD_SDK_ID_ONRECVDATA          17
#define CD_SDK_ID_IOCTL               18
#define CD_SDK_ID_IOCTLOLD            19
#define CD_SDK_ID_VMREAD              20
#define CD_SDK_ID_VMREADOW            21
#endif

#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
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

static const char* PATCH_RET  = "C0035FD6";
static const char* PATCH_ZERO = "000080D2C0035FD6";

static const uint32_t INSN_MOV_W0_ZERO = 0x52800000u;

// ---------- Fake functions ----------
extern "C" uint64_t ano_fake_return_zero(void) { return 0; }

static uint8_t g_safe_report[4096] __attribute__((aligned(16))) = {0};

extern "C" void* ano_fake_get_report_data(void* out_size) {
    uintptr_t p = (uintptr_t)out_size;
    if (p > 0x100000 && p < 0x7000000000ULL) *(size_t*)out_size = 0;
    return g_safe_report;
}

extern "C" void* ano_sdk_report_stub(void* a0, void* a1, void* a2, void* a3) {
    (void)a1; (void)a2; (void)a3;
    uintptr_t p = (uintptr_t)a0;
    if (p > 0x100000 && p < 0x7000000000ULL) *(size_t*)a0 = 0;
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

// [FIX 1] Output-param fakes — return error codes, no garbage outputs.
// Without these, SDK reads uninitialized `*addr`/`*size`/`*info` and crashes.
extern "C" int ano_fake_vm_region_64(void) { return 1; }       // KERN_INVALID_ADDRESS
extern "C" int ano_fake_vm_region_recurse_64(void) { return 1; }
extern "C" int ano_fake_mach_vm_region_recurse(void) { return 1; }
extern "C" int ano_fake_task_info(void) { return 5; }          // KERN_FAILURE
extern "C" int ano_fake_pid_for_task(void) { return 5; }
extern "C" int ano_fake_task_get_special_port(void) { return 5; }

extern "C" void* ano_fake_AnoSDKGetReportData(void* out_size) {
    CrashDiag_RecordSDKCall(CD_SDK_ID_GETREPORTDATA, (uint64_t)(uintptr_t)&g_safe_report);
    return ano_fake_get_report_data(out_size);
}
extern "C" void* ano_fake_AnoSDKGetReportData2(void* out_size) {
    CrashDiag_RecordSDKCall(CD_SDK_ID_GETREPORTDATA2, (uint64_t)(uintptr_t)&g_safe_report);
    return ano_fake_get_report_data(out_size);
}
extern "C" void* ano_fake_AnoSDKGetReportData3(void* out_size) {
    CrashDiag_RecordSDKCall(CD_SDK_ID_GETREPORTDATA3, (uint64_t)(uintptr_t)&g_safe_report);
    return ano_fake_get_report_data(out_size);
}
extern "C" void* ano_fake_AnoSDKGetReportData4(void* out_size) {
    CrashDiag_RecordSDKCall(CD_SDK_ID_GETREPORTDATA4, (uint64_t)(uintptr_t)&g_safe_report);
    return ano_fake_get_report_data(out_size);
}

#define CD_SDK_FAKE_RET0(name, id) \
    extern "C" uint64_t ano_fake_##name(void) { \
        CrashDiag_RecordSDKCall(id, 0); \
        return 0; \
    }

CD_SDK_FAKE_RET0(AnoSDKOnRecvSignature,        CD_SDK_ID_ONRECVSIG)
CD_SDK_FAKE_RET0(AnoSDKDelReportData,          CD_SDK_ID_DELREPORTDATA)
CD_SDK_FAKE_RET0(AnoSDKDelReportData3,         CD_SDK_ID_DELREPORTDATA3)
CD_SDK_FAKE_RET0(AnoSDKDelReportData4,         CD_SDK_ID_DELREPORTDATA4)
CD_SDK_FAKE_RET0(AnoSDKSetUserInfo,            CD_SDK_ID_SETUSERINFO)
CD_SDK_FAKE_RET0(AnoSDKSetUserInfoWithLicense, CD_SDK_ID_SETUSERINFOLIC)
CD_SDK_FAKE_RET0(AnoSDKOnPause,                CD_SDK_ID_ONPAUSE)
CD_SDK_FAKE_RET0(AnoSDKOnResume,               CD_SDK_ID_ONRESUME)
CD_SDK_FAKE_RET0(AnoSDKRegistInfoListener,     CD_SDK_ID_REGINFO)
CD_SDK_FAKE_RET0(AnoSDKFree,                   CD_SDK_ID_FREE)
CD_SDK_FAKE_RET0(AnoSDKOnRecvData,             CD_SDK_ID_ONRECVDATA)
CD_SDK_FAKE_RET0(AnoSDKIoctl,                  CD_SDK_ID_IOCTL)
CD_SDK_FAKE_RET0(AnoSDKIoctlOld,               CD_SDK_ID_IOCTLOLD)

// [FIX 2] Init/InitEx now return 0 (success) — matches callsite MOV W0,#0
extern "C" uint64_t ano_fake_AnoSDKInit(void) {
    CrashDiag_RecordSDKCall(CD_SDK_ID_INIT, 0);
    return 0;
}
extern "C" uint64_t ano_fake_AnoSDKInitEx(void) {
    CrashDiag_RecordSDKCall(CD_SDK_ID_INITEX, 0);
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
#define SLOT_CAP    4096
struct Slot {
    uint64_t    rva;
    char        image[32];
    char        tag[32];
    const char* patch;
    uint32_t    stub_size;
    bool        is_stub;
    bool        done;
    bool        failed;
    uint8_t     discovered_uuid[16];
    const void* discovered_hdr;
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
static std::atomic<bool> g_batch_done{false};
static std::atomic<bool> g_callsite_done{false};
static std::atomic<int>  g_count_got{0};
static std::atomic<int>  g_count_inline{0};
static std::atomic<int>  g_count_callsite{0};
static std::atomic<int>  g_count_verified{0};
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

// ---------- ARM64 encoder [FIX 3] ----------
// Was: LDR x0, #8 ; RET — returns target address as x0 (WRONG)
// Now: LDR x16, #8 ; BR x16 — jumps to target (correct)
static bool encode_ldr_lit_ret(uint8_t out[16], uint64_t target) {
    // LDR x16, #8: imm19=2 (offset 8/4), Rt=16 → 0x58000050
    // BR x16: Rn=16 at bits 9-5 → 0xD61F0200
    uint32_t ldr = 0x58000050u;
    uint32_t br  = 0xD61F0200u;
    memcpy(out + 0, &ldr, 4);
    memcpy(out + 4, &br, 4);
    memcpy(out + 8, &target, 8);
    return true;
}

// ---------- slot helper ----------
static int add_slot_ex(uint64_t rva, const char* image, const char* tag,
                       const char* patch, uint32_t stub_size, bool is_stub,
                       const uint8_t discovered_uuid[16], const void* discovered_hdr) {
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
            Slot& s = g_slots[g_slot_n];
            s.rva  = rva;
            strlcpy(s.image, image, sizeof(s.image));
            strlcpy(s.tag,   tag,   sizeof(s.tag));
            s.patch = patch;
            s.stub_size = stub_size;
            s.is_stub = is_stub;
            s.done = false;
            s.failed = false;
            if (discovered_uuid) memcpy(s.discovered_uuid, discovered_uuid, 16);
            else memset(s.discovered_uuid, 0, 16);
            s.discovered_hdr = discovered_hdr;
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
        add_slot_ex(known[i], "anogs", "known14", PATCH_ZERO, 8, false,
                    nullptr, nullptr);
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

static vm_prot_t query_prot(uintptr_t page_start, size_t span) {
    vm_address_t raddr = (vm_address_t)page_start;
    vm_size_t rsize = 0;
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    vm_region_basic_info_data_64_t info = {};
    mach_port_t obj = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &raddr, &rsize,
                                     VM_REGION_BASIC_INFO_64, (vm_region_info_t)&info,
                                     &cnt, &obj);
    if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
    (void)span;
    if (kr != KERN_SUCCESS || rsize == 0) return VM_PROT_READ | VM_PROT_EXECUTE;
    vm_prot_t p = info.protection;
    if (p == 0) p = info.max_protection;
    if (p == 0) p = VM_PROT_READ | VM_PROT_EXECUTE;
    return p;
}

static uint64_t decode_stub_got(uint64_t stub_va) {
    if (!ptr_readable_safe((void*)stub_va, 12)) return 0;
    uint32_t i0, i1, i2;
    memcpy(&i0, (void*)stub_va, 4);
    memcpy(&i1, (void*)(stub_va + 4), 4);
    memcpy(&i2, (void*)(stub_va + 8), 4);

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

    return page + off;
}

static bool patch_got(void* got_slot, void* new_fn) {
    if (!got_slot || !new_fn) return false;
    if (((uintptr_t)got_slot & 7) != 0) return false;
    if (!ptr_readable_safe(got_slot, 8)) return false;

    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t page_start = (uintptr_t)got_slot & ~(ps - 1);
    vm_prot_t orig_prot = query_prot(page_start, ps);

    kern_return_t kr = vm_protect(mach_task_self(), page_start, ps, false,
                                   VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) return false;

    __atomic_store_n((uint64_t*)got_slot, (uint64_t)(uintptr_t)new_fn, __ATOMIC_RELEASE);

    vm_protect(mach_task_self(), page_start, ps, false, orig_prot);
    return true;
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

static void* find_loaded_image(const char* name, uint8_t uuid[16]) {
    if (!name || !name[0]) { if (uuid) memset(uuid, 0, 16); return NULL; }
    size_t nlen = strlen(name);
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
        if (uuid) {
            uint8_t u[16] = {0};
            if (get_image_uuid((const struct mach_header_64*)hdr, u)) memcpy(uuid, u, 16);
            else memset(uuid, 0, 16);
        }
        return hdr;
    }
    if (uuid) memset(uuid, 0, 16);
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
    uint8_t  uuid[16];
    bool     has_uuid;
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
    } else if (lc->cmd == LC_UUID) {
        memcpy(m->uuid, ((const struct uuid_command*)lc)->uuid, 16);
        m->has_uuid = true;
    }
    return true;
}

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
            const uint8_t* hdr_bytes = (const uint8_t*)info->hdr;
            const struct segment_command_64* seg = ctx.linkedit;
            uint64_t sym_fo = ctx.symtab->symoff - seg->fileoff;
            uint64_t str_fo = ctx.symtab->stroff - seg->fileoff;
            const uint8_t* linkedit_live = hdr_bytes + (seg->vmaddr - info->base_vmaddr);
            const void* sym_p = linkedit_live + sym_fo;
            const void* str_p = linkedit_live + str_fo;
            if (ptr_readable_safe(sym_p, sym_bytes) &&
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
            const uint8_t* hdr_bytes = (const uint8_t*)info->hdr;
            const struct segment_command_64* seg = ctx.linkedit;
            uint64_t ind_fo = ctx.dysymtab->indirectsymoff - seg->fileoff;
            const uint8_t* linkedit_live = hdr_bytes + (seg->vmaddr - info->base_vmaddr);
            const void* ind_p = linkedit_live + ind_fo;
            if (ptr_readable_safe(ind_p, ind_bytes)) {
                m->indirect = (const uint32_t*)ind_p;
                m->nindirect = ctx.dysymtab->nindirectsyms;
            }
        }
    }
    return m->text_size > 0;
}

static uint64_t macho_symtab_lookup(const MachO* m, const char* sym_name) {
    if (!m || !m->syms || !m->strs || !sym_name) return 0;
    if (m->nsyms == 0 || m->strsize == 0) return 0;

    const struct mach_header_64* hdr = (const struct mach_header_64*)m->bytes;
    if (!hdr) return 0;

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

        const struct load_command* lc = (const struct load_command*)(hdr + 1);
        uint64_t off = sizeof(struct mach_header_64);
        uint64_t cmds_end = sizeof(struct mach_header_64) + hdr->sizeofcmds;
        uint32_t rem = hdr->ncmds;
        bool exec_ok = false;
        while (rem > 0 && off + sizeof(*lc) <= cmds_end) {
            if (lc->cmdsize < sizeof(*lc) || off + lc->cmdsize > cmds_end) break;
            if (lc->cmd == LC_SEGMENT_64 &&
                lc->cmdsize >= sizeof(struct segment_command_64)) {
                const struct segment_command_64* seg =
                    (const struct segment_command_64*)lc;
                uint64_t seg_end = 0;
                if (!__builtin_add_overflow(seg->vmaddr, seg->vmsize, &seg_end)) {
                    if (n_value >= seg->vmaddr && n_value < seg_end) {
                        exec_ok = ((seg->initprot | seg->maxprot) & VM_PROT_EXECUTE)
                                  == VM_PROT_EXECUTE;
                        break;
                    }
                }
            }
            off += lc->cmdsize;
            lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
            rem--;
        }
        if (!exec_ok) continue;
        return rva;
    }
    return 0;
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

static bool is_ptr_return_name(const char* name) {
    for (size_t i = 0; i < ARRAYSIZE(kPtrReturnNames); i++) {
        if (strcmp(kPtrReturnNames[i], name) == 0) return true;
    }
    return false;
}

static const char* kImportNames[] = {
    "_ptrace", "_vm_read", "_vm_read_overwrite",
    "_vm_region_64", "_vm_region_recurse_64", "_mach_vm_region_recurse",
    "_task_info", "_pid_for_task", "_task_get_special_port",
    "_getmntinfo", "_proc_regionfilename", "_dladdr",
};

static void add_ano_sdk_slots_from_macho(const MachO* m,
                                         const char* image_tag,
                                         const void* image_hdr,
                                         int* out_stub, int* out_sym) {
    int stub_cnt = 0;
    int sym_cnt  = 0;
    const uint8_t* uuid_ptr = m->has_uuid ? m->uuid : nullptr;

    for (size_t i = 0; i < ARRAYSIZE(kAnoSDKNames); i++) {
        const char* name = kAnoSDKNames[i];
        bool ptr_return = is_ptr_return_name(name);

        uint32_t stub_sz = 0;
        uint64_t sva = mem_stub_for(m, name, &stub_sz);
        if (sva) {
            const char* patch = ptr_return
                ? NULL
                : ((stub_sz >= 8) ? PATCH_ZERO : PATCH_RET);
            if (add_slot_ex(sva - m->base_vmaddr, image_tag, name,
                            patch, stub_sz, true, uuid_ptr, image_hdr)) {
                stub_cnt++;
            }
        }

        uint64_t rva = macho_symtab_lookup(m, name);
        if (rva) {
            const char* patch = ptr_return ? NULL : PATCH_ZERO;
            if (add_slot_ex(rva, image_tag, name, patch, 16, false,
                            uuid_ptr, image_hdr)) {
                sym_cnt++;
            }
        }
    }

    if (out_stub) *out_stub = stub_cnt;
    if (out_sym)  *out_sym  = sym_cnt;
}

static void discover_anogs_live(const MachO* m, const ImageInfo* info) {
    int stub_hits = 0, sdk_stub = 0, sdk_sym = 0;
    (void)info;

    for (size_t i = 0; i < ARRAYSIZE(kStubSymbols); i++) {
        uint32_t stub_sz = 0;
        uint64_t sva = mem_stub_for(m, kStubSymbols[i], &stub_sz);
        if (sva) {
            add_slot_ex(sva - m->base_vmaddr, "anogs", kStubSymbols[i],
                        PATCH_ZERO, stub_sz, true,
                        m->has_uuid ? m->uuid : nullptr, m->bytes);
            stub_hits++;
        }
    }
    for (size_t i = 0; i < ARRAYSIZE(kImportNames); i++) {
        uint32_t stub_sz = 0;
        uint64_t sva = mem_stub_for(m, kImportNames[i], &stub_sz);
        if (sva) {
            const char* p = (stub_sz >= 8) ? PATCH_ZERO : PATCH_RET;
            add_slot_ex(sva - m->base_vmaddr, "anogs", kImportNames[i], p,
                        stub_sz, true,
                        m->has_uuid ? m->uuid : nullptr, m->bytes);
            stub_hits++;
        }
    }

    add_ano_sdk_slots_from_macho(m, "anogs", m->bytes, &sdk_stub, &sdk_sym);

    HUDLog('I', "anogs: crypto_stub=%d SDK_stub=%d SDK_sym=%d (slots=%d ovf=%d)",
           stub_hits, sdk_stub, sdk_sym, g_slot_n, g_slot_overflow);
    diag_bc("INF", "anogs: crypto=%d sdk_stub=%d sdk_sym=%d",
            stub_hits, sdk_stub, sdk_sym);
}

static void discover_st_live(void) {
    int sdk_stub = 0, sdk_sym = 0;
    int st_imports = 0;

    uint32_t img_count = _dyld_image_count();
    for (uint32_t j = 0; j < img_count; j++) {
        const char* p = _dyld_get_image_name(j);
        if (!p || strncmp(p, "/usr/lib/", 9) == 0 || strncmp(p, "/System/", 8) == 0) continue;
        const char* base = strrchr(p, '/');
        base = base ? base + 1 : p;
        uint8_t uuid[16] = {0};
        const void* hdr_ptr = _dyld_get_image_header(j);
        bool have_uuid = false;
        if (hdr_ptr && ptr_readable_safe(hdr_ptr, sizeof(struct mach_header_64))) {
            have_uuid = get_image_uuid((const struct mach_header_64*)hdr_ptr, uuid);
        }
        for (size_t i = 0; i < ARRAYSIZE(kImportNames); i++) {
            uint64_t rvas[4];
            uint32_t sizes[4] = {0};
            int n = runtime_stub_rvas(base, kImportNames[i], rvas, sizes, 4);
            for (int k = 0; k < n; k++) {
                const char* patch = (sizes[k] >= 8) ? PATCH_ZERO : PATCH_RET;
                add_slot_ex(rvas[k], base, kImportNames[i], patch, sizes[k], true,
                            have_uuid ? uuid : nullptr, hdr_ptr);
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
                                              hdr, &sdk_stub, &sdk_sym);
            }
        }
    }

    HUDLog('I', "ST: imports=%d SDK_stub=%d SDK_sym=%d (slots=%d ovf=%d)",
           st_imports, sdk_stub, sdk_sym, g_slot_n, g_slot_overflow);
    diag_bc("INF", "ST: imports=%d sdk_stub=%d sdk_sym=%d",
            st_imports, sdk_stub, sdk_sym);
}

// [FIX 1] pick_fake — route output-param imports to error-return fakes
static void* pick_fake(const Slot& s) {
    const char* tag = s.tag;
    if (strcmp(tag, "_vm_read") == 0) return (void*)&ano_fake_vm_read;
    if (strcmp(tag, "_vm_read_overwrite") == 0) return (void*)&ano_fake_vm_read_overwrite;
    if (strcmp(tag, "_vm_region_64") == 0) return (void*)&ano_fake_vm_region_64;
    if (strcmp(tag, "_vm_region_recurse_64") == 0) return (void*)&ano_fake_vm_region_recurse_64;
    if (strcmp(tag, "_mach_vm_region_recurse") == 0) return (void*)&ano_fake_mach_vm_region_recurse;
    if (strcmp(tag, "_task_info") == 0) return (void*)&ano_fake_task_info;
    if (strcmp(tag, "_pid_for_task") == 0) return (void*)&ano_fake_pid_for_task;
    if (strcmp(tag, "_task_get_special_port") == 0) return (void*)&ano_fake_task_get_special_port;
    if (strcmp(tag, "_AnoSDKGetReportData") == 0) return (void*)&ano_fake_AnoSDKGetReportData;
    if (strcmp(tag, "_AnoSDKGetReportData2") == 0) return (void*)&ano_fake_AnoSDKGetReportData2;
    if (strcmp(tag, "_AnoSDKGetReportData3") == 0) return (void*)&ano_fake_AnoSDKGetReportData3;
    if (strcmp(tag, "_AnoSDKGetReportData4") == 0) return (void*)&ano_fake_AnoSDKGetReportData4;
    if (strcmp(tag, "_AnoSDKOnRecvSignature") == 0) return (void*)&ano_fake_AnoSDKOnRecvSignature;
    if (strcmp(tag, "_AnoSDKDelReportData") == 0) return (void*)&ano_fake_AnoSDKDelReportData;
    if (strcmp(tag, "_AnoSDKDelReportData3") == 0) return (void*)&ano_fake_AnoSDKDelReportData3;
    if (strcmp(tag, "_AnoSDKDelReportData4") == 0) return (void*)&ano_fake_AnoSDKDelReportData4;
    if (strcmp(tag, "_AnoSDKSetUserInfo") == 0) return (void*)&ano_fake_AnoSDKSetUserInfo;
    if (strcmp(tag, "_AnoSDKSetUserInfoWithLicense") == 0) return (void*)&ano_fake_AnoSDKSetUserInfoWithLicense;
    if (strcmp(tag, "_AnoSDKOnPause") == 0) return (void*)&ano_fake_AnoSDKOnPause;
    if (strcmp(tag, "_AnoSDKOnResume") == 0) return (void*)&ano_fake_AnoSDKOnResume;
    if (strcmp(tag, "_AnoSDKRegistInfoListener") == 0) return (void*)&ano_fake_AnoSDKRegistInfoListener;
    if (strcmp(tag, "_AnoSDKFree") == 0) return (void*)&ano_fake_AnoSDKFree;
    if (strcmp(tag, "_AnoSDKInit") == 0) return (void*)&ano_fake_AnoSDKInit;
    if (strcmp(tag, "_AnoSDKInitEx") == 0) return (void*)&ano_fake_AnoSDKInitEx;
    if (strcmp(tag, "_AnoSDKOnRecvData") == 0) return (void*)&ano_fake_AnoSDKOnRecvData;
    if (strcmp(tag, "_AnoSDKIoctl") == 0) return (void*)&ano_fake_AnoSDKIoctl;
    if (strcmp(tag, "_AnoSDKIoctlOld") == 0) return (void*)&ano_fake_AnoSDKIoctlOld;
    if (s.patch == NULL) return (void*)&ano_fake_get_report_data;
    return (void*)&ano_fake_return_zero;
}

// ---------- batch-per-page inline patching ----------
static bool install_page_batch(void) {
    struct PB {
        uintptr_t page_start;
        size_t    span;
        int       slots[64];
        void*     targets[64];
        int       n;
    };
    struct PB batches[128];
    int n_batches = 0;

    uintptr_t ps = (uintptr_t)vm_page_size;

    pthread_mutex_lock(&g_slots_lock);
    for (int i = 0; i < g_slot_n; i++) {
        Slot* s = &g_slots[i];
        if (s->done || s->is_stub) continue;

        uint8_t uuid[16] = {0};
        void* header = find_loaded_image(s->image, uuid);
        if (!header) continue;

        bool has_uuid = false;
        for (int b = 0; b < 16; b++) if (s->discovered_uuid[b]) { has_uuid = true; break; }
        if (has_uuid && memcmp(uuid, s->discovered_uuid, 16) != 0) continue;

        ImageInfo info;
        if (!get_image_info(header, &info)) continue;
        bool exec = false;
        void* target = rva_to_live(&info, s->rva, &exec, nullptr);
        if (!target || !exec) continue;

        size_t need = s->patch ? strlen(s->patch) / 2 : 16;
        if (need == 0) need = 4;
        uintptr_t t = (uintptr_t)target;

        if (((t & (ps - 1)) + need) > ps) continue;
        if (!ptr_readable_safe(target, need)) continue;

        uintptr_t page = t & ~(ps - 1);
        int bi = -1;
        for (int b = 0; b < n_batches; b++) {
            if (batches[b].page_start == page) { bi = b; break; }
        }
        if (bi < 0 && n_batches < 128) {
            bi = n_batches++;
            batches[bi].page_start = page;
            batches[bi].span = ps;
            batches[bi].n = 0;
        }
        if (bi < 0 || batches[bi].n >= 64) continue;
        int k = batches[bi].n++;
        batches[bi].slots[k] = i;
        batches[bi].targets[k] = target;
    }
    pthread_mutex_unlock(&g_slots_lock);

    int patched = 0;
    for (int b = 0; b < n_batches; b++) {
        struct PB* B = &batches[b];
        if (B->n == 0) continue;

        kern_return_t kr = vm_protect(mach_task_self(), B->page_start, B->span,
                                       false, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
        if (kr != KERN_SUCCESS) {
            HUDLog('E', "BATCH_PROTECT fail kr=%d page=0x%llx",
                   (int)kr, (unsigned long long)B->page_start);
            for (int k = 0; k < B->n; k++) {
                Slot* s = &g_slots[B->slots[k]];
                s->done = true; s->failed = true;
            }
            continue;
        }

        for (int k = 0; k < B->n; k++) {
            int idx = B->slots[k];
            Slot* s = &g_slots[idx];
            void* target = B->targets[k];
            bool ok = false;
            const char* method = "";

            if (s->patch == NULL) {
                // [FIX 3] LDR x16, #8; BR x16 — actually jumps to stub
                uint8_t bytes[16] = {0};
                encode_ldr_lit_ret(bytes, (uint64_t)(uintptr_t)&ano_sdk_report_stub);
                uint32_t i0, i1; uint64_t lit;
                memcpy(&i0, bytes, 4);
                memcpy(&i1, bytes + 4, 4);
                memcpy(&lit, bytes + 8, 8);
                // Write branch first, then literal, then final branch-instruction
                // ensures any concurrent execution sees consistent state.
                __atomic_store_n((uint32_t*)((uint8_t*)target + 4), i1, __ATOMIC_RELEASE);
                if ((((uintptr_t)target + 8) & 7) == 0) {
                    __atomic_store_n((uint64_t*)((uint8_t*)target + 8), lit, __ATOMIC_RELEASE);
                } else {
                    uint32_t lo = (uint32_t)lit, hi = (uint32_t)(lit >> 32);
                    __atomic_store_n((uint32_t*)((uint8_t*)target + 8),  lo, __ATOMIC_RELEASE);
                    __atomic_store_n((uint32_t*)((uint8_t*)target + 12), hi, __ATOMIC_RELEASE);
                }
                __atomic_store_n((uint32_t*)target, i0, __ATOMIC_RELEASE);
                ok = (memcmp(target, bytes, 16) == 0);
                method = "batch_ptr";
            } else {
                size_t nb = strlen(s->patch) / 2;
                uint8_t bytes[8] = {0};
                hex2bytes_sized(s->patch, bytes, 8);
                if (nb == 8 && (((uintptr_t)target & 7) == 0)) {
                    uint64_t v; memcpy(&v, bytes, 8);
                    __atomic_store_n((uint64_t*)target, v, __ATOMIC_RELEASE);
                } else if (nb == 8) {
                    uint32_t lo, hi;
                    memcpy(&lo, bytes, 4); memcpy(&hi, bytes + 4, 4);
                    __atomic_store_n((uint32_t*)target, lo, __ATOMIC_RELEASE);
                    __atomic_store_n((uint32_t*)target + 1, hi, __ATOMIC_RELEASE);
                } else {
                    uint32_t v; memcpy(&v, bytes, 4);
                    __atomic_store_n((uint32_t*)target, v, __ATOMIC_RELEASE);
                }
                ok = (memcmp(target, bytes, nb) == 0);
                method = "batch_zero";
            }

            if (ok) {
                s->done = true;
                g_count_inline.fetch_add(1);
                patched++;
                HUDLog('O', "BATCH_INLINE [%s] 0x%llx [%s] -> %s",
                       s->image, s->rva, s->tag, method);
                diag_bc("OK", "BATCH_INLINE [%s] 0x%llx [%s] -> %s",
                        s->image, s->rva, s->tag, method);
            } else {
                s->done = true; s->failed = true;
                HUDLog('E', "BATCH_INLINE_FAIL [%s] 0x%llx [%s]",
                       s->image, s->rva, s->tag);
                diag_bc("ERR", "BATCH_INLINE_FAIL [%s] 0x%llx [%s]",
                        s->image, s->rva, s->tag);
            }
        }

        sys_icache_invalidate((void*)B->page_start, B->span);
        __builtin_arm_isb(0xf);
    }

    HUDLog('I', "batch done: batches=%d patched=%d", n_batches, patched);
    diag_bc("INF", "batch done: batches=%d patched=%d", n_batches, patched);
    return patched > 0;
}

// ============================================================
// [FIX 4] scan_st_callsites — skip ptr-return targets
//   Ptr-return functions (GetReportData*) need valid buffer + size=0 from GOT.
//   MOV W0,#0 returns NULL — SDK might treat as error/crash.
// ============================================================
struct BlHit {
    uintptr_t addr;
    uint32_t  new_insn;
    uint64_t  rva;
    const char* symbol;
};

static int scan_st_callsites(void) {
    uint8_t uuid[16] = {0};
    void* st_hdr = find_loaded_image("ShadowTrackerExtra", uuid);
    if (!st_hdr) {
        HUDLog('W', "callsite: ST not loaded");
        return 0;
    }

    ImageInfo st_info;
    if (!get_image_info(st_hdr, &st_info)) return 0;

    MachO st_macho;
    if (!load_macho_from_image(&st_info, &st_macho)) return 0;

    if (st_macho.text_size < 4 || st_macho.text_vmaddr < st_macho.base_vmaddr) {
        HUDLog('W', "callsite: ST text invalid");
        return 0;
    }

    struct Target { uint64_t stub_va; const char* symbol; };
    struct Target targets[64];
    int n_targets = 0;
    for (size_t i = 0; i < ARRAYSIZE(kAnoSDKNames) && n_targets < 64; i++) {
        uint32_t stub_sz = 0;
        uint64_t sva = mem_stub_for(&st_macho, kAnoSDKNames[i], &stub_sz);
        if (sva && sva >= st_macho.base_vmaddr) {
            targets[n_targets].stub_va = sva;
            targets[n_targets].symbol  = kAnoSDKNames[i];
            n_targets++;
        }
    }
    if (n_targets == 0) {
        HUDLog('I', "callsite: no ST stubs for AnoSDK");
        return 0;
    }

    HUDLog('I', "callsite: scanning ST __text, %d targets, size=0x%llx",
           n_targets, (unsigned long long)st_macho.text_size);

    uint64_t text_start_va = st_macho.text_vmaddr;
    uint64_t text_off = text_start_va - st_macho.base_vmaddr;
    const uint8_t* text_base = st_macho.bytes + text_off;
    uint64_t text_size = st_macho.text_size;

    static struct BlHit hits[4096];
    int n_hits = 0;
    int n_scanned = 0;
    int n_skipped_ptr = 0;

    for (uint64_t off = 0; off + 4 <= text_size; off += 4) {
        uint32_t insn;
        memcpy(&insn, text_base + off, 4);

        if ((insn & 0xFC000000u) != 0x94000000u) continue;

        int32_t imm26 = (int32_t)(insn & 0x03FFFFFFu);
        if (imm26 & 0x02000000) imm26 |= 0xFC000000;

        int64_t pc_va = (int64_t)text_start_va + (int64_t)off;
        int64_t target_va = pc_va + ((int64_t)imm26 << 2);

        for (int t = 0; t < n_targets; t++) {
            if ((uint64_t)target_va != targets[t].stub_va) continue;

            // [FIX 4] Skip ptr-return targets — GOT fake handles them (valid buffer)
            if (is_ptr_return_name(targets[t].symbol)) {
                n_skipped_ptr++;
                break;
            }

            uint32_t new_insn = INSN_MOV_W0_ZERO;
            if (n_hits < 4096) {
                hits[n_hits].addr     = (uintptr_t)(text_base + off);
                hits[n_hits].new_insn = new_insn;
                hits[n_hits].rva      = (uint64_t)hits[n_hits].addr
                                        - (uint64_t)st_macho.bytes
                                        + st_macho.base_vmaddr;
                hits[n_hits].symbol   = targets[t].symbol;
                HUDLog('O', "0x%llx: BL %s -> MOV W0,#0",
                       (unsigned long long)hits[n_hits].addr,
                       targets[t].symbol);
                n_hits++;
            }
            break;
        }
        n_scanned++;
    }

    HUDLog('I', "callsite: scanned %d insns, %d hits, %d ptr-return skipped (GOT handles)",
           n_scanned, n_hits, n_skipped_ptr);
    if (n_hits == 0) return 0;

    for (int i = 1; i < n_hits; i++) {
        struct BlHit key = hits[i];
        uintptr_t key_page = key.addr & ~((uintptr_t)vm_page_size - 1);
        int j = i - 1;
        while (j >= 0 && (hits[j].addr & ~((uintptr_t)vm_page_size - 1)) > key_page) {
            hits[j + 1] = hits[j];
            j--;
        }
        hits[j + 1] = key;
    }

    uintptr_t ps = (uintptr_t)vm_page_size;
    int patched = 0;
    int verified = 0;
    int failed = 0;
    int i = 0;
    while (i < n_hits) {
        uintptr_t page = hits[i].addr & ~(ps - 1);
        int j = i + 1;
        while (j < n_hits && (hits[j].addr & ~(ps - 1)) == page) j++;

        kern_return_t kr = vm_protect(mach_task_self(), page, ps, false,
                                       VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
        if (kr != KERN_SUCCESS) {
            HUDLog('E', "callsite protect fail page=0x%llx kr=%d",
                   (unsigned long long)page, (int)kr);
            failed += (j - i);
            i = j;
            continue;
        }

        for (int k = i; k < j; k++) {
            __atomic_store_n((uint32_t*)hits[k].addr, hits[k].new_insn, __ATOMIC_RELEASE);
            patched++;
        }

        sys_icache_invalidate((void*)page, ps);
        __builtin_arm_isb(0xf);

        for (int k = i; k < j; k++) {
            uint32_t after = 0;
            memcpy(&after, (void*)hits[k].addr, 4);
            if (after == hits[k].new_insn) {
                verified++;
            } else {
                HUDLog('E', "callsite verify fail 0x%llx [%s] got=0x%08x want=0x%08x",
                       (unsigned long long)hits[k].addr,
                       hits[k].symbol, after, hits[k].new_insn);
                failed++;
            }
        }

        i = j;
    }

    HUDLog('O', "callsite patched: %d/%d hits, verified=%d failed=%d",
           patched, n_hits, verified, failed);
    diag_bc("OK", "callsite patched: %d/%d verified=%d failed=%d",
            patched, n_hits, verified, failed);

    g_count_callsite.fetch_add(patched);
    g_count_verified.fetch_add(verified);
    g_count_skipped.fetch_add(failed);
    return patched;
}

// ---------- install ----------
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

        bool both_disc = g_disc_anogs_done.load(std::memory_order_acquire) &&
                         g_disc_st_done.load(std::memory_order_acquire);

        if (both_disc && !g_batch_done.load(std::memory_order_acquire)) {
            CrashDiag_MarkBootStep("BATCH_START");
            CrashDiag_SetPhase("batch_patching");
            install_page_batch();
            g_batch_done.store(true, std::memory_order_release);
            CrashDiag_MarkBootStep("BATCH_DONE");
        }

        if (both_disc && !g_callsite_done.load(std::memory_order_acquire)) {
            CrashDiag_SetPhase("callsite_patching");
            scan_st_callsites();
            g_callsite_done.store(true, std::memory_order_release);
        }

        CrashDiag_SetPhase("patching");

        pthread_mutex_lock(&g_slots_lock);
        for (int i = 0; i < g_slot_n; i++) {
            if (g_slots[i].done) continue;
            if (!g_slots[i].is_stub) continue;

            uint8_t uuid[16] = {0};
            void* header = find_loaded_image(g_slots[i].image, uuid);
            if (!header) continue;

            bool slot_has_uuid = false;
            for (int b = 0; b < 16; b++) {
                if (g_slots[i].discovered_uuid[b] != 0) { slot_has_uuid = true; break; }
            }
            if (slot_has_uuid && memcmp(uuid, g_slots[i].discovered_uuid, 16) != 0) {
                HUDLog('W', "UUID_DRIFT [%s] 0x%llx [%s]",
                       g_slots[i].image, g_slots[i].rva, g_slots[i].tag);
                diag_bc("WRN", "UUID_DRIFT [%s] 0x%llx [%s]",
                        g_slots[i].image, g_slots[i].rva, g_slots[i].tag);
                if (strcmp(g_slots[i].image, "anogs") == 0) {
                    g_disc_anogs_done.store(false, std::memory_order_release);
                } else if (strcmp(g_slots[i].image, "ShadowTrackerExtra") == 0) {
                    g_disc_st_done.store(false, std::memory_order_release);
                }
                continue;
            }

            ImageInfo info;
            if (!get_image_info(header, &info)) continue;

            bool exec = false, in_any = false;
            void* target = rva_to_live(&info, g_slots[i].rva, &exec, &in_any);
            if (!target) continue;

            if (!exec) {
                g_slots[i].done = true; g_slots[i].failed = true;
                HUDLog('E', "NOEXEC [%s] 0x%llx [%s]",
                       g_slots[i].image, g_slots[i].rva, g_slots[i].tag);
                diag_bc("ERR", "NOEXEC [%s] 0x%llx [%s]",
                        g_slots[i].image, g_slots[i].rva, g_slots[i].tag);
                continue;
            }

            uint64_t stub_va = (uint64_t)(uintptr_t)target;
            uint64_t got_slot = decode_stub_got(stub_va);
            if (!got_slot) {
                g_slots[i].done = true; g_slots[i].failed = true;
                uint32_t d0 = 0, d1 = 0, d2 = 0;
                if (ptr_readable_safe(target, 12)) {
                    memcpy(&d0, target, 4);
                    memcpy(&d1, (uint8_t*)target + 4, 4);
                    memcpy(&d2, (uint8_t*)target + 8, 4);
                }
                HUDLog('E', "DECODE_FAIL [%s] stub=0x%llx [%s] insns=[%08x %08x %08x]",
                       g_slots[i].image, stub_va, g_slots[i].tag, d0, d1, d2);
                diag_bc("ERR", "DECODE_FAIL [%s] stub=0x%llx [%s]",
                        g_slots[i].image, stub_va, g_slots[i].tag);
                continue;
            }

            void* new_fn = pick_fake(g_slots[i]);
            bool ok = patch_got((void*)got_slot, new_fn);
            if (ok) {
                g_slots[i].done = true;
                g_count_got.fetch_add(1);
                const char* fn_name =
                    (new_fn == (void*)&ano_fake_vm_read)           ? "vm_read" :
                    (new_fn == (void*)&ano_fake_vm_read_overwrite) ? "vm_read_overwrite" :
                    (new_fn == (void*)&ano_fake_vm_region_64)     ? "vm_region_64" :
                    (new_fn == (void*)&ano_fake_vm_region_recurse_64) ? "vm_region_recurse_64" :
                    (new_fn == (void*)&ano_fake_mach_vm_region_recurse) ? "mach_vm_region_recurse" :
                    (new_fn == (void*)&ano_fake_task_info)         ? "task_info" :
                    (new_fn == (void*)&ano_fake_pid_for_task)      ? "pid_for_task" :
                    (new_fn == (void*)&ano_fake_task_get_special_port) ? "task_get_special_port" :
                    (new_fn == (void*)&ano_fake_AnoSDKGetReportData)  ? "sdk_getreport1" :
                    (new_fn == (void*)&ano_fake_AnoSDKGetReportData2) ? "sdk_getreport2" :
                    (new_fn == (void*)&ano_fake_AnoSDKInit)           ? "sdk_init" :
                    (new_fn == (void*)&ano_fake_AnoSDKInitEx)         ? "sdk_initex" :
                    (new_fn == (void*)&ano_fake_get_report_data)      ? "get_report_data" :
                                                                         "sdk_return_zero";
                HUDLog('O', "GOT_PATCH [%s] stub=0x%llx got=0x%llx [%s] -> %s",
                       g_slots[i].image, stub_va, got_slot, g_slots[i].tag, fn_name);
                diag_bc("OK", "GOT_PATCH [%s] stub=0x%llx [%s] -> %s",
                        g_slots[i].image, stub_va, g_slots[i].tag, fn_name);
            } else {
                g_slots[i].done = true; g_slots[i].failed = true;
                HUDLog('E', "GOT_FAIL [%s] stub=0x%llx got=0x%llx [%s]",
                       g_slots[i].image, stub_va, got_slot, g_slots[i].tag);
                diag_bc("ERR", "GOT_FAIL [%s] stub=0x%llx got=0x%llx [%s]",
                        g_slots[i].image, stub_va, got_slot, g_slots[i].tag);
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
                HUDLog('I', "round %d: ok=%d fail=%d pending=%d anogs=%d st=%d batch=%d cs=%d",
                       round, done_ok, done_fail, pending,
                       g_disc_anogs_done.load() ? 1 : 0,
                       g_disc_st_done.load() ? 1 : 0,
                       g_batch_done.load() ? 1 : 0,
                       g_callsite_done.load() ? 1 : 0);
            }
            last_ok = done_ok; last_fail = done_fail; last_pend = pending;
        }

        both_disc = g_disc_anogs_done.load(std::memory_order_acquire) &&
                    g_disc_st_done.load(std::memory_order_acquire);
        if (pending == 0 && both_disc) {
            install_state_t st;
            if (done_fail == 0 && done_ok > 0) st = INSTALL_COMPLETE;
            else if (done_ok > 0)              st = INSTALL_PARTIAL;
            else                               st = INSTALL_FAILED;
            g_install_state.store(st, std::memory_order_release);

            const char* st_s = (st == INSTALL_COMPLETE) ? "COMPLETE" :
                               (st == INSTALL_PARTIAL)  ? "PARTIAL"  : "FAILED";
            HUDLog(st == INSTALL_COMPLETE ? 'O' : 'W',
                   "===== %s: ok=%d fail=%d pending=0 =====", st_s, done_ok, done_fail);
            CrashDiag_MarkBootStep("BOOT_COMPLETE");
            drained = true;
            break;
        }
        usleep(500 * 1000);
    }

    if (!drained &&
        g_install_state.load(std::memory_order_acquire) == INSTALL_NONE) {
        install_state_t st = (final_ok > 0) ? INSTALL_PARTIAL : INSTALL_FAILED;
        g_install_state.store(st, std::memory_order_release);
        HUDLog('W', "===== TIMEOUT: ok=%d fail=%d pending=%d =====",
               final_ok, final_fail, final_pend);
        CrashDiag_MarkBootStep("BOOT_TIMEOUT");
    }

    HUDLog('I', "===== GOT=%d inline=%d callsite=%d verified=%d skipped=%d =====",
           g_count_got.load(), g_count_inline.load(),
           g_count_callsite.load(), g_count_verified.load(),
           g_count_skipped.load());
    diag_bc("INF", "install_all done: GOT=%d inline=%d callsite=%d verified=%d skipped=%d",
            g_count_got.load(), g_count_inline.load(),
            g_count_callsite.load(), g_count_verified.load(),
            g_count_skipped.load());

    CrashDiag_SetPhase("done");
}

// ---------- reset ----------
static void reset_install_state(void) {
    g_disc_anogs_done.store(false, std::memory_order_release);
    g_disc_st_done.store(false, std::memory_order_release);
    g_batch_done.store(false, std::memory_order_release);
    g_callsite_done.store(false, std::memory_order_release);
    g_count_got.store(0, std::memory_order_release);
    g_count_inline.store(0, std::memory_order_release);
    g_count_callsite.store(0, std::memory_order_release);
    g_count_verified.store(0, std::memory_order_release);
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
