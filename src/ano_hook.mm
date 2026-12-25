// ano_hook.mm — iOS arm64 / arm64e, non-jailbroken — v20
//
// Changes over v19:
//   [1] BL fallback no longer writes an 8-byte "MOV;RET" over a 4-byte BL.
//       It writes ONE 4-byte instruction: B <fake> (or MOV W0,#imm when the
//       fake is out of +/-128MB range). v19 clobbered the instruction that
//       follows every BL and forced the *caller* to return early.
//   [2] Function-entry patches are a single 4-byte B <fake> whenever the fake
//       is reachable. 8/12-byte sequences are only used when LC_FUNCTION_STARTS
//       proves the function is big enough, so a patch never spills into the
//       next function.
//   [3] arm64e authenticated stubs (__auth_stubs / BRAA / BLRAA) are decoded
//       (ADRP+ADD+LDR+BRAA form). They are NOT GOT-patched (the slot holds a
//       signed pointer); the stub entry itself is patched inline instead.
//   [4] Per-import fakes: APIs where 0 means "success" now return a proper
//       failure code (task_info / vm_region_* -> KERN_FAILURE, SecItem* ->
//       errSecItemNotFound, CCCrypt* -> kCCParamError, CC_* hash -> returns md
//       after zeroing it). v19 returned 0 for all of them, leaving the caller's
//       out-params unwritten.
//   [5] decrypt_known() validates the decrypted RVAs against the live anogs
//       __TEXT (range + alignment + prologue sanity) before creating slots.
//       A key/version mismatch used to patch random code at random addresses.
//   [6] find_loaded_image() returns the FIRST match (v19 returned the second
//       image with a different UUID when a dylib was listed twice).
//   [7] Page protection is restored to the real original protection, and
//       VM_PROT_EXECUTE is kept during the write window.
//   [8] Image/MachO cache (no per-slot dyld scans), early finalize when nothing
//       changes for 10 rounds, unresolved slots reported as skipped instead of
//       spinning the full 300 s.
//   [9] macho_symtab_lookup() only accepts symbols that live in __TEXT.
//  [10] Slot image name widened to 64 bytes so long image names are not
//       truncated into a name that never matches again.

#import <Foundation/Foundation.h>
#import "log_overlay.h"
#import "crash_diagnostics.h"
#include "chacha20.h"
#include "enc_offsets.h"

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
#include <stdio.h>
#include <stdlib.h>

#define ARRAYSIZE(x) (sizeof(x) / sizeof((x)[0]))

// ---------- patch payload kinds ----------
typedef enum : uint8_t {
    PK_ZERO   = 0,   // return 0
    PK_MINUS1 = 1,   // return -1 (int)
    PK_PTR    = 2,   // return pointer to the safe report buffer
    PK_RET    = 3,   // plain RET (leave W0/X0 untouched)
} patch_kind_t;

// ---------- Fake functions ----------
extern "C" uint64_t ano_fake_return_zero(void)  { return 0; }
extern "C" int32_t  ano_fake_return_minus1(void) { return -1; }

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

// kern_return_t failure (KERN_FAILURE). Never report success without filling
// the caller's out-parameters.
extern "C" uint32_t ano_fake_kern_failure(void) { return 5; }

// OSStatus errSecItemNotFound
extern "C" int32_t ano_fake_sec_notfound(void) { return -25300; }

// CCCryptorStatus kCCParamError
extern "C" int32_t ano_fake_cc_error(void) { return -4300; }

// CommonCrypto hash: returns the md buffer it was given (after zeroing it),
// never NULL, so callers that use the return value do not dereference NULL.
extern "C" void* ano_fake_cc_md5(const void* d, uint32_t l, void* md) {
    (void)d; (void)l;
    if (md) memset(md, 0, 16);
    return md;
}
extern "C" void* ano_fake_cc_sha1(const void* d, uint32_t l, void* md) {
    (void)d; (void)l;
    if (md) memset(md, 0, 20);
    return md;
}
extern "C" void* ano_fake_cc_sha256(const void* d, uint32_t l, void* md) {
    (void)d; (void)l;
    if (md) memset(md, 0, 32);
    return md;
}
extern "C" void* ano_fake_cc_sha512(const void* d, uint32_t l, void* md) {
    (void)d; (void)l;
    if (md) memset(md, 0, 64);
    return md;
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
    uint64_t      rva;
    char          image[64];
    char          tag[40];
    patch_kind_t  kind;
    uint32_t      stub_size;
    bool          is_stub;
    bool          done;
    bool          failed;
    bool          skipped;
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

// ---------- safe probe ----------
static_assert(sizeof(vm_address_t) == sizeof(uintptr_t), "vm_address_t width");
static_assert(sizeof(vm_size_t)   == sizeof(uintptr_t), "vm_size_t width");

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

static bool prot_query(uintptr_t addr, vm_prot_t* out) {
    vm_address_t ra = (vm_address_t)addr;
    vm_size_t rs = 0;
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64;
    vm_region_basic_info_data_64_t info;
    mach_port_t obj = MACH_PORT_NULL;
    kern_return_t kr = vm_region_64(mach_task_self(), &ra, &rs,
                                    VM_REGION_BASIC_INFO_64,
                                    (vm_region_info_t)&info, &cnt, &obj);
    if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);
    if (kr != KERN_SUCCESS || rs == 0) return false;
    if (out) *out = info.protection;
    return true;
}

// ---------- raw patching ----------
// Writes up to 4 instruction words. Keeps EXECUTE during the write window and
// restores the page to its REAL original protection afterwards.
static bool patch_words(void* target, const uint32_t* words, int count) {
    if (!target || !words || count <= 0 || count > 4) return false;
    uintptr_t addr = (uintptr_t)target;
    if ((addr & 3) != 0) return false;
    size_t n = (size_t)count * 4;
    if (!ptr_readable_safe(target, n)) return false;

    vm_prot_t orig = VM_PROT_READ | VM_PROT_EXECUTE;
    bool have_orig = prot_query(addr, &orig);
    if (!have_orig) orig = VM_PROT_READ | VM_PROT_EXECUTE;

    uintptr_t ps = (uintptr_t)vm_page_size;
    uintptr_t page = addr & ~(ps - 1);
    uintptr_t end = 0;
    if (__builtin_add_overflow(addr, (uintptr_t)n, &end)) return false;
    size_t span = ((end - page) + ps - 1) & ~(ps - 1);

    vm_prot_t want = orig | VM_PROT_READ | VM_PROT_EXECUTE | VM_PROT_WRITE | VM_PROT_COPY;
    kern_return_t kr = vm_protect(mach_task_self(), page, span, false, want);
    if (kr != KERN_SUCCESS)
        kr = vm_protect(mach_task_self(), page, span, false,
                        VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS)
        kr = vm_protect(mach_task_self(), page, span, false,
                        VM_PROT_READ | VM_PROT_WRITE);
    if (kr != KERN_SUCCESS) return false;

    for (int i = 0; i < count; i++) {
        __atomic_store_n((uint32_t*)addr + i, words[i], __ATOMIC_RELEASE);
    }
    sys_icache_invalidate(target, n);
    __builtin_arm_isb(0xf);

    vm_protect(mach_task_self(), page, span, false, orig & ~VM_PROT_WRITE);

    return memcmp(target, words, n) == 0;
}

// ---------- branch encodings ----------
static uint64_t adrp_page(uint64_t pc, uint32_t insn) {
    int64_t immlo = (int64_t)((insn >> 29) & 3u);
    int64_t immhi = (int64_t)((insn >> 5) & 0x7FFFFu);
    int64_t imm21 = (immhi << 2) | immlo;
    if (imm21 & (1LL << 20)) imm21 |= ~((1LL << 21) - 1);
    return (pc & ~0xFFFULL) + (uint64_t)(imm21 << 12);
}

static bool encode_b(uint64_t from, uint64_t to, uint32_t* out) {
    int64_t d = (int64_t)(to - from);
    if ((d & 3) != 0) return false;
    int64_t imm = d >> 2;
    if (imm < -(1LL << 25) || imm >= (1LL << 25)) return false;
    *out = 0x14000000u | ((uint32_t)imm & 0x03FFFFFFu);
    return true;
}

// ADRP X0, page(target); ADD X0, X0, #off; RET
static bool encode_adrp_add_ret(uint64_t from, uint64_t target, uint32_t out[3]) {
    uint64_t from_page = from & ~0xFFFULL;
    uint64_t tgt_page  = target & ~0xFFFULL;
    int64_t pages = (int64_t)(tgt_page - from_page) >> 12;
    if (pages < -(1LL << 20) || pages >= (1LL << 20)) return false;
    uint32_t immlo = (uint32_t)(pages & 3);
    uint32_t immhi = (uint32_t)((pages >> 2) & 0x7FFFF);
    out[0] = 0x90000000u | (immlo << 29) | (immhi << 5);              // ADRP X0, page
    out[1] = 0x91000000u | ((uint32_t)(target & 0xFFF) << 10);         // ADD  X0, X0, #off
    out[2] = 0xD65F03C0u;                                             // RET
    return true;
}

// ---------- GOT stub decoder (plain + arm64e authenticated) ----------
struct StubDec { uint64_t got; bool is_auth; bool ok; };

static StubDec decode_stub_got(uint64_t stub_va, uint32_t stub_size) {
    StubDec r = {0, false, false};
    if (stub_size < 8 || stub_size > 32) stub_size = 16;
    if (!ptr_readable_safe((void*)stub_va, stub_size)) return r;

    uint32_t w[4] = {0, 0, 0, 0};
    for (uint32_t i = 0; i < 4; i++) {
        if (4u * i + 4u > stub_size) break;
        memcpy(&w[i], (const void*)(stub_va + 4u * i), 4);
    }

    // 1) find the ADRP that seeds the stub register (x16 / x17)
    int ai = -1;
    uint32_t reg = 0;
    for (int i = 0; i < 3; i++) {
        if ((w[i] & 0x9F000000u) == 0x90000000u) {
            uint32_t rd = w[i] & 0x1Fu;
            if (rd == 16u || rd == 17u) { ai = i; reg = rd; break; }
        }
    }
    if (ai < 0) return r;

    uint64_t cur = adrp_page(stub_va + 4u * (uint64_t)ai, w[ai]);
    int i = ai + 1;

    // 2) optional ADD xN, xN, #imm12  (page offset form)
    if (i < 4) {
        uint32_t wi = w[i];
        if ((wi & 0xFF800000u) == 0x91000000u &&
            (wi & 0x1Fu) == reg && ((wi >> 5) & 0x1Fu) == reg) {
            uint64_t imm12 = (wi >> 10) & 0xFFFu;
            uint64_t sh = (wi >> 22) & 1u;
            cur += sh ? (imm12 << 12) : imm12;
            i++;
        }
    }
    if (i >= 4) return r;

    // 3) LDR xN, [xN, #off]
    {
        uint32_t wi = w[i];
        if ((wi & 0xFFC00000u) == 0xF9400000u &&
            (wi & 0x1Fu) == reg && ((wi >> 5) & 0x1Fu) == reg) {
            cur += ((uint64_t)((wi >> 10) & 0xFFFu)) << 3;
            i++;
        } else {
            return r;
        }
    }
    if (i >= 4) return r;

    // 4) register branch (BR / BLR / BRAA / BLRAA / BRAB / BLRAB)
    {
        uint32_t br = w[i];
        if ((br & 0xFF000000u) != 0xD6000000u) return r;
        if ((br & 0x1Fu) != reg) return r;
        bool auth = (br & 0x800u) != 0;   // bit 11 = authenticated branch
        if (!ptr_readable_safe((void*)cur, 8)) return r;
        r.got = cur;
        r.is_auth = auth;
        r.ok = true;
        return r;
    }
}

// ---------- patch helpers ----------
static uint64_t fake_addr_for(patch_kind_t kind) {
    switch (kind) {
        case PK_MINUS1: return (uint64_t)(uintptr_t)&ano_fake_return_minus1;
        case PK_PTR:    return (uint64_t)(uintptr_t)&ano_fake_get_report_data;
        default:        return (uint64_t)(uintptr_t)&ano_fake_return_zero;
    }
}

// Puts `target` (a call site, a stub entry, or a function entry) into a state
// where it "returns <kind>" using AT MOST 8 bytes and never touching anything
// outside the patched range.
static bool patch_entry_generic(void* target, uint64_t fn_size, patch_kind_t kind,
                                bool is_call_site, const char** method) {
    uint64_t addr = (uint64_t)(uintptr_t)target;

    if (kind == PK_RET) {
        uint32_t ret = 0xD65F03C0u;
        if (patch_words(target, &ret, 1)) { if (method) *method = "ret"; return true; }
        return false;
    }

    // 1-word: B <fake>  (works for call sites and for function entries)
    uint32_t b = 0;
    if (encode_b(addr, fake_addr_for(kind), &b) && patch_words(target, &b, 1)) {
        if (method) *method = "b_fake";
        return true;
    }

    if (is_call_site) {
        // At a call site the caller simply continues; W0 must carry the value.
        uint32_t mov = (kind == PK_MINUS1) ? 0x12800000u : 0x52800000u; // MOVN/MOVZ W0,#0
        if (patch_words(target, &mov, 1)) { if (method) *method = "mov_w0"; return true; }
        return false;
    }

    // Function entry: 3 words for pointer returns, 2 words otherwise.
    if (kind == PK_PTR && (fn_size == 0 || fn_size >= 12)) {
        uint32_t seq[3];
        if (encode_adrp_add_ret(addr, (uint64_t)(uintptr_t)g_safe_report, seq) &&
            patch_words(target, seq, 3)) {
            if (method) *method = "adrp_add_ret";
            return true;
        }
    }
    if (fn_size == 0 || fn_size >= 8) {
        uint32_t seq[2];
        seq[0] = (kind == PK_MINUS1) ? 0x12800000u : 0xD2800000u; // MOVN W0,#0 / MOVZ X0,#0
        seq[1] = 0xD65F03C0u;                                     // RET
        if (patch_words(target, seq, 2)) { if (method) *method = "mov_ret"; return true; }
    }
    return false;
}

// ---------- GOT patch ----------
static bool patch_got(void* got_slot, void* new_fn) {
    if (!got_slot || !new_fn) return false;
    if (((uintptr_t)got_slot & 7) != 0) return false;
    uintptr_t val = (uintptr_t)new_fn;
    uint32_t w[2] = { (uint32_t)(val & 0xFFFFFFFFu), (uint32_t)(val >> 32) };
    return patch_words(got_slot, w, 2);
}

// ---------- ImageInfo + Mach-O ----------
struct ImageInfo {
    const struct mach_header_64* hdr;
    uint64_t base_vmaddr;
    uint64_t text_vmaddr;
    uint64_t text_size;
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
    uint64_t base_vmaddr, text_vmaddr, text_size;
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
                    ctx->text_size   = sec[s].size;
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
    out->text_size   = ctx.found_text ? ctx.text_size : 0;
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

// First match wins (v19 returned the second image with a different UUID).
static void* find_loaded_image(const char* name, uint8_t uuid[16]) {
    if (!name || !name[0]) return NULL;
    size_t nlen = strlen(name);
    uint32_t img_count = _dyld_image_count();
    for (uint32_t i = 0; i < img_count; i++) {
        const char* p = _dyld_get_image_name(i);
        if (!p) continue;
        const char* b = strrchr(p, '/');
        b = b ? b + 1 : p;
        bool exact = (strcmp(b, name) == 0);
        bool prefix = (strcmp(b + nlen, ".dylib") == 0 && strncmp(b, name, nlen) == 0);
        bool trunc = (nlen >= 63 && strncmp(b, name, nlen) == 0);
        if (!exact && !prefix && !trunc) continue;
        void* hdr = (void*)_dyld_get_image_header(i);
        if (!ptr_readable_safe(hdr, sizeof(struct mach_header_64))) continue;
        if (uuid) {
            uint8_t u[16] = {0};
            if (get_image_uuid((const struct mach_header_64*)hdr, u)) memcpy(uuid, u, 16);
            else memset(uuid, 0, 16);
        }
        return hdr;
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

// ---------- MachO live view ----------
struct StubSec { uint64_t vmaddr; uint32_t count; uint32_t stub_size; uint32_t ind_base; };
struct StrSec  { uint64_t addr; uint64_t size; };

struct MachO {
    char image_name[64];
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
    uint32_t* func_starts;
    uint32_t  n_func_starts;
};

struct macho_scan_ctx {
    MachO* m;
    const struct symtab_command*   symtab;
    const struct dysymtab_command* dysymtab;
    const struct segment_command_64* linkedit;
    const struct linkedit_data_command* func_starts;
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
    } else if (lc->cmd == LC_FUNCTION_STARTS) {
        ctx->func_starts = (const struct linkedit_data_command*)lc;
    }
    return true;
}

// file offset -> live pointer, using the segment table (no assumption that
// __TEXT is the only segment with fileoff 0).
static const uint8_t* file_off_to_live(const ImageInfo* info, uint64_t foff, uint64_t fsize) {
    const struct mach_header_64* hdr = info->hdr;
    const struct load_command* lc = (const struct load_command*)(hdr + 1);
    uint64_t off = sizeof(struct mach_header_64);
    uint64_t cmds_end = sizeof(struct mach_header_64) + hdr->sizeofcmds;
    uint32_t remaining = hdr->ncmds;
    while (remaining > 0 && off + sizeof(*lc) <= cmds_end) {
        if (lc->cmdsize < sizeof(*lc) || off + lc->cmdsize > cmds_end) break;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64* seg = (const struct segment_command_64*)lc;
            uint64_t seg_fo_end = 0;
            if (!__builtin_add_overflow(seg->fileoff, seg->filesize, &seg_fo_end) &&
                seg->filesize > 0 &&
                foff >= seg->fileoff && foff + fsize <= seg_fo_end &&
                seg->vmaddr >= info->base_vmaddr) {
                return (const uint8_t*)hdr + (seg->vmaddr - info->base_vmaddr) + (foff - seg->fileoff);
            }
        }
        off += lc->cmdsize;
        lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
        remaining--;
    }
    return NULL;
}

static void parse_function_starts(const ImageInfo* info, MachO* m) {
    m->func_starts = NULL;
    m->n_func_starts = 0;
    if (!info->has_function_starts) return;

    // Locate the LC_FUNCTION_STARTS command.
    const struct mach_header_64* hdr = info->hdr;
    const struct load_command* lc = (const struct load_command*)(hdr + 1);
    uint64_t off = sizeof(struct mach_header_64);
    uint64_t cmds_end = sizeof(struct mach_header_64) + hdr->sizeofcmds;
    uint32_t remaining = hdr->ncmds;
    const struct linkedit_data_command* fs = NULL;
    while (remaining > 0 && off + sizeof(*lc) <= cmds_end) {
        if (lc->cmdsize < sizeof(*lc) || off + lc->cmdsize > cmds_end) break;
        if (lc->cmd == LC_FUNCTION_STARTS) { fs = (const struct linkedit_data_command*)lc; break; }
        off += lc->cmdsize;
        lc = (const struct load_command*)((const uint8_t*)lc + lc->cmdsize);
        remaining--;
    }
    if (!fs || fs->datasize == 0 || fs->datasize > (16u << 20)) return;

    const uint8_t* p = file_off_to_live(info, fs->dataoff, fs->datasize);
    if (!p || !ptr_readable_safe(p, fs->datasize)) return;

    const uint8_t* end = p + fs->datasize;
    const uint8_t* q = p;
    uint64_t va = info->text_vmaddr;
    uint32_t count = 0;
    while (q < end) {
        if (*q == 0) { q++; continue; }
        uint64_t delta = 0; int shift = 0;
        while (q < end) {
            uint8_t byte = *q++;
            delta |= (uint64_t)(byte & 0x7Fu) << shift;
            if ((byte & 0x80u) == 0) break;
            shift += 7;
            if (shift > 63) { delta = 0; break; }
        }
        if (delta == 0) break;
        va += delta;
        count++;
        if (count >= (1u << 20)) break;
    }
    if (count == 0 || count >= (1u << 20)) return;

    uint32_t* arr = (uint32_t*)malloc((size_t)count * sizeof(uint32_t));
    if (!arr) return;

    uint32_t n = 0;
    q = p;
    va = info->text_vmaddr;
    while (q < end && n < count) {
        if (*q == 0) { q++; continue; }
        uint64_t delta = 0; int shift = 0;
        while (q < end) {
            uint8_t byte = *q++;
            delta |= (uint64_t)(byte & 0x7Fu) << shift;
            if ((byte & 0x80u) == 0) break;
            shift += 7;
            if (shift > 63) { delta = 0; break; }
        }
        if (delta == 0) break;
        va += delta;
        if (va >= info->base_vmaddr) {
            uint64_t rva = va - info->base_vmaddr;
            if (rva <= 0xFFFFFFFFULL) arr[n++] = (uint32_t)rva;
        }
    }
    m->func_starts = arr;
    m->n_func_starts = n;
}

static void free_macho(MachO* m) {
    if (!m) return;
    if (m->func_starts) { free(m->func_starts); m->func_starts = NULL; }
    m->n_func_starts = 0;
}

// 0 = unknown (not a known function start, or no LC_FUNCTION_STARTS)
static uint64_t macho_func_size(const MachO* m, uint64_t rva) {
    if (!m || !m->func_starts || m->n_func_starts == 0) return 0;
    uint32_t lo = 0, hi = m->n_func_starts;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if ((uint64_t)m->func_starts[mid] < rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo >= m->n_func_starts || (uint64_t)m->func_starts[lo] != rva) return 0;
    uint64_t text_lo = m->text_vmaddr - m->base_vmaddr;
    uint64_t next = (lo + 1 < m->n_func_starts)
        ? (uint64_t)m->func_starts[lo + 1]
        : (text_lo + m->text_size);
    return (next > rva) ? (next - rva) : 0;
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
    parse_function_starts(info, m);
    return m->text_size > 0;
}

static uint64_t macho_symtab_lookup(const MachO* m, const char* sym_name) {
    if (!m || !m->syms || !m->strs || !sym_name) return 0;
    if (m->nsyms == 0 || m->strsize == 0) return 0;
    uint64_t text_rva = m->text_vmaddr - m->base_vmaddr;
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
        // Only accept symbols that live in __TEXT (v19 could patch data).
        if (rva < text_rva) continue;
        if (rva >= text_rva + m->text_size) continue;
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

// ---------- image cache ----------
struct ImgCtx {
    bool valid;
    char name[64];
    const void* hdr;
    ImageInfo info;
    MachO m;
};

#define IMGCTX_N 4
static ImgCtx g_imgctx[IMGCTX_N];
static uint32_t g_imgctx_dyld_count = 0xFFFFFFFFu;
static int g_imgctx_rr = 0;
static pthread_mutex_t g_imgctx_lock = PTHREAD_MUTEX_INITIALIZER;

static void imgctx_clear_locked(void) {
    for (int i = 0; i < IMGCTX_N; i++) {
        if (g_imgctx[i].valid) free_macho(&g_imgctx[i].m);
        g_imgctx[i].valid = false;
    }
}

// Single-threaded use (install thread). Builds and caches ImageInfo + MachO.
static ImgCtx* imgctx_get(const char* name) {
    if (!name || !name[0]) return NULL;
    pthread_mutex_lock(&g_imgctx_lock);

    uint32_t dc = _dyld_image_count();
    if (dc != g_imgctx_dyld_count) {
        imgctx_clear_locked();
        g_imgctx_dyld_count = dc;
    }
    for (int i = 0; i < IMGCTX_N; i++) {
        if (g_imgctx[i].valid && strcmp(g_imgctx[i].name, name) == 0) {
            pthread_mutex_unlock(&g_imgctx_lock);
            return &g_imgctx[i];
        }
    }

    uint8_t uuid[16] = {0};
    void* hdr = find_loaded_image(name, uuid);
    if (!hdr) { pthread_mutex_unlock(&g_imgctx_lock); return NULL; }

    ImageInfo info;
    if (!get_image_info(hdr, &info)) { pthread_mutex_unlock(&g_imgctx_lock); return NULL; }

    ImgCtx* slot = NULL;
    for (int i = 0; i < IMGCTX_N; i++) {
        if (!g_imgctx[i].valid) { slot = &g_imgctx[i]; break; }
    }
    if (!slot) {
        slot = &g_imgctx[g_imgctx_rr % IMGCTX_N];
        g_imgctx_rr++;
        free_macho(&slot->m);
        slot->valid = false;
    }

    strlcpy(slot->name, name, sizeof(slot->name));
    slot->hdr = hdr;
    slot->info = info;
    if (!load_macho_from_image(&info, &slot->m)) {
        free_macho(&slot->m);
        slot->valid = false;
        pthread_mutex_unlock(&g_imgctx_lock);
        return NULL;
    }
    strlcpy(slot->m.image_name, name, sizeof(slot->m.image_name));
    slot->valid = true;

    pthread_mutex_unlock(&g_imgctx_lock);
    return slot;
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

static patch_kind_t kind_for_ano_name(const char* name) {
    if (is_init_name(name))    return PK_MINUS1;
    if (is_ptr_return_name(name)) return PK_PTR;
    return PK_ZERO;
}

static const char* kImportNames[] = {
    "_ptrace", "_vm_read", "_vm_read_overwrite",
    "_vm_region_64", "_vm_region_recurse_64", "_mach_vm_region_recurse",
    "_task_info", "_pid_for_task", "_task_get_special_port",
    "_getmntinfo", "_proc_regionfilename", "_dladdr",
};

// ---------- fake selection for GOT slots ----------
static void* import_fake_for(const char* tag, patch_kind_t kind) {
    if (!tag) tag = "";
    if (strcmp(tag, "_vm_read") == 0)           return (void*)&ano_fake_vm_read;
    if (strcmp(tag, "_vm_read_overwrite") == 0) return (void*)&ano_fake_vm_read_overwrite;

    if (strcmp(tag, "_SecItemCopyMatching") == 0 ||
        strcmp(tag, "_SecItemAdd") == 0 ||
        strcmp(tag, "_SecItemDelete") == 0 ||
        strcmp(tag, "_SecItemUpdate") == 0)     return (void*)&ano_fake_sec_notfound;

    if (strcmp(tag, "_CC_MD5") == 0)     return (void*)&ano_fake_cc_md5;
    if (strcmp(tag, "_CC_SHA1") == 0)    return (void*)&ano_fake_cc_sha1;
    if (strcmp(tag, "_CC_SHA256") == 0)  return (void*)&ano_fake_cc_sha256;
    if (strcmp(tag, "_CC_SHA512") == 0)  return (void*)&ano_fake_cc_sha512;

    if (strcmp(tag, "_CCCrypt") == 0 ||
        strcmp(tag, "_CCCryptorCreate") == 0)   return (void*)&ano_fake_cc_error;

    if (strcmp(tag, "_task_info") == 0 ||
        strcmp(tag, "_pid_for_task") == 0 ||
        strcmp(tag, "_task_get_special_port") == 0 ||
        strcmp(tag, "_vm_region_64") == 0 ||
        strcmp(tag, "_vm_region_recurse_64") == 0 ||
        strcmp(tag, "_mach_vm_region_recurse") == 0) return (void*)&ano_fake_kern_failure;

    if (kind == PK_MINUS1) return (void*)&ano_fake_return_minus1;
    if (kind == PK_PTR)    return (void*)&ano_fake_get_report_data;
    return (void*)&ano_fake_return_zero;
}

// ============================================================
// Slot discovery
// ============================================================
static int add_slot(uint64_t rva, const char* image, const char* tag,
                    patch_kind_t kind, uint32_t stub_size, bool is_stub) {
    if (!image || !tag) return 0;
    if ((rva & 3ULL) != 0) return 0;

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
            g_slots[g_slot_n].kind = kind;
            g_slots[g_slot_n].stub_size = stub_size;
            g_slots[g_slot_n].is_stub = is_stub;
            g_slots[g_slot_n].done = false;
            g_slots[g_slot_n].failed = false;
            g_slots[g_slot_n].skipped = false;
            g_slot_n++;
            added = 1;
        } else {
            g_slot_overflow++;
        }
    }
    pthread_mutex_unlock(&g_slots_lock);
    return added;
}

// Decrypted "known" offsets — validated against the live anogs __TEXT.
// A mismatched key / app version decodes to garbage; those must never become
// patch targets.
static bool looks_like_prologue(uint32_t w) {
    if (w == 0 || w == 0xFFFFFFFFu) return false;
    if (w == 0xD503237Fu || w == 0xD503233Fu) return true;          // pacibsp / paciasp
    if ((w & 0xFFFFFF1Fu) == 0xD503201Fu) return true;              // nop / hint / bti space
    if ((w & 0xFFC00000u) == 0xA9000000u) return true;              // STP (offset)
    if ((w & 0xFFC00000u) == 0xA9800000u) return true;              // STP (pre-index)
    if ((w & 0xFF800000u) == 0xD1000000u) return true;              // SUB imm
    if ((w & 0xFF800000u) == 0x91000000u) return true;              // ADD imm (mov x29,sp)
    if ((w & 0x9F800000u) == 0x90000000u) return true;              // ADRP
    if ((w & 0xBF800000u) == 0x18000000u) return true;              // LDR literal
    if ((w & 0xFF000000u) == 0xF9000000u) return true;              // STR (offset)
    if ((w & 0xFFE00000u) == 0xFC000000u) return true;              // STP/STR (SIMD)
    return false;
}

static void decrypt_known(const MachO* m, const ImageInfo* info) {
    if (kOffsetsCount == 0 || kOffsetsCount > 4096) return;
    if (!m || !info || m->text_size < 4) return;

    size_t bytes = (size_t)kOffsetsCount * sizeof(uint32_t);
    uint32_t* known = (uint32_t*)calloc(kOffsetsCount, sizeof(uint32_t));
    if (!known) return;
    memcpy(known, kEncOffsets, bytes);
    chacha20_xor((uint8_t*)known, bytes, kOffsetsKey, kOffsetsNonce);

    uint64_t text_lo = m->text_vmaddr - m->base_vmaddr;
    uint64_t text_hi = text_lo + m->text_size;

    int in_text = 0, prologue = 0;
    for (uint32_t i = 0; i < kOffsetsCount; i++) {
        uint64_t rva = known[i];
        if ((rva & 3) != 0) continue;
        if (rva < text_lo || rva + 4 > text_hi) continue;
        uint32_t w = 0;
        memcpy(&w, (const uint8_t*)info->hdr + rva, 4);
        in_text++;
        if (looks_like_prologue(w)) prologue++;
    }

    bool ok = (in_text * 5 >= (int)kOffsetsCount * 4) &&
              (in_text < 8 || prologue * 2 >= in_text);
    if (!ok) {
        HUDLog('E', "known14 rejected: in_text=%d/%u prologue=%d (key/version mismatch?)",
               in_text, kOffsetsCount, prologue);
        diag_bc("ERR", "known14 rejected: in_text=%d/%u prologue=%d",
                in_text, kOffsetsCount, prologue);
        memset(known, 0, bytes);
        free(known);
        return;
    }

    int added = 0;
    for (uint32_t i = 0; i < kOffsetsCount; i++) {
        uint64_t rva = known[i];
        if ((rva & 3) != 0) continue;
        if (rva < text_lo || rva + 4 > text_hi) continue;
        if (add_slot(rva, "anogs", "known14", PK_RET, 4, false)) added++;
    }
    HUDLog('I', "known14 accepted: %u offsets (%d slots)", kOffsetsCount, added);
    memset(known, 0, bytes);
    free(known);
}

static void add_ano_sdk_slots_from_macho(const MachO* m,
                                         const char* image_tag,
                                         int* out_stub, int* out_sym) {
    int stub_cnt = 0, sym_cnt = 0;
    for (size_t i = 0; i < ARRAYSIZE(kAnoSDKNames); i++) {
        const char* name = kAnoSDKNames[i];
        patch_kind_t kind = kind_for_ano_name(name);

        uint32_t stub_sz = 0;
        uint64_t sva = mem_stub_for(m, name, &stub_sz);
        if (sva) {
            if (add_slot(sva - m->base_vmaddr, image_tag, name, kind, stub_sz, true))
                stub_cnt++;
        }

        uint64_t rva = macho_symtab_lookup(m, name);
        if (rva) {
            if (add_slot(rva, image_tag, name, kind, 16, false))
                sym_cnt++;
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
            add_slot(sva - m->base_vmaddr, "anogs", kStubSymbols[i],
                     PK_ZERO, stub_sz, true);
            stub_hits++;
        }
    }
    for (size_t i = 0; i < ARRAYSIZE(kImportNames); i++) {
        uint32_t stub_sz = 0;
        uint64_t sva = mem_stub_for(m, kImportNames[i], &stub_sz);
        if (sva) {
            add_slot(sva - m->base_vmaddr, "anogs", kImportNames[i],
                     PK_ZERO, stub_sz, true);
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
                add_slot(rvas[k], base, kImportNames[i], PK_ZERO, sizes[k], true);
                st_imports++;
            }
        }
    }

    ImgCtx* c = imgctx_get("ShadowTrackerExtra");
    if (c) {
        add_ano_sdk_slots_from_macho(&c->m, "ShadowTrackerExtra", &sdk_stub, &sdk_sym);
    }

    HUDLog('I', "ST: imports=%d SDK_stub=%d SDK_sym=%d (slots=%d ovf=%d)",
           st_imports, sdk_stub, sdk_sym, g_slot_n, g_slot_overflow);
    diag_bc("INF", "ST: imports=%d sdk_stub=%d sdk_sym=%d",
            st_imports, sdk_stub, sdk_sym);
}

// ============================================================
// BL fallback — patch BL sites targeting AnoSDK functions.
// 4 bytes only: B <fake> , or MOV W0,#imm when B is out of range.
// The instruction after the BL is NEVER touched.
// ============================================================
static int patch_bl_calls_in_image(ImgCtx* c,
                                   const uint64_t* targets,
                                   const patch_kind_t* kinds,
                                   int target_count) {
    const ImageInfo* info = &c->info;
    const MachO* m = &c->m;
    if (!info->valid || m->text_size < 4 || target_count <= 0) return 0;

    uint64_t lo = m->text_vmaddr;
    uint64_t hi = lo + m->text_size;
    if (hi < lo) return 0;
    const uint8_t* text_base = m->bytes + (lo - m->base_vmaddr);

    int patched = 0;
    for (uint64_t pc = lo; pc + 4 <= hi; pc += 4) {
        uint32_t insn = 0;
        memcpy(&insn, text_base + (pc - lo), 4);
        if ((insn & 0xFC000000u) != 0x94000000u) continue;  // BL

        int64_t imm26 = (int64_t)(insn & 0x03FFFFFFu);
        if (imm26 & (1LL << 25)) imm26 -= (1LL << 26);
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
            if (tgt != targets[k]) continue;
            void* live = (void*)((uint8_t*)info->hdr + (pc - info->base_vmaddr));
            const char* method = "?";
            if (patch_entry_generic(live, 4, kinds[k], true, &method)) patched++;
            break;
        }
    }
    return patched;
}

static void bl_fallback_pass(void) {
    uint64_t targets[128];
    patch_kind_t kinds[128];
    int tn = 0;

    ImgCtx* c = imgctx_get("anogs");
    if (c) {
        for (size_t i = 0; i < ARRAYSIZE(kAnoSDKNames) && tn < 128; i++) {
            uint64_t rva = macho_symtab_lookup(&c->m, kAnoSDKNames[i]);
            if (!rva) continue;
            targets[tn] = c->info.base_vmaddr + rva;
            kinds[tn] = kind_for_ano_name(kAnoSDKNames[i]);
            tn++;
        }
    }

    ImgCtx* st = imgctx_get("ShadowTrackerExtra");
    if (st) {
        for (size_t i = 0; i < ARRAYSIZE(kAnoSDKNames) && tn < 128; i++) {
            uint32_t sz = 0;
            uint64_t sva = mem_stub_for(&st->m, kAnoSDKNames[i], &sz);
            if (!sva) continue;
            uint64_t abs = st->info.base_vmaddr + (sva - st->m.base_vmaddr);
            bool dup = false;
            for (int k = 0; k < tn; k++) if (targets[k] == abs) { dup = true; break; }
            if (dup) continue;
            targets[tn] = abs;
            kinds[tn] = kind_for_ano_name(kAnoSDKNames[i]);
            tn++;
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

        ImgCtx* c2 = imgctx_get(base);
        if (!c2) continue;

        int n = patch_bl_calls_in_image(c2, targets, kinds, tn);
        if (n > 0) {
            total += n;
            g_count_bl.fetch_add(n);
            HUDLog('O', "BL_PATCH [%s] %d sites", base, n);
            diag_bc("OK", "BL_PATCH [%s] %d sites", base, n);
        }
    }
    HUDLog('I', "BL fallback: total=%d patches", total);
    diag_bc("INF", "BL fallback: %d patches", total);
}

// ---------- install ----------
static void install_all(void) {
    CrashDiag_EnsureThreadAltStack();
    CrashDiag_SetPhase("install_start");
    CrashDiag_InspectRuntimeHandlers("pre_patch");

    HUDLog('I', "runtime patch v20: %d preloaded slots, polling...", g_slot_n);
    diag_bc("INF", "install_all start: %d slots", g_slot_n);

    int idle_rounds = 0;
    int prev_done = -1;
    bool drained = false;
    int last_round = 0;

    for (int round = 0; round < 600; round++) {
        last_round = round;

        if (!g_disc_anogs_done.load(std::memory_order_acquire)) {
            CrashDiag_SetPhase("discover_anogs");
            ImgCtx* c = imgctx_get("anogs");
            if (c) {
                discover_anogs_live(&c->m, &c->info);
                decrypt_known(&c->m, &c->info);
                g_disc_anogs_done.store(true, std::memory_order_release);
            }
        }
        if (!g_disc_st_done.load(std::memory_order_acquire)) {
            CrashDiag_SetPhase("discover_st");
            if (imgctx_get("ShadowTrackerExtra")) {
                discover_st_live();
                g_disc_st_done.store(true, std::memory_order_release);
            }
        }

        CrashDiag_SetPhase("patching");

        pthread_mutex_lock(&g_slots_lock);
        for (int i = 0; i < g_slot_n; i++) {
            if (g_slots[i].done) continue;

            ImgCtx* c = imgctx_get(g_slots[i].image);
            if (!c) continue;

            bool exec = false, in_any = false;
            void* target = rva_to_live(&c->info, g_slots[i].rva, &exec, &in_any);
            if (!target) continue;

            if (!exec) {
                g_slots[i].done = true; g_slots[i].failed = true;
                HUDLog('E', "NOEXEC [%s] 0x%llx [%s]",
                       g_slots[i].image, g_slots[i].rva, g_slots[i].tag);
                diag_bc("ERR", "NOEXEC [%s] 0x%llx [%s]",
                        g_slots[i].image, g_slots[i].rva, g_slots[i].tag);
                continue;
            }

            bool ok = false;
            bool via_got = false;
            const char* method = "?";

            if (g_slots[i].is_stub) {
                StubDec d = decode_stub_got((uint64_t)(uintptr_t)target, g_slots[i].stub_size);
                if (d.ok && !d.is_auth) {
                    void* fn = import_fake_for(g_slots[i].tag, g_slots[i].kind);
                    if (patch_got((void*)(uintptr_t)d.got, fn)) {
                        ok = true; via_got = true; method = "got";
                    }
                }
                if (!ok) {
                    ok = patch_entry_generic(target, 4, g_slots[i].kind, true, &method);
                    if (ok && d.ok && d.is_auth) method = "stub_auth_inline";
                }
            } else {
                uint64_t fs = macho_func_size(&c->m, g_slots[i].rva);
                ok = patch_entry_generic(target, fs, g_slots[i].kind, false, &method);
            }

            if (ok) {
                g_slots[i].done = true;
                if (via_got) g_count_got.fetch_add(1);
                else         g_count_inline.fetch_add(1);
                HUDLog('O', "PATCH [%s] 0x%llx [%s] -> %s (%s)",
                       g_slots[i].image, g_slots[i].rva, g_slots[i].tag, method,
                       via_got ? "got" : (g_slots[i].is_stub ? "stub" : "entry"));
                diag_bc("OK", "PATCH [%s] 0x%llx [%s] %s",
                        g_slots[i].image, g_slots[i].rva, g_slots[i].tag, method);
            } else {
                g_slots[i].done = true; g_slots[i].failed = true;
                HUDLog('E', "PATCH_FAIL [%s] 0x%llx [%s] avail=%u",
                       g_slots[i].image, g_slots[i].rva, g_slots[i].tag,
                       g_slots[i].stub_size);
                diag_bc("ERR", "PATCH_FAIL [%s] 0x%llx [%s]",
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

        if (round < 5 || round % 20 == 0) {
            HUDLog('I', "round %d: ok=%d fail=%d pending=%d anogs=%d st=%d",
                   round, done_ok, done_fail, pending,
                   g_disc_anogs_done.load() ? 1 : 0,
                   g_disc_st_done.load() ? 1 : 0);
        }

        bool both_disc = g_disc_anogs_done.load(std::memory_order_acquire) &&
                         g_disc_st_done.load(std::memory_order_acquire);
        if (both_disc) {
            if (pending == 0) { drained = true; break; }
            int done = done_ok + done_fail;
            if (done == prev_done) {
                if (++idle_rounds >= 10) { drained = true; break; }
            } else {
                idle_rounds = 0;
                prev_done = done;
            }
        }
        usleep(500 * 1000);
    }

    // ---- BL fallback before finalizing state ----
    CrashDiag_SetPhase("bl_fallback");
    bl_fallback_pass();

    pthread_mutex_lock(&g_slots_lock);
    int ok_n = 0, fail_n = 0, skip_n = 0;
    for (int i = 0; i < g_slot_n; i++) {
        if (!g_slots[i].done) {
            g_slots[i].done = true;
            g_slots[i].skipped = true;
        }
        if (g_slots[i].skipped) skip_n++;
        else if (g_slots[i].failed) fail_n++;
        else ok_n++;
    }
    pthread_mutex_unlock(&g_slots_lock);
    g_count_skipped.store(skip_n, std::memory_order_release);

    install_state_t st;
    if (fail_n == 0 && skip_n == 0 && ok_n > 0) st = INSTALL_COMPLETE;
    else if (ok_n > 0)                          st = INSTALL_PARTIAL;
    else                                        st = INSTALL_FAILED;
    g_install_state.store(st, std::memory_order_release);

    const char* st_s = (st == INSTALL_COMPLETE) ? "COMPLETE" :
                       (st == INSTALL_PARTIAL)  ? "PARTIAL"  : "FAILED";
    HUDLog(st == INSTALL_COMPLETE ? 'O' : 'W',
           "===== %s: ok=%d fail=%d skipped=%d drained=%d round=%d =====",
           st_s, ok_n, fail_n, skip_n, drained ? 1 : 0, last_round);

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
        g_slots[i].skipped = false;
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
        usleep(100 * 1000);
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
