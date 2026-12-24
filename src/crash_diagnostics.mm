// crash_diagnostics.mm — Unified 3-Layer iOS arm64 Crash & Mach-O Diagnostics Engine [v25]
// Features:
//   - Live dyld Mach-O Image Tracker (_dyld_register_func_for_add_image / remove_image, 1536 slots)
//   - Latest Mach-O Libraries Ring + LC_UUID / LC_BUILD_VERSION / LC_ENCRYPTION_INFO_64 / LC_LOAD_DYLIB Inspector
//   - Async-Signal-Safe arm64 FP StackWalk + Local LC_SYMTAB Symbol Resolver via vm_read_overwrite (zero dladdr)
//   - Seqlock-protected SDK Call Ring + Boot Step & Previous Crash Correlation (fixes v24 swap bug)
//   - Mach Exception Ports (decoded masks) + sigaction + CrashSight/UQMCrash + sbxk FNV-1a Dedup
// Compile with: -std=c++17 -fobjc-arc

#if !__has_feature(objc_arc)
#error "crash_diagnostics.mm requires ARC (-fobjc-arc)"
#endif

#import "crash_diagnostics.h"
#import "log_overlay.h"

#import <UIKit/UIKit.h>
#import <mach/mach.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <pthread.h>
#import <signal.h>
#import <sys/ucontext.h>
#import <fcntl.h>
#import <unistd.h>
#import <limits.h>
#import <time.h>

#if __has_include(<os/proc.h>)
#import <os/proc.h>
#define CD_HAS_OS_PROC 1
#else
#define CD_HAS_OS_PROC 0
#endif

#if defined(__has_feature)
#if __has_feature(ptrauth_calls)
#import <ptrauth.h>
#endif
#endif

#ifndef MH_DYLIB_IN_CACHE
#define MH_DYLIB_IN_CACHE 0x80000000U
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <mutex>
#include <string>

namespace {

static constexpr int kCrashSignals[] = {
    SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGSYS
};
static constexpr size_t kCrashSignalCount = sizeof(kCrashSignals) / sizeof(kCrashSignals[0]);

enum SessionState : int {
    kStateBooting    = 0,
    kStateForeground = 1,
    kStateBackground = 2,
    kStateCleanExit  = 3
};

// ============================================================================
//  Layer 1 State (POSIX paths + Seqlock Breadcrumbs + Hang/OOM Monitors)
// ============================================================================

static constexpr size_t kBreadcrumbSlots = 32;
static constexpr size_t kBreadcrumbLen   = 192;
static constexpr size_t kPhaseLen        = 96;
static constexpr size_t kMaxReportBytes  = 9200;

struct BreadcrumbSlot {
    std::atomic<uint32_t> guard{0};
    char                  text[kBreadcrumbLen];
};

static char                  g_base_dir[PATH_MAX]          = {};
static char                  g_path_l1_session[PATH_MAX]   = {};
static char                  g_path_l1_tmp[PATH_MAX]       = {};
static char                  g_path_l2_crash[PATH_MAX]     = {};
static char                  g_path_l3_pending[PATH_MAX]   = {};
static char                  g_path_l3_sbxk_hash[PATH_MAX] = {};
static std::atomic<bool>     g_paths_ready{false};

static BreadcrumbSlot        g_breadcrumbs[kBreadcrumbSlots];
static std::atomic<uint64_t> g_bc_write_idx{0};
static std::mutex            g_bc_write_mtx;

static std::atomic<uint32_t> g_phase_guard{0};
static char                  g_phase_buf[kPhaseLen] = "boot";
static std::mutex            g_phase_write_mtx;

static std::atomic<uint32_t> g_boot_step_guard{0};
static char                  g_boot_step_buf[64] = "BOOT_START";
static std::mutex            g_boot_step_write_mtx;
static std::atomic<uint32_t> g_boot_step_count{0};
static std::atomic<uint64_t> g_boot_complete_ms{0};
static std::atomic<uint64_t> g_hud_ready_ms{0};

static std::atomic<int>      g_session_state{kStateBooting};
static std::atomic<uint32_t> g_mem_warnings{0};
static std::atomic<uint64_t> g_mem_peak_kb{0};
static std::atomic<uint64_t> g_last_flush_ms{0};
static std::atomic<uint64_t> g_main_last_pong_ms{0};
static std::atomic<uint64_t> g_main_max_hang_ms{0};
static std::atomic<bool>     g_main_ping_inflight{false};
static std::atomic<uint32_t> g_cs_stuck_count{0};
static std::atomic<uint32_t> g_cs_exc_count{0};

static struct timespec       g_start_mono = {};
static std::mutex            g_session_io_mtx;

// ============================================================================
//  [v25] Seqlock-Protected SDK Call Ring (Lock-free & Async-Signal-Safe)
// ============================================================================

static constexpr uint32_t kSDKMaxIds   = 64;
static constexpr size_t   kSDKCallRing = 128;

struct SDKCallSlot {
    std::atomic<uint32_t> guard{0};
    uint32_t              sdk_id = 0;
    uint32_t              state  = 0;
    uint64_t              ret_val = 0;
    uint64_t              timestamp_ms = 0;
    char                  phase[kPhaseLen];
};

static SDKCallSlot           g_sdk_calls[kSDKCallRing];
static std::atomic<uint64_t> g_sdk_call_ring_idx{0};
static std::mutex            g_sdk_ring_write_mtx;
static std::atomic<uint64_t> g_sdk_total{0};
static std::atomic<uint64_t> g_sdk_per_id[kSDKMaxIds]   = {};
static std::atomic<uint64_t> g_sdk_first_ms[kSDKMaxIds] = {};
static std::atomic<uint64_t> g_sdk_last_ms[kSDKMaxIds]  = {};
static std::atomic<uint32_t> g_last_sdk_id{0xFFFFFFFFU};
static std::atomic<uint64_t> g_last_sdk_ret{0};
static std::atomic<uint64_t> g_last_sdk_call_ms{0};

// ============================================================================
//  [v25] Live Mach-O / dyld Image Tracker (1536 slots + Recent Ring)
// ============================================================================

static constexpr size_t kMaxTrackedImages  = 1536;
static constexpr size_t kRecentImagesRing  = 64;

struct MachOImageInfo {
    std::atomic<uint32_t> guard{0};
    uint64_t              header_addr = 0;
    int64_t               slide       = 0;
    uint64_t              text_start  = 0;
    uint64_t              text_end    = 0;
    uint64_t              symtab_addr = 0;
    uint64_t              strtab_addr = 0;
    uint32_t              nsyms       = 0;
    uint32_t              strsize     = 0;
    uint32_t              filetype    = 0;
    uint32_t              flags       = 0;
    uint32_t              load_order  = 0;
    uint64_t              load_ms     = 0;
    uint8_t               uuid[16]    = {};
    bool                  has_uuid    = false;
    bool                  in_cache    = false;
    bool                  encrypted   = false;
    std::atomic<bool>     unloaded{false};
    char                  name[56]    = {};
    char                  path[160]   = {};
};

static MachOImageInfo        g_live_images[kMaxTrackedImages];
static std::atomic<size_t>   g_live_img_count{0};
static std::atomic<uint32_t> g_live_custom_count{0};
static std::atomic<uint32_t> g_img_load_seq{0};
static std::atomic<bool>     g_dyld_hooks_registered{false};
static std::atomic<bool>     g_dyld_initial_done{false};
static std::atomic<uint32_t> g_last_custom_img_slot{0xFFFFFFFFU};

// حلقة فهارس آخر مكتبات Mach-O حُمّلت (تتبع فوري بدون Mutex للقراءة)
static std::atomic<uint32_t> g_recent_img_slots[kRecentImagesRing];
static std::atomic<uint64_t> g_recent_img_write_idx{0};
static std::atomic<uint64_t> g_recent_announced_idx{0};

// ============================================================================
//  Layer 2 State (Multi-Thread AltStack + Signal/Exception Handlers)
// ============================================================================

static constexpr size_t kAltStackSlots = 8;
static constexpr size_t kAltStackBytes = (SIGSTKSZ > 65536 ? SIGSTKSZ : 65536);
static uint8_t               g_alt_stack_pool[kAltStackSlots][kAltStackBytes];
static std::atomic<size_t>   g_alt_stack_next{0};
static thread_local bool     tl_altstack_done = false;

static struct sigaction      g_prev_sigactions[kCrashSignalCount];
static bool                  g_sig_installed[kCrashSignalCount] = {};
static NSUncaughtExceptionHandler* g_prev_ns_handler   = nullptr;
static std::terminate_handler      g_prev_term_handler = nullptr;
static std::atomic<bool>     g_l2_crash_captured{false};
static std::atomic<bool>     g_chain_mode{false};

// ============================================================================
//  Layer 3 State (Recovery + sbxk + CrashSight)
// ============================================================================

static std::atomic<bool>     g_bootstrapped{false};
static std::atomic<bool>     g_observers_installed{false};
static std::atomic<bool>     g_l3_staged{false};
static std::atomic<bool>     g_hud_ready{false};

static std::mutex            g_l3_mtx;
static std::string           g_l3_pending_delivery;
static std::string           g_l3_retained_report; // تبقى محفوظة طوال الجلسة لتحليل AnalyzeBootCrash
static uint64_t              g_l3_sbxk_hash_to_commit = 0;

static std::atomic<bool (*)(void)>    g_probe_is_last_crash{nullptr};
static std::atomic<int64_t (*)(void)> g_probe_get_crash_tid{nullptr};
static std::atomic<bool>              g_cs_last_crash_reported{false};

static dispatch_source_t     g_watchdog_timer = nil;

// ============================================================================
//  Async-Signal-Safe Primitives (POSIX write only — zero malloc/mutex/ObjC)
// ============================================================================

static void raw_write_all(int fd, const char* s, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, s, len);
        if (n <= 0) break;
        s += n;
        len -= (size_t)n;
    }
}

static void raw_write_str(int fd, const char* s) {
    if (!s) return;
    size_t len = 0;
    while (s[len] != '\0') ++len;
    raw_write_all(fd, s, len);
}

static void raw_write_hex(int fd, uint64_t val) {
    static const char hex[] = "0123456789abcdef";
    char buf[18];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 15; i >= 0; --i) {
        buf[2 + i] = hex[val & 0xF];
        val >>= 4;
    }
    raw_write_all(fd, buf, 18);
}

static void raw_write_uuid_short(int fd, const uint8_t uuid[16]) {
    static const char hex[] = "0123456789ABCDEF";
    char buf[9];
    for (int i = 0; i < 4; ++i) {
        buf[i * 2]     = hex[(uuid[i] >> 4) & 0xF];
        buf[i * 2 + 1] = hex[uuid[i] & 0xF];
    }
    buf[8] = '\0';
    raw_write_all(fd, buf, 8);
}

static void format_uuid_full(const uint8_t u[16], char out[37]) {
    std::snprintf(out, 37,
        "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X",
        u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
        u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
}

static void raw_write_dec(int fd, int64_t val) {
    char buf[24];
    int pos = 0;
    uint64_t u;
    if (val < 0) {
        buf[pos++] = '-';
        u = (uint64_t)(-(val + 1)) + 1ULL;
    } else {
        u = (uint64_t)val;
    }
    char tmp[20];
    int t = 0;
    do {
        tmp[t++] = (char)('0' + (u % 10));
        u /= 10;
    } while (u > 0);
    while (t > 0) buf[pos++] = tmp[--t];
    raw_write_all(fd, buf, (size_t)pos);
}

static uint64_t mono_now_ms(void) {
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

static uint64_t fnv1a_64(const std::string& s) {
    uint64_t h = 14695981039346656037ULL;
    for (unsigned char c : s) {
        h ^= (uint64_t)c;
        h *= 1099511628211ULL;
    }
    return h;
}

static const char* state_name(int st) {
    switch (st) {
        case kStateBooting:    return "BOOTING";
        case kStateForeground: return "FOREGROUND";
        case kStateBackground: return "BACKGROUND";
        case kStateCleanExit:  return "CLEAN_EXIT";
        default:               return "UNKNOWN";
    }
}

static const char* sig_name(int sig) {
    switch (sig) {
        case SIGABRT: return "SIGABRT";
        case SIGSEGV: return "SIGSEGV";
        case SIGBUS:  return "SIGBUS";
        case SIGILL:  return "SIGILL";
        case SIGFPE:  return "SIGFPE";
        case SIGTRAP: return "SIGTRAP";
        case SIGSYS:  return "SIGSYS";
        default:      return "UNKNOWN";
    }
}

static const char* sig_reason(int sig, int code) {
    switch (sig) {
        case SIGSEGV:
            if (code == SEGV_MAPERR) return "SEGV_MAPERR (unmapped address)";
            if (code == SEGV_ACCERR) return "SEGV_ACCERR (invalid permissions)";
            return "Segmentation fault";
        case SIGBUS:
            if (code == BUS_ADRALN) return "BUS_ADRALN (unaligned access)";
            if (code == BUS_ADRERR) return "BUS_ADRERR (non-existent address)";
            if (code == BUS_OBJERR) return "BUS_OBJERR (hardware error)";
            return "Bus error";
        case SIGILL:
            if (code == ILL_ILLOPC) return "ILL_ILLOPC (illegal opcode)";
            if (code == ILL_ILLTRP) return "ILL_ILLTRP (illegal trap)";
            if (code == ILL_PRVOPC) return "ILL_PRVOPC (privileged opcode)";
            return "Illegal instruction";
        case SIGFPE:
            if (code == FPE_INTDIV) return "FPE_INTDIV (int div by zero)";
            if (code == FPE_FLTDIV) return "FPE_FLTDIV (float div by zero)";
            return "Floating point exception";
        case SIGABRT: return "Abort / assert / uncaught exception";
        case SIGTRAP: return "Trap / breakpoint / PAC auth failure";
        case SIGSYS:  return "Bad system call";
        default:      return "Fatal signal";
    }
}

static const char* macho_filetype_str(uint32_t ft) {
    switch (ft) {
        case MH_EXECUTE:  return "EXEC";
        case MH_DYLIB:    return "DYLIB";
        case MH_BUNDLE:   return "BUNDLE";
        case MH_DYLINKER: return "DYLINKER";
        default:          return "OTHER";
    }
}

static double current_footprint_mb(void) {
    task_vm_info_data_t info = {};
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
        return (double)info.phys_footprint / (1024.0 * 1024.0);
    }
    return 0.0;
}

static double available_jetsam_mb(void) {
#if CD_HAS_OS_PROC
    if (@available(iOS 13.0, *)) {
        return (double)os_proc_available_memory() / (1024.0 * 1024.0);
    }
#endif
    return -1.0;
}

static bool safe_read_bytes(uint64_t addr, void* dst, size_t len) {
    if (addr == 0 || !dst || len == 0) return false;
    vm_size_t got = 0;
    kern_return_t kr = vm_read_overwrite(
        mach_task_self(),
        (vm_address_t)addr,
        (vm_size_t)len,
        (vm_address_t)dst,
        &got
    );
    return (kr == KERN_SUCCESS && got == (vm_size_t)len);
}

static bool safe_read_u64(uint64_t addr, uint64_t* out) {
    if (addr == 0 || (addr & 0x7ULL) != 0ULL) return false;
    return safe_read_bytes(addr, out, sizeof(uint64_t));
}

// ============================================================================
//  Lock-Free Seqlock Readers (Phase / BootStep / Breadcrumbs / SDK / Mach-O)
// ============================================================================

static void read_seqlock_str(const std::atomic<uint32_t>& guard, const char* src,
                             size_t src_cap, char* out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    for (int tries = 0; tries < 3; ++tries) {
        uint32_t g1 = guard.load(std::memory_order_acquire);
        if ((g1 & 1U) != 0U) continue;
        size_t i = 0;
        while (i + 1 < out_sz && i + 1 < src_cap && src[i] != '\0') {
            out[i] = src[i];
            ++i;
        }
        out[i] = '\0';
        uint32_t g2 = guard.load(std::memory_order_acquire);
        if (g1 == g2) return;
    }
    out[0] = '?';
    out[1] = '\0';
}

static void read_phase_lockfree(char* out, size_t out_sz) {
    read_seqlock_str(g_phase_guard, g_phase_buf, kPhaseLen, out, out_sz);
}

static void read_boot_step_lockfree(char* out, size_t out_sz) {
    read_seqlock_str(g_boot_step_guard, g_boot_step_buf, sizeof(g_boot_step_buf), out, out_sz);
}

static bool read_sdk_slot_lockfree(size_t slot_idx, uint32_t& id, uint32_t& st,
                                   uint64_t& ret, uint64_t& ts, char* phase_out, size_t phase_sz) {
    const SDKCallSlot& s = g_sdk_calls[slot_idx % kSDKCallRing];
    for (int tries = 0; tries < 3; ++tries) {
        uint32_t g1 = s.guard.load(std::memory_order_acquire);
        if ((g1 & 1U) != 0U || g1 == 0U) return false;
        id  = s.sdk_id;
        st  = s.state;
        ret = s.ret_val;
        ts  = s.timestamp_ms;
        if (phase_out && phase_sz > 0) {
            size_t i = 0;
            while (i + 1 < phase_sz && i + 1 < kPhaseLen && s.phase[i] != '\0') {
                phase_out[i] = s.phase[i];
                ++i;
            }
            phase_out[i] = '\0';
        }
        uint32_t g2 = s.guard.load(std::memory_order_acquire);
        if (g1 == g2) return true;
    }
    return false;
}

static void raw_dump_breadcrumbs(int fd) {
    uint64_t end = g_bc_write_idx.load(std::memory_order_acquire);
    if (end == 0) return;
    uint64_t start = (end > kBreadcrumbSlots) ? (end - kBreadcrumbSlots) : 0;

    raw_write_str(fd, "Breadcrumbs (Layer 1):\n");
    char copy[kBreadcrumbLen];
    for (uint64_t i = start; i < end; ++i) {
        const BreadcrumbSlot& slot = g_breadcrumbs[i % kBreadcrumbSlots];
        uint32_t g1 = slot.guard.load(std::memory_order_acquire);
        if ((g1 & 1U) != 0U || g1 == 0U) continue;
        size_t len = 0;
        while (len + 1 < kBreadcrumbLen && slot.text[len] != '\0') {
            copy[len] = slot.text[len];
            ++len;
        }
        copy[len] = '\0';
        uint32_t g2 = slot.guard.load(std::memory_order_acquire);
        if (g1 != g2 || len == 0) continue;

        raw_write_str(fd, "  ");
        raw_write_all(fd, copy, len);
        raw_write_str(fd, "\n");
    }
}

static void raw_dump_recent_sdk_calls(int fd, size_t max_items) {
    uint64_t end = g_sdk_call_ring_idx.load(std::memory_order_acquire);
    if (end == 0) return;
    size_t cap = std::min(max_items, kSDKCallRing);
    uint64_t start = (end > cap) ? (end - cap) : 0;

    raw_write_str(fd, "Recent SDK Calls:\n");
    for (uint64_t i = start; i < end; ++i) {
        uint32_t id = 0, st = 0;
        uint64_t ret = 0, ts = 0;
        char ph[kPhaseLen];
        if (!read_sdk_slot_lockfree((size_t)i, id, st, ret, ts, ph, sizeof(ph))) continue;
        raw_write_str(fd, "  #");
        raw_write_dec(fd, (int64_t)i);
        raw_write_str(fd, " id=");
        raw_write_dec(fd, (int64_t)id);
        raw_write_str(fd, " ret=");
        raw_write_hex(fd, ret);
        raw_write_str(fd, " phase=");
        raw_write_str(fd, ph);
        raw_write_str(fd, "\n");
    }
}

// ============================================================================
//  [v25] Live Mach-O Header Parser & dyld Image Tracker (Zero dyld-lock)
// ============================================================================

static bool is_system_path(const char* path) {
    if (!path || path[0] == '\0') return false;
    return (std::strncmp(path, "/System/", 8) == 0) ||
           (std::strncmp(path, "/usr/lib/", 9) == 0) ||
           (std::strncmp(path, "/Library/Apple/", 15) == 0);
}

static const char* basename_ptr(const char* path) {
    if (!path) return "";
    const char* slash = std::strrchr(path, '/');
    return slash ? (slash + 1) : path;
}

static void copy_cstr_bounded(char* dst, size_t dst_sz, const char* src, size_t max_src) {
    if (!dst || dst_sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t i = 0;
    while (i + 1 < dst_sz && i < max_src && src[i] != '\0') {
        dst[i] = src[i];
        ++i;
    }
    dst[i] = '\0';
}

// تُستدعى مباشرة من dyld عند تحميل أي مكتبة Mach-O — ممنوع هنا أي نداء ObjC أو HUDLog أو dladdr
static void cd_dyld_add_image_cb(const struct mach_header* mh, intptr_t vmaddr_slide) {
    if (!mh || mh->magic != MH_MAGIC_64) return;

    const struct mach_header_64* mh64 = (const struct mach_header_64*)mh;
    uint64_t header_addr = (uint64_t)(uintptr_t)mh64;

    uint64_t text_start = 0, text_end = 0;
    uint64_t linkedit_vmaddr = 0, linkedit_fileoff = 0, linkedit_filesize = 0;
    uint32_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    bool has_linkedit = false, has_symtab = false;
    bool has_uuid = false, encrypted = false;
    uint8_t uuid_bytes[16] = {};
    char id_path[160] = {};

    const uint8_t* ptr = (const uint8_t*)(mh64 + 1);
    const uint8_t* end_cmds = ptr + mh64->sizeofcmds;

    for (uint32_t c = 0; c < mh64->ncmds && ptr + sizeof(struct load_command) <= end_cmds; ++c) {
        const struct load_command* lc = (const struct load_command*)ptr;
        if (lc->cmdsize < sizeof(struct load_command) || ptr + lc->cmdsize > end_cmds) break;

        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64* seg = (const struct segment_command_64*)lc;
            if (std::strcmp(seg->segname, SEG_TEXT) == 0) {
                text_start = (uint64_t)((intptr_t)seg->vmaddr + vmaddr_slide);
                text_end   = text_start + seg->vmsize;
            } else if (std::strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                linkedit_vmaddr   = seg->vmaddr;
                linkedit_fileoff  = seg->fileoff;
                linkedit_filesize = seg->filesize;
                has_linkedit = true;
            }
        } else if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            const struct uuid_command* ucmd = (const struct uuid_command*)lc;
            std::memcpy(uuid_bytes, ucmd->uuid, 16);
            has_uuid = true;
        } else if (lc->cmd == LC_ID_DYLIB && lc->cmdsize >= sizeof(struct dylib_command)) {
            const struct dylib_command* dcmd = (const struct dylib_command*)lc;
            uint32_t off = dcmd->dylib.name.offset;
            if (off < lc->cmdsize) {
                copy_cstr_bounded(id_path, sizeof(id_path),
                                  (const char*)lc + off, (size_t)(lc->cmdsize - off));
            }
        } else if (lc->cmd == LC_SYMTAB && lc->cmdsize >= sizeof(struct symtab_command)) {
            const struct symtab_command* scmd = (const struct symtab_command*)lc;
            symoff  = scmd->symoff;
            nsyms   = scmd->nsyms;
            stroff  = scmd->stroff;
            strsize = scmd->strsize;
            has_symtab = true;
        }
#ifdef LC_ENCRYPTION_INFO_64
        else if (lc->cmd == LC_ENCRYPTION_INFO_64 && lc->cmdsize >= sizeof(struct encryption_info_command_64)) {
            const struct encryption_info_command_64* ecmd = (const struct encryption_info_command_64*)lc;
            if (ecmd->cryptid != 0) encrypted = true;
        }
#endif
        ptr += lc->cmdsize;
    }

    if (text_start == 0 || text_end <= text_start) return;

    if (id_path[0] == '\0') {
        if (mh64->filetype == MH_EXECUTE) {
            const char* prog = getprogname();
            copy_cstr_bounded(id_path, sizeof(id_path), prog ? prog : "MainExecutable", 150);
        } else {
            std::snprintf(id_path, sizeof(id_path), "mh_%llx", (unsigned long long)header_addr);
        }
    }

    bool in_cache = ((mh64->flags & MH_DYLIB_IN_CACHE) != 0U) || is_system_path(id_path);

    uint64_t symtab_addr = 0, strtab_addr = 0;
    if (has_linkedit && has_symtab && nsyms > 0 && strsize > 0 &&
        symoff >= linkedit_fileoff && stroff >= linkedit_fileoff &&
        (uint64_t)stroff + (uint64_t)strsize <= linkedit_fileoff + linkedit_filesize) {
        uint64_t linkedit_base = (uint64_t)((intptr_t)linkedit_vmaddr + vmaddr_slide) - linkedit_fileoff;
        symtab_addr = linkedit_base + symoff;
        strtab_addr = linkedit_base + stroff;
    }

    // التحقق إن كانت الصورة مسجلة مسبقاً (إعادة تحميل أو تداخل)
    size_t existing_count = g_live_img_count.load(std::memory_order_acquire);
    size_t slot_idx = kMaxTrackedImages;
    for (size_t i = 0; i < existing_count && i < kMaxTrackedImages; ++i) {
        if (g_live_images[i].header_addr == header_addr) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx == kMaxTrackedImages) {
        slot_idx = g_live_img_count.fetch_add(1, std::memory_order_acq_rel);
        if (slot_idx >= kMaxTrackedImages) {
            g_live_img_count.store(kMaxTrackedImages, std::memory_order_release);
            return;
        }
    }

    uint32_t order = g_img_load_seq.fetch_add(1, std::memory_order_acq_rel) + 1;
    MachOImageInfo& dst = g_live_images[slot_idx];
    uint32_t g = dst.guard.load(std::memory_order_relaxed);
    dst.guard.store(g + 1U, std::memory_order_release);

    dst.header_addr = header_addr;
    dst.slide       = (int64_t)vmaddr_slide;
    dst.text_start  = text_start;
    dst.text_end    = text_end;
    dst.symtab_addr = symtab_addr;
    dst.strtab_addr = strtab_addr;
    dst.nsyms       = nsyms;
    dst.strsize     = strsize;
    dst.filetype    = mh64->filetype;
    dst.flags       = mh64->flags;
    dst.load_order  = order;
    dst.load_ms     = mono_now_ms();
    dst.has_uuid    = has_uuid;
    dst.in_cache    = in_cache;
    dst.encrypted   = encrypted;
    if (has_uuid) std::memcpy(dst.uuid, uuid_bytes, 16);
    copy_cstr_bounded(dst.path, sizeof(dst.path), id_path, sizeof(id_path));
    copy_cstr_bounded(dst.name, sizeof(dst.name), basename_ptr(id_path), sizeof(dst.name));
    dst.unloaded.store(false, std::memory_order_release);

    dst.guard.store(g + 2U, std::memory_order_release);

    if (!in_cache) {
        g_live_custom_count.fetch_add(1, std::memory_order_relaxed);
        g_last_custom_img_slot.store((uint32_t)slot_idx, std::memory_order_release);
    }

    uint64_t ridx = g_recent_img_write_idx.fetch_add(1, std::memory_order_acq_rel);
    g_recent_img_slots[ridx % kRecentImagesRing].store((uint32_t)slot_idx, std::memory_order_release);
}

static void cd_dyld_remove_image_cb(const struct mach_header* mh, intptr_t vmaddr_slide) {
    (void)vmaddr_slide;
    if (!mh) return;
    uint64_t header_addr = (uint64_t)(uintptr_t)mh;
    size_t count = std::min(g_live_img_count.load(std::memory_order_acquire), kMaxTrackedImages);
    for (size_t i = 0; i < count; ++i) {
        if (g_live_images[i].header_addr == header_addr) {
            g_live_images[i].unloaded.store(true, std::memory_order_release);
            break;
        }
    }
}

// إثراء مسارات الصور (مثل @rpath أو MH_EXECUTE) خارج callback الـ dyld بأمان
static void enrich_dyld_image_paths_safe(void) {
    uint32_t dyld_cnt = _dyld_image_count();
    size_t tracked = std::min(g_live_img_count.load(std::memory_order_acquire), kMaxTrackedImages);

    for (uint32_t i = 0; i < dyld_cnt; ++i) {
        const struct mach_header* mh = _dyld_get_image_header(i);
        const char* real_path = _dyld_get_image_name(i);
        if (!mh || !real_path || real_path[0] == '\0') continue;

        uint64_t haddr = (uint64_t)(uintptr_t)mh;
        for (size_t k = 0; k < tracked; ++k) {
            MachOImageInfo& info = g_live_images[k];
            if (info.header_addr != haddr) continue;

            if (info.path[0] == '@' || std::strncmp(info.path, "mh_", 3) == 0 ||
                info.filetype == MH_EXECUTE) {
                uint32_t g = info.guard.load(std::memory_order_relaxed);
                info.guard.store(g + 1U, std::memory_order_release);
                copy_cstr_bounded(info.path, sizeof(info.path), real_path, sizeof(info.path));
                copy_cstr_bounded(info.name, sizeof(info.name), basename_ptr(real_path), sizeof(info.name));
                info.in_cache = ((info.flags & MH_DYLIB_IN_CACHE) != 0U) || is_system_path(real_path);
                info.guard.store(g + 2U, std::memory_order_release);
            }
            break;
        }
    }
}

static void register_dyld_live_trackers(void) {
    if (g_dyld_hooks_registered.exchange(true, std::memory_order_acq_rel)) return;
    for (size_t i = 0; i < kRecentImagesRing; ++i) {
        g_recent_img_slots[i].store(0xFFFFFFFFU, std::memory_order_relaxed);
    }
    // يُستدعى فوراً لكل مكتبة محمّلة حالياً ثم تلقائياً لكل مكتبة تُحمّل لاحقاً بـ dlopen
    _dyld_register_func_for_add_image(cd_dyld_add_image_cb);
    _dyld_register_func_for_remove_image(cd_dyld_remove_image_cb);
    g_recent_announced_idx.store(g_recent_img_write_idx.load(std::memory_order_acquire),
                                 std::memory_order_release);
    g_dyld_initial_done.store(true, std::memory_order_release);
}

static uint64_t strip_pac(uint64_t addr) {
    uint64_t stripped = addr;
#if defined(__has_feature)
#if __has_feature(ptrauth_calls)
    stripped = (uint64_t)(uintptr_t)ptrauth_strip((void*)(uintptr_t)addr, ptrauth_key_return_address);
#endif
#endif
    if (stripped == addr && (addr & 0xFFFFFF8000000000ULL) != 0ULL) {
        stripped = addr & 0x0000007FFFFFFFFFULL;
    }
    return stripped;
}

static const MachOImageInfo* lookup_image_lockfree(uint64_t addr, uint64_t* out_clean) {
    size_t count = std::min(g_live_img_count.load(std::memory_order_acquire), kMaxTrackedImages);

    auto scan = [&](uint64_t a) -> const MachOImageInfo* {
        for (size_t i = 0; i < count; ++i) {
            const MachOImageInfo& img = g_live_images[i];
            if (img.unloaded.load(std::memory_order_relaxed)) continue;
            uint32_t g = img.guard.load(std::memory_order_acquire);
            if ((g & 1U) != 0U || g == 0U) continue;
            if (a >= img.text_start && a < img.text_end) {
                if (out_clean) *out_clean = a;
                return &img;
            }
        }
        return nullptr;
    };

    if (const MachOImageInfo* hit = scan(addr)) return hit;
    uint64_t clean = strip_pac(addr);
    if (clean != addr) {
        if (const MachOImageInfo* hit = scan(clean)) return hit;
    }
    if (out_clean) *out_clean = clean;
    return nullptr;
}

// محلّل رموز Mach-O LC_SYMTAB آمن 100% داخل Signal Handler (عبر vm_read_overwrite فقط — صفر dladdr)
static bool resolve_local_macho_symbol_safe(const MachOImageInfo* img,
                                            uint64_t clean_addr,
                                            char* out_sym, size_t out_sz,
                                            uint64_t* out_delta) {
    if (!img || !out_sym || out_sz < 4) return false;
    // لا نمسح dyld shared cache الضخم داخل signal handler — نركز على مكتبات التطبيق والـ SDKs والـ dylibs
    if (img->in_cache || img->nsyms == 0 || img->nsyms > 48000 ||
        img->symtab_addr == 0 || img->strtab_addr == 0) {
        return false;
    }

    uint64_t best_addr = 0;
    uint32_t best_strx = 0;
    bool found = false;

    static constexpr uint32_t kBatch = 64;
    struct nlist_64 batch[kBatch];

    for (uint32_t i = 0; i < img->nsyms; i += kBatch) {
        uint32_t chunk = std::min(kBatch, img->nsyms - i);
        if (!safe_read_bytes(img->symtab_addr + (uint64_t)i * sizeof(struct nlist_64),
                             batch, chunk * sizeof(struct nlist_64))) {
            break;
        }
        for (uint32_t j = 0; j < chunk; ++j) {
            const struct nlist_64& sym = batch[j];
            if ((sym.n_type & N_STAB) != 0) continue;
            if ((sym.n_type & N_TYPE) != N_SECT) continue;
            if (sym.n_value == 0 || sym.n_un.n_strx == 0 || sym.n_un.n_strx >= img->strsize) continue;

            uint64_t saddr = (uint64_t)((intptr_t)sym.n_value + (intptr_t)img->slide);
            if (saddr <= clean_addr && (!found || saddr > best_addr)) {
                best_addr = saddr;
                best_strx = sym.n_un.n_strx;
                found = true;
            }
        }
    }

    if (!found || (clean_addr - best_addr) > 0x100000ULL) return false;

    size_t max_read = std::min(out_sz - 1, (size_t)(img->strsize - best_strx));
    if (max_read == 0) return false;
    if (!safe_read_bytes(img->strtab_addr + best_strx, out_sym, max_read)) return false;
    out_sym[max_read] = '\0';
    // تنظيف أي محرف غير قابل للطباعة
    for (size_t k = 0; out_sym[k] != '\0'; ++k) {
        unsigned char ch = (unsigned char)out_sym[k];
        if (ch < 32 || ch > 126) { out_sym[k] = '\0'; break; }
    }
    if (out_sym[0] == '\0') return false;
    if (out_delta) *out_delta = clean_addr - best_addr;
    return true;
}

static void raw_write_resolved(int fd, const char* label, uint64_t addr) {
    if (addr == 0) return;
    uint64_t clean = addr;
    const MachOImageInfo* img = lookup_image_lockfree(addr, &clean);
    raw_write_str(fd, "  ");
    raw_write_str(fd, label);
    raw_write_str(fd, ": ");
    raw_write_hex(fd, clean);
    if (img) {
        raw_write_str(fd, " (");
        raw_write_str(fd, img->name);
        raw_write_str(fd, "+");
        raw_write_hex(fd, clean - img->text_start);
        if (!img->in_cache && img->has_uuid) {
            raw_write_str(fd, " u=");
            raw_write_uuid_short(fd, img->uuid);
        }
        char sym_buf[64];
        uint64_t sym_delta = 0;
        if (resolve_local_macho_symbol_safe(img, clean, sym_buf, sizeof(sym_buf), &sym_delta)) {
            raw_write_str(fd, " ");
            raw_write_str(fd, sym_buf);
            raw_write_str(fd, "+");
            raw_write_hex(fd, sym_delta);
        }
        raw_write_str(fd, ")");
    }
    raw_write_str(fd, "\n");
}

static void raw_dump_latest_macho_images(int fd, size_t max_custom) {
    size_t count = std::min(g_live_img_count.load(std::memory_order_acquire), kMaxTrackedImages);
    if (count == 0) return;

    raw_write_str(fd, "Latest Custom Mach-O Images (total=");
    raw_write_dec(fd, (int64_t)count);
    raw_write_str(fd, " custom=");
    raw_write_dec(fd, (int64_t)g_live_custom_count.load(std::memory_order_relaxed));
    raw_write_str(fd, "):\n");

    size_t emitted = 0;
    for (size_t i = count; i > 0 && emitted < max_custom; --i) {
        const MachOImageInfo& img = g_live_images[i - 1];
        if (img.in_cache || img.unloaded.load(std::memory_order_relaxed)) continue;
        uint32_t g = img.guard.load(std::memory_order_acquire);
        if ((g & 1U) != 0U || g == 0U) continue;

        raw_write_str(fd, "  #");
        raw_write_dec(fd, (int64_t)img.load_order);
        raw_write_str(fd, " ");
        raw_write_str(fd, img.name);
        raw_write_str(fd, " base=");
        raw_write_hex(fd, img.text_start);
        raw_write_str(fd, " slide=");
        raw_write_hex(fd, (uint64_t)img.slide);
        if (img.has_uuid) {
            raw_write_str(fd, " u=");
            raw_write_uuid_short(fd, img.uuid);
        }
        raw_write_str(fd, "\n");
        ++emitted;
    }
}

static void raw_walk_arm64_fp(int fd, uint64_t pc, uint64_t lr, uint64_t fp, uint64_t sp) {
    raw_write_str(fd, "StackWalk (Async-Safe FP + Mach-O Sym):\n");
    raw_write_resolved(fd, "PC", pc);
    raw_write_resolved(fd, "LR", lr);

    uint64_t cur = fp;
    for (int depth = 0; depth < 16 && cur != 0; ++depth) {
        if (sp != 0 && (cur < sp || (cur - sp) > (2ULL * 1024ULL * 1024ULL))) break;

        uint64_t next_fp = 0;
        uint64_t saved_lr = 0;
        if (!safe_read_u64(cur, &next_fp)) break;
        if (!safe_read_u64(cur + 8ULL, &saved_lr)) break;

        if (saved_lr != 0) {
            char lbl[8];
            lbl[0] = '#';
            if (depth < 10) {
                lbl[1] = (char)('0' + depth);
                lbl[2] = '\0';
            } else {
                lbl[1] = (char)('0' + (depth / 10));
                lbl[2] = (char)('0' + (depth % 10));
                lbl[3] = '\0';
            }
            raw_write_resolved(fd, lbl, saved_lr);
        }

        if (next_fp <= cur || (next_fp - cur) > (512ULL * 1024ULL)) break;
        cur = next_fp;
    }
}

// ============================================================================
//  Layer 2 Handlers (Async-Signal-Safe + Full Chaining)
// ============================================================================

static void cd_signal_handler(int sig, siginfo_t* info, void* uap) {
    if (!g_l2_crash_captured.exchange(true, std::memory_order_acq_rel) &&
        g_paths_ready.load(std::memory_order_acquire)) {
        int fd = open(g_path_l2_crash, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            char phase[kPhaseLen];
            char bstep[64];
            read_phase_lockfree(phase, sizeof(phase));
            read_boot_step_lockfree(bstep, sizeof(bstep));

            int code = info ? info->si_code : 0;
            uint64_t fault_addr = info ? (uint64_t)(uintptr_t)info->si_addr : 0;
            uint64_t pc = 0, lr = 0, sp = 0, fp = 0;
            uint64_t tid = 0;
            pthread_threadid_np(nullptr, &tid);

            raw_write_str(fd, "[L2-SIGNAL] ");
            raw_write_str(fd, sig_name(sig));
            raw_write_str(fd, " (");
            raw_write_dec(fd, sig);
            raw_write_str(fd, ") | ");
            raw_write_str(fd, sig_reason(sig, code));
            raw_write_str(fd, "\nphase=");
            raw_write_str(fd, phase);
            raw_write_str(fd, " | boot_step=");
            raw_write_str(fd, bstep);
            raw_write_str(fd, " | tid=");
            raw_write_hex(fd, tid);
            raw_write_str(fd, " | si_addr=");
            raw_write_hex(fd, fault_addr);
            raw_write_str(fd, "\n");

            raw_write_str(fd, "SDK: total=");
            raw_write_dec(fd, (int64_t)g_sdk_total.load(std::memory_order_relaxed));
            raw_write_str(fd, " last_id=");
            raw_write_dec(fd, (int64_t)g_last_sdk_id.load(std::memory_order_relaxed));
            raw_write_str(fd, " last_ret=");
            raw_write_hex(fd, g_last_sdk_ret.load(std::memory_order_relaxed));
            raw_write_str(fd, " boot_done_ms=");
            raw_write_dec(fd, (int64_t)g_boot_complete_ms.load(std::memory_order_relaxed));
            raw_write_str(fd, "\n");

#if defined(__arm64__) || defined(__aarch64__)
            if (uap) {
                ucontext_t* uc = (ucontext_t*)uap;
                if (uc->uc_mcontext) {
#if defined(arm_thread_state64_get_pc)
                    pc = (uint64_t)arm_thread_state64_get_pc(uc->uc_mcontext->__ss);
                    lr = (uint64_t)arm_thread_state64_get_lr(uc->uc_mcontext->__ss);
                    sp = (uint64_t)arm_thread_state64_get_sp(uc->uc_mcontext->__ss);
                    fp = (uint64_t)arm_thread_state64_get_fp(uc->uc_mcontext->__ss);
#else
                    pc = uc->uc_mcontext->__ss.__pc;
                    lr = uc->uc_mcontext->__ss.__lr;
                    sp = uc->uc_mcontext->__ss.__sp;
                    fp = uc->uc_mcontext->__ss.__fp;
#endif
                    uint64_t far = uc->uc_mcontext->__es.__far;
                    uint32_t esr = uc->uc_mcontext->__es.__esr;
                    uint64_t x0  = uc->uc_mcontext->__ss.__x[0];
                    uint64_t x1  = uc->uc_mcontext->__ss.__x[1];
                    uint64_t x2  = uc->uc_mcontext->__ss.__x[2];
                    uint64_t x3  = uc->uc_mcontext->__ss.__x[3];

                    raw_write_str(fd, "Regs: PC=");    raw_write_hex(fd, pc);
                    raw_write_str(fd, " LR=");         raw_write_hex(fd, lr);
                    raw_write_str(fd, " SP=");         raw_write_hex(fd, sp);
                    raw_write_str(fd, " FP=");         raw_write_hex(fd, fp);
                    raw_write_str(fd, "\n      FAR="); raw_write_hex(fd, far);
                    raw_write_str(fd, " ESR=");        raw_write_hex(fd, esr);
                    raw_write_str(fd, " X0=");         raw_write_hex(fd, x0);
                    raw_write_str(fd, " X1=");         raw_write_hex(fd, x1);
                    raw_write_str(fd, " X2=");         raw_write_hex(fd, x2);
                    raw_write_str(fd, " X3=");         raw_write_hex(fd, x3);
                    raw_write_str(fd, "\n");
                }
            }
#endif
            fsync(fd);
            raw_walk_arm64_fp(fd, pc, lr, fp, sp);
            raw_dump_latest_macho_images(fd, 8);
            raw_dump_recent_sdk_calls(fd, 12);
            raw_dump_breadcrumbs(fd);
            fsync(fd);
            close(fd);
        }
    }

    size_t idx = kCrashSignalCount;
    for (size_t i = 0; i < kCrashSignalCount; ++i) {
        if (kCrashSignals[i] == sig) {
            idx = i;
            break;
        }
    }

    if (idx < kCrashSignalCount) {
        struct sigaction prev = g_prev_sigactions[idx];
        sigaction(sig, &prev, nullptr);

        if ((prev.sa_flags & SA_SIGINFO) && prev.sa_sigaction &&
            prev.sa_sigaction != cd_signal_handler) {
            prev.sa_sigaction(sig, info, uap);
        } else if (prev.sa_handler &&
                   prev.sa_handler != SIG_DFL &&
                   prev.sa_handler != SIG_IGN) {
            prev.sa_handler(sig);
        }
    }

    signal(sig, SIG_DFL);
    raise(sig);
}

static void cd_ns_exception_handler(NSException* exception) {
    if (!g_l2_crash_captured.exchange(true, std::memory_order_acq_rel) &&
        g_paths_ready.load(std::memory_order_acquire)) {
        int fd = open(g_path_l2_crash, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            char phase[kPhaseLen];
            read_phase_lockfree(phase, sizeof(phase));

            raw_write_str(fd, "[L2-OBJC-EXC] name=");
            raw_write_str(fd, exception.name ? exception.name.UTF8String : "(null)");
            raw_write_str(fd, "\nreason=");
            raw_write_str(fd, exception.reason ? exception.reason.UTF8String : "(null)");
            raw_write_str(fd, "\nphase=");
            raw_write_str(fd, phase);
            raw_write_str(fd, "\nCallStack:\n");
            NSArray<NSString*>* syms = exception.callStackSymbols;
            NSUInteger limit = MIN(syms.count, (NSUInteger)16);
            for (NSUInteger i = 0; i < limit; ++i) {
                raw_write_str(fd, "  ");
                raw_write_str(fd, syms[i] ? syms[i].UTF8String : "");
                raw_write_str(fd, "\n");
            }
            raw_dump_latest_macho_images(fd, 6);
            raw_dump_recent_sdk_calls(fd, 8);
            raw_dump_breadcrumbs(fd);
            fsync(fd);
            close(fd);
        }
    }
    if (g_prev_ns_handler && g_prev_ns_handler != cd_ns_exception_handler) {
        g_prev_ns_handler(exception);
    }
}

static void cd_cpp_terminate_handler(void) {
    if (!g_l2_crash_captured.exchange(true, std::memory_order_acq_rel) &&
        g_paths_ready.load(std::memory_order_acquire)) {
        const char* what_msg = "std::terminate()";
#if defined(__cpp_exceptions)
        std::string what_buf;
        try {
            if (auto eptr = std::current_exception()) std::rethrow_exception(eptr);
        } catch (const std::exception& e) {
            what_buf = e.what() ? e.what() : "(empty)";
            what_msg = what_buf.c_str();
        } catch (...) {
            what_msg = "unknown C++ exception";
        }
#endif
        int fd = open(g_path_l2_crash, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            char phase[kPhaseLen];
            read_phase_lockfree(phase, sizeof(phase));

            raw_write_str(fd, "[L2-CPP-TERM] ");
            raw_write_str(fd, what_msg);
            raw_write_str(fd, " | phase=");
            raw_write_str(fd, phase);
            raw_write_str(fd, "\n");
            uint64_t fp = (uint64_t)(uintptr_t)__builtin_frame_address(0);
            uint64_t lr = (uint64_t)(uintptr_t)__builtin_return_address(0);
            raw_walk_arm64_fp(fd, 0, lr, fp, 0);
            raw_dump_latest_macho_images(fd, 6);
            raw_dump_recent_sdk_calls(fd, 8);
            raw_dump_breadcrumbs(fd);
            fsync(fd);
            close(fd);
        }
    }
    if (g_prev_term_handler && g_prev_term_handler != cd_cpp_terminate_handler) {
        g_prev_term_handler();
    }
    std::abort();
}

// ============================================================================
//  POSIX I/O for L1 and L3
// ============================================================================

static bool posix_dir_writable(const char* dir) {
    if (!dir || dir[0] == '\0') return false;
    char probe[PATH_MAX];
    std::snprintf(probe, sizeof(probe), "%s/.cd_probe", dir);
    int fd = open(probe, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return false;
    close(fd);
    unlink(probe);
    return true;
}

static bool posix_read_file(const char* path, std::string& out, size_t max_bytes) {
    if (!path || path[0] == '\0') return false;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;

    out.clear();
    char buf[1024];
    while (out.size() < max_bytes) {
        size_t want = std::min(sizeof(buf), max_bytes - out.size());
        ssize_t n = read(fd, buf, want);
        if (n <= 0) break;
        out.append(buf, (size_t)n);
    }
    close(fd);
    return !out.empty();
}

static void posix_write_file(const char* path, const std::string& data) {
    if (!path || path[0] == '\0') return;
    int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;
    raw_write_all(fd, data.data(), data.size());
    fsync(fd);
    close(fd);
}

static void init_paths_posix_early(void) {
    if (g_paths_ready.load(std::memory_order_acquire)) return;

    char base[PATH_MAX] = {};
    bool found = false;

    const char* home = std::getenv("HOME");
    if (home && home[0] != '\0') {
        const char* subs[] = { "/Library/Caches", "/Documents", "/tmp" };
        for (const char* sub : subs) {
            char cand[PATH_MAX];
            std::snprintf(cand, sizeof(cand), "%s%s", home, sub);
            if (posix_dir_writable(cand)) {
                std::snprintf(base, sizeof(base), "%s", cand);
                found = true;
                break;
            }
        }
    }

    if (!found) {
        const char* tmpdir = std::getenv("TMPDIR");
        if (tmpdir && tmpdir[0] != '\0') {
            char cand[PATH_MAX];
            std::snprintf(cand, sizeof(cand), "%s", tmpdir);
            size_t len = std::strlen(cand);
            while (len > 1 && cand[len - 1] == '/') cand[--len] = '\0';
            if (posix_dir_writable(cand)) {
                std::snprintf(base, sizeof(base), "%s", cand);
                found = true;
            }
        }
    }

    if (!found) return;

    std::snprintf(g_base_dir,          sizeof(g_base_dir),          "%s", base);
    std::snprintf(g_path_l1_session,   sizeof(g_path_l1_session),   "%s/anohook_l1_session.log",   base);
    std::snprintf(g_path_l1_tmp,       sizeof(g_path_l1_tmp),       "%s/anohook_l1_session.tmp",   base);
    std::snprintf(g_path_l2_crash,     sizeof(g_path_l2_crash),     "%s/anohook_l2_crash.log",     base);
    std::snprintf(g_path_l3_pending,   sizeof(g_path_l3_pending),   "%s/anohook_l3_pending.log",   base);
    std::snprintf(g_path_l3_sbxk_hash, sizeof(g_path_l3_sbxk_hash), "%s/anohook_l3_sbxk_hash.txt", base);
    g_paths_ready.store(true, std::memory_order_release);
}

static void flush_l1_session_file(bool force) {
    if (!g_paths_ready.load(std::memory_order_acquire)) return;
    if (g_l2_crash_captured.load(std::memory_order_acquire)) return;

    uint64_t now_ms = mono_now_ms();
    if (!force) {
        uint64_t prev = g_last_flush_ms.load(std::memory_order_relaxed);
        if (now_ms >= prev && (now_ms - prev) < 250ULL) return;
    }

    std::unique_lock<std::mutex> lk(g_session_io_mtx, std::try_to_lock);
    if (!lk.owns_lock()) return;
    g_last_flush_ms.store(now_ms, std::memory_order_relaxed);

    double mem_mb = current_footprint_mb();
    uint64_t mem_kb = (uint64_t)(mem_mb * 1024.0);
    uint64_t peak = g_mem_peak_kb.load(std::memory_order_relaxed);
    while (mem_kb > peak && !g_mem_peak_kb.compare_exchange_weak(peak, mem_kb, std::memory_order_relaxed)) {}
    double peak_mb = (double)std::max(peak, mem_kb) / 1024.0;
    double avail_mb = available_jetsam_mb();

    struct timespec now_ts = {};
    clock_gettime(CLOCK_MONOTONIC, &now_ts);
    double uptime_s = (now_ts.tv_sec - g_start_mono.tv_sec) +
                      (now_ts.tv_nsec - g_start_mono.tv_nsec) / 1e9;
    if (uptime_s < 0.0) uptime_s = 0.0;

    char phase[kPhaseLen];
    char bstep[64];
    read_phase_lockfree(phase, sizeof(phase));
    read_boot_step_lockfree(bstep, sizeof(bstep));

    char last_dylib[56] = "none";
    uint32_t last_slot = g_last_custom_img_slot.load(std::memory_order_acquire);
    if (last_slot < kMaxTrackedImages) {
        read_seqlock_str(g_live_images[last_slot].guard,
                         g_live_images[last_slot].name,
                         sizeof(g_live_images[last_slot].name),
                         last_dylib, sizeof(last_dylib));
    }

    int fd = open(g_path_l1_tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;

    char hdr[512];
    int n = std::snprintf(
        hdr, sizeof(hdr),
        "STATE=%s PHASE=%s BOOT_STEP=%s UPTIME=%.1fs PID=%d\n"
        "MEM=%.1fMB PEAK=%.1fMB AVAIL=%.1fMB MEM_WARN=%u MAIN_HANG_MS=%llu CS_STUCK=%u CS_EXC=%u\n"
        "SDK_TOTAL=%llu LAST_SDK_ID=%u LAST_SDK_RET=0x%llx LOADED_IMGS=%zu(%u) LAST_CUSTOM_DYLIB=%s\n",
        state_name(g_session_state.load(std::memory_order_acquire)),
        phase,
        bstep,
        uptime_s,
        (int)getpid(),
        mem_mb,
        peak_mb,
        avail_mb,
        (unsigned)g_mem_warnings.load(std::memory_order_acquire),
        (unsigned long long)g_main_max_hang_ms.load(std::memory_order_acquire),
        (unsigned)g_cs_stuck_count.load(std::memory_order_acquire),
        (unsigned)g_cs_exc_count.load(std::memory_order_acquire),
        (unsigned long long)g_sdk_total.load(std::memory_order_acquire),
        (unsigned)g_last_sdk_id.load(std::memory_order_acquire),
        (unsigned long long)g_last_sdk_ret.load(std::memory_order_acquire),
        std::min(g_live_img_count.load(std::memory_order_acquire), kMaxTrackedImages),
        (unsigned)g_live_custom_count.load(std::memory_order_acquire),
        last_dylib
    );
    if (n > 0) {
        raw_write_all(fd, hdr, (size_t)std::min(n, (int)sizeof(hdr) - 1));
    }
    raw_dump_recent_sdk_calls(fd, 8);
    raw_dump_breadcrumbs(fd);
    close(fd);
    rename(g_path_l1_tmp, g_path_l1_session);
}

// ============================================================================
//  sbxk Reader (FNV-1a Dedup)
// ============================================================================

static uint64_t load_committed_sbxk_hash(void) {
    std::string s;
    if (!posix_read_file(g_path_l3_sbxk_hash, s, 64)) return 0;
    return (uint64_t)std::strtoull(s.c_str(), nullptr, 16);
}

static void save_committed_sbxk_hash(uint64_t h) {
    if (h == 0) return;
    char buf[32];
    std::snprintf(buf, sizeof(buf), "%016llx\n", (unsigned long long)h);
    posix_write_file(g_path_l3_sbxk_hash, buf);
}

static bool collect_sbxk_crash(std::string& out, uint64_t& out_hash) {
    out.clear();
    out_hash = 0;

    uint64_t prev_committed = load_committed_sbxk_hash();
    const char* home = std::getenv("HOME");
    const char* subs[] = { "/Documents", "/Library/Caches", "/tmp" };
    const char* files[] = { "sbxk_crash_prev.log", "sbxk_crash.log" };

    if (!home || home[0] == '\0') return false;

    for (const char* sub : subs) {
        for (const char* fname : files) {
            char full[PATH_MAX];
            std::snprintf(full, sizeof(full), "%s%s/%s", home, sub, fname);
            std::string body;
            if (!posix_read_file(full, body, 4096)) continue;

            bool has_marker =
                (body.find("signal=")  != std::string::npos) ||
                (body.find("si_addr=") != std::string::npos) ||
                (body.find("name=")    != std::string::npos) ||
                (body.find("reason=")  != std::string::npos) ||
                (body.find("phase=")   != std::string::npos);
            if (!has_marker) continue;

            uint64_t h = fnv1a_64(body);
            if (h == prev_committed) continue;
            out = std::string("[SBXK:") + fname + "]\n" + body;
            out_hash = h;
            return true;
        }
    }
    return false;
}

// ============================================================================
//  CrashSight Probes
// ============================================================================

static bool query_crashsight_last_crash(bool* out_available, int64_t* out_tid) {
    if (out_available) *out_available = false;
    if (out_tid) *out_tid = -1;

    if (auto fn_last = g_probe_is_last_crash.load(std::memory_order_acquire)) {
        if (out_available) *out_available = true;
        bool crashed = fn_last();
        if (auto fn_tid = g_probe_get_crash_tid.load(std::memory_order_acquire)) {
            if (out_tid) *out_tid = fn_tid();
        }
        return crashed;
    }

    Class cls = NSClassFromString(@"CrashSightMobileAgent");
    if (cls) {
        SEL sel_last = NSSelectorFromString(@"isLastSessionCrash");
        if (!sel_last || ![cls respondsToSelector:sel_last]) {
            sel_last = NSSelectorFromString(@"IsLastSessionCrash");
        }
        if (sel_last && [cls respondsToSelector:sel_last]) {
            typedef BOOL (*BoolClsFn)(id, SEL);
            BoolClsFn fn = (BoolClsFn)[cls methodForSelector:sel_last];
            if (fn) {
                if (out_available) *out_available = true;
                BOOL crashed = fn(cls, sel_last);

                SEL sel_tid = NSSelectorFromString(@"getCrashThreadId");
                if (!sel_tid || ![cls respondsToSelector:sel_tid]) {
                    sel_tid = NSSelectorFromString(@"GetCrashThreadId");
                }
                if (sel_tid && [cls respondsToSelector:sel_tid]) {
                    typedef int64_t (*TidClsFn)(id, SEL);
                    TidClsFn tfn = (TidClsFn)[cls methodForSelector:sel_tid];
                    if (tfn && out_tid) *out_tid = tfn(cls, sel_tid);
                }
                return (crashed == YES);
            }
        }
    }

    const char* c_names[] = { "IsLastSessionCrash", "CS_IsLastSessionCrash", "UQMCrash_IsLastSessionCrash" };
    for (const char* sym : c_names) {
        void* p = dlsym(RTLD_DEFAULT, sym);
        if (p) {
            typedef bool (*BoolFn)(void);
            if (out_available) *out_available = true;
            bool crashed = ((BoolFn)p)();
            void* ptid = dlsym(RTLD_DEFAULT, "GetCrashThreadId");
            if (ptid && out_tid) {
                typedef int64_t (*TidFn)(void);
                *out_tid = ((TidFn)ptid)();
            }
            return crashed;
        }
    }

    return false;
}

// ============================================================================
//  L3 Staging & Field Parsers
// ============================================================================

static double extract_field_double(const std::string& text, const char* key, double fallback) {
    size_t pos = text.find(key);
    if (pos == std::string::npos) return fallback;
    return std::strtod(text.c_str() + pos + std::strlen(key), nullptr);
}

static uint64_t extract_field_u64(const std::string& text, const char* key, uint64_t fallback) {
    size_t pos = text.find(key);
    if (pos == std::string::npos) return fallback;
    return (uint64_t)std::strtoull(text.c_str() + pos + std::strlen(key), nullptr, 10);
}

static std::string extract_field_token(const std::string& text, const char* key) {
    size_t pos = text.find(key);
    if (pos == std::string::npos) return {};
    size_t start = pos + std::strlen(key);
    size_t end = text.find_first_of(" \t\r\n", start);
    if (end == std::string::npos) end = text.size();
    return text.substr(start, end - start);
}

static void stage_previous_session_l3(void) {
    if (!g_paths_ready.load(std::memory_order_acquire)) return;
    if (g_l3_staged.exchange(true, std::memory_order_acq_rel)) return;

    std::string combined;
    uint64_t sbxk_hash = 0;

    std::string old_pending;
    if (posix_read_file(g_path_l3_pending, old_pending, kMaxReportBytes)) {
        combined = std::move(old_pending);
    }

    std::string sbxk_text;
    bool has_sbxk = collect_sbxk_crash(sbxk_text, sbxk_hash);

    std::string l2_text;
    bool has_l2 = posix_read_file(g_path_l2_crash, l2_text, 4608);
    unlink(g_path_l2_crash);

    std::string l1_text;
    bool has_l1 = posix_read_file(g_path_l1_session, l1_text, 3584);
    unlink(g_path_l1_session);

    if (has_sbxk || has_l2) {
        combined = "[CRASH-DIAG — ATTEMPT #1 REPORT]\n";
        if (has_sbxk) {
            combined.append(sbxk_text);
            if (combined.back() != '\n') combined.push_back('\n');
        }
        if (has_l2) {
            combined.append(l2_text);
            if (combined.back() != '\n') combined.push_back('\n');
        }
        if (has_l1) {
            combined.append("[L1-SESSION-CONTEXT]\n");
            combined.append(l1_text);
        }
    } else if (has_l1 && combined.empty()) {
        bool was_clean = (l1_text.find("STATE=CLEAN_EXIT") != std::string::npos);
        bool was_bg    = (l1_text.find("STATE=BACKGROUND") != std::string::npos);
        bool was_boot  = (l1_text.find("STATE=BOOTING")    != std::string::npos);

        uint64_t mem_warn  = extract_field_u64(l1_text, "MEM_WARN=", 0);
        uint64_t hang_ms   = extract_field_u64(l1_text, "MAIN_HANG_MS=", 0);
        uint64_t cs_stuck  = extract_field_u64(l1_text, "CS_STUCK=", 0);
        double   avail_mb  = extract_field_double(l1_text, "AVAIL=", -1.0);

        if (!was_clean && !was_bg) {
            const char* verdict = "Uncatchable Foreground Kill (SIGKILL / CS_KILL / Mach Port / _exit)";
            if (mem_warn > 0 || (avail_mb >= 0.0 && avail_mb < 35.0)) {
                verdict = "Likely Jetsam OOM (SIGKILL — low available memory / memory warning)";
            } else if (hang_ms >= 3000 || cs_stuck > 0) {
                verdict = "Likely iOS Watchdog Hang Kill (0x8badf00d — Main Thread frozen)";
            } else if (was_boot) {
                verdict = "Early Boot Kill without BSD signal (CS_KILL Codesign / Mach Exception / _exit)";
            }

            combined = std::string("[CRASH-DIAG — ATTEMPT #1 RECOVERY] ") + verdict + "\n" + l1_text;
        }
    }

    if (!combined.empty()) {
        if (combined.size() > kMaxReportBytes - 32) {
            combined.resize(kMaxReportBytes - 32);
            combined.append("\n...[truncated]");
        }
        posix_write_file(g_path_l3_pending, combined);
        std::lock_guard<std::mutex> lk(g_l3_mtx);
        g_l3_pending_delivery = combined;
        g_l3_retained_report  = std::move(combined);
        g_l3_sbxk_hash_to_commit = sbxk_hash;
    }
}

// الإبلاغ التلقائي في الـ HUD عن أي مكتبة Mach-O مخصصة (dlopen) حُمّلت حديثاً أثناء التشغيل
static void announce_newly_loaded_custom_images(void) {
    if (!g_hud_ready.load(std::memory_order_acquire)) return;
    uint64_t cur = g_recent_img_write_idx.load(std::memory_order_acquire);
    uint64_t seen = g_recent_announced_idx.load(std::memory_order_acquire);
    if (cur <= seen) return;
    if (!g_recent_announced_idx.compare_exchange_strong(seen, cur, std::memory_order_acq_rel)) return;

    uint64_t start = (cur > seen + kRecentImagesRing) ? (cur - kRecentImagesRing) : seen;
    for (uint64_t i = start; i < cur; ++i) {
        uint32_t slot = g_recent_img_slots[i % kRecentImagesRing].load(std::memory_order_acquire);
        if (slot >= kMaxTrackedImages) continue;
        const MachOImageInfo& img = g_live_images[slot];
        if (img.in_cache) continue;

        char uuid_str[37] = "none";
        if (img.has_uuid) format_uuid_full(img.uuid, uuid_str);
        HUDLog(HUD_LEVEL_HOK,
               "[DYLD-LIVE] #%u LOADED %s (%s) base=0x%llx slide=0x%llx size=%lluKB uuid=%.8s%s",
               img.load_order,
               img.name,
               macho_filetype_str(img.filetype),
               (unsigned long long)img.text_start,
               (unsigned long long)img.slide,
               (unsigned long long)((img.text_end - img.text_start) / 1024ULL),
               uuid_str,
               img.encrypted ? " [CRYPT]" : "");
    }
}

static void start_lifecycle_and_watchdog_monitors(void) {
    if (g_observers_installed.exchange(true, std::memory_order_acq_rel)) return;

    dispatch_async(dispatch_get_main_queue(), ^{
        CrashDiag_EnsureThreadAltStack();
        g_main_last_pong_ms.store(mono_now_ms(), std::memory_order_release);

        NSNotificationCenter* nc = NSNotificationCenter.defaultCenter;
        [nc addObserverForName:UIApplicationDidFinishLaunchingNotification
                        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* n) {
            (void)n;
            enrich_dyld_image_paths_safe();
            flush_l1_session_file(true);
        }];
        [nc addObserverForName:UIApplicationDidBecomeActiveNotification
                        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* n) {
            (void)n;
            g_session_state.store(kStateForeground, std::memory_order_release);
            g_main_last_pong_ms.store(mono_now_ms(), std::memory_order_release);
            enrich_dyld_image_paths_safe();
            flush_l1_session_file(true);
        }];
        [nc addObserverForName:UIApplicationDidEnterBackgroundNotification
                        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* n) {
            (void)n;
            g_session_state.store(kStateBackground, std::memory_order_release);
            flush_l1_session_file(true);
        }];
        [nc addObserverForName:UIApplicationWillEnterForegroundNotification
                        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* n) {
            (void)n;
            g_session_state.store(kStateForeground, std::memory_order_release);
            g_main_last_pong_ms.store(mono_now_ms(), std::memory_order_release);
            flush_l1_session_file(true);
        }];
        [nc addObserverForName:UIApplicationWillTerminateNotification
                        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* n) {
            (void)n;
            g_session_state.store(kStateCleanExit, std::memory_order_release);
            flush_l1_session_file(true);
        }];
        [nc addObserverForName:UIApplicationDidReceiveMemoryWarningNotification
                        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* n) {
            (void)n;
            g_mem_warnings.fetch_add(1, std::memory_order_acq_rel);
            HUDLog(HUD_LEVEL_WRN, "[L1-MEM] MemoryWarning! used=%.1fMB avail=%.1fMB",
                   current_footprint_mb(), available_jetsam_mb());
            flush_l1_session_file(true);
        }];

        g_watchdog_timer = dispatch_source_create(
            DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
            dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
        dispatch_source_set_timer(
            g_watchdog_timer,
            dispatch_time(DISPATCH_TIME_NOW, (int64_t)(500 * NSEC_PER_MSEC)),
            (uint64_t)(500 * NSEC_PER_MSEC),
            (uint64_t)(100 * NSEC_PER_MSEC));
        dispatch_source_set_event_handler(g_watchdog_timer, ^{
            int st = g_session_state.load(std::memory_order_acquire);
            if (st == kStateForeground) {
                uint64_t now = mono_now_ms();
                uint64_t last_pong = g_main_last_pong_ms.load(std::memory_order_acquire);
                if (last_pong > 0 && now > last_pong) {
                    uint64_t stall = now - last_pong;
                    uint64_t prev_max = g_main_max_hang_ms.load(std::memory_order_relaxed);
                    while (stall > prev_max &&
                           !g_main_max_hang_ms.compare_exchange_weak(prev_max, stall, std::memory_order_relaxed)) {}
                    if (stall >= 1500ULL) {
                        flush_l1_session_file(true);
                    }
                }
                bool expected = false;
                if (g_main_ping_inflight.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
                    dispatch_async(dispatch_get_main_queue(), ^{
                        g_main_last_pong_ms.store(mono_now_ms(), std::memory_order_release);
                        g_main_ping_inflight.store(false, std::memory_order_release);
                    });
                }
            }
            announce_newly_loaded_custom_images();
            flush_l1_session_file(false);
        });
        dispatch_resume(g_watchdog_timer);

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            enrich_dyld_image_paths_safe();
            CrashDiag_InspectRuntimeHandlers("post_boot_3s");
        });
    });
}

static const char* mach_behavior_str(exception_behavior_t beh) {
    exception_behavior_t base = (exception_behavior_t)(beh & ~MACH_EXCEPTION_CODES);
    switch (base) {
        case EXCEPTION_DEFAULT:        return "DEFAULT";
        case EXCEPTION_STATE:          return "STATE";
        case EXCEPTION_STATE_IDENTITY: return "STATE_ID";
        default:                       return "OTHER";
    }
}

static std::string decode_mach_mask(exception_mask_t m) {
    std::string out;
    auto add = [&](exception_mask_t bit, const char* name) {
        if (m & bit) {
            if (!out.empty()) out.push_back('|');
            out.append(name);
        }
    };
    add(EXC_MASK_BAD_ACCESS,      "BAD_ACCESS");
    add(EXC_MASK_BAD_INSTRUCTION, "BAD_INST");
    add(EXC_MASK_ARITHMETIC,      "ARITH");
    add(EXC_MASK_SOFTWARE,        "SW");
    add(EXC_MASK_BREAKPOINT,      "BRK");
    add(EXC_MASK_CRASH,           "CRASH");
#ifdef EXC_MASK_CORPSE_NOTIFY
    add(EXC_MASK_CORPSE_NOTIFY,   "CORPSE");
#endif
    if (out.empty()) out = "OTHER";
    return out;
}

static bool icontains_cstr(const char* hay, const char* needle) {
    if (!hay || !needle || needle[0] == '\0') return false;
    size_t nlen = std::strlen(needle);
    for (const char* p = hay; *p; ++p) {
        size_t i = 0;
        while (i < nlen && p[i] != '\0' &&
               std::tolower((unsigned char)p[i]) == std::tolower((unsigned char)needle[i])) {
            ++i;
        }
        if (i == nlen) return true;
    }
    return false;
}

} // namespace

// ============================================================================
//  Public C API
// ============================================================================

void CrashDiag_Bootstrap(void) {
    if (g_bootstrapped.exchange(true, std::memory_order_acq_rel)) return;

    clock_gettime(CLOCK_MONOTONIC, &g_start_mono);
    g_main_last_pong_ms.store(mono_now_ms(), std::memory_order_release);

    init_paths_posix_early();
    stage_previous_session_l3();

    CrashDiag_EnsureThreadAltStack();
    register_dyld_live_trackers();
    CrashDiag_InstallFallbackHandlers(false);

    g_session_state.store(kStateBooting, std::memory_order_release);
    flush_l1_session_file(true);

    start_lifecycle_and_watchdog_monitors();
}

void CrashDiag_EnsureThreadAltStack(void) {
    if (tl_altstack_done) return;
    tl_altstack_done = true;

    size_t slot = g_alt_stack_next.fetch_add(1, std::memory_order_acq_rel);
    if (slot >= kAltStackSlots) return;

    stack_t ss = {};
    ss.ss_sp = g_alt_stack_pool[slot];
    ss.ss_size = kAltStackBytes;
    ss.ss_flags = 0;
    sigaltstack(&ss, nullptr);
}

void CrashDiag_SetPhase(const char* phase) {
    if (!phase || phase[0] == '\0') return;
    {
        std::lock_guard<std::mutex> lk(g_phase_write_mtx);
        uint32_t g = g_phase_guard.load(std::memory_order_relaxed);
        g_phase_guard.store(g + 1U, std::memory_order_release);
        std::snprintf(g_phase_buf, sizeof(g_phase_buf), "%.90s", phase);
        for (char* p = g_phase_buf; *p; ++p) {
            if (*p == '\n' || *p == '\r' || *p == ' ') *p = '_';
        }
        g_phase_guard.store(g + 2U, std::memory_order_release);
    }
    flush_l1_session_file(true);
}

void CrashDiag_RecordBreadcrumb(uint64_t seq, const char* level_tag, const char* thread_tag, const char* body) {
    if (!body) return;
    if (std::strncmp(body, "[CRASH-DIAG", 11) == 0) return;

    {
        std::lock_guard<std::mutex> lk(g_bc_write_mtx);
        uint64_t idx = g_bc_write_idx.load(std::memory_order_relaxed);
        BreadcrumbSlot& slot = g_breadcrumbs[idx % kBreadcrumbSlots];

        uint32_t g = slot.guard.load(std::memory_order_relaxed);
        slot.guard.store(g + 1U, std::memory_order_release);

        std::snprintf(slot.text, kBreadcrumbLen, "#%llu [%s][%s] %.140s",
                      (unsigned long long)seq,
                      level_tag ? level_tag : "INF",
                      thread_tag ? thread_tag : "?",
                      body);
        for (char* p = slot.text; *p; ++p) {
            if (*p == '\n' || *p == '\r') *p = ' ';
        }

        slot.guard.store(g + 2U, std::memory_order_release);
        g_bc_write_idx.store(idx + 1ULL, std::memory_order_release);
    }

    if (level_tag && (std::strcmp(level_tag, "ERR") == 0 ||
                      std::strcmp(level_tag, "WRN") == 0 ||
                      std::strcmp(level_tag, "HOK") == 0)) {
        flush_l1_session_file(false);
    }
}

void CrashDiag_SnapshotNow(const char* reason) {
    flush_l1_session_file(true);
    HUDLog(HUD_LEVEL_INF,
           "[SNAPSHOT:%s] mem=%.1fMB avail=%.1fMB hang=%llums imgs=%zu(custom=%u) sdk=%llu",
           reason ? reason : "manual",
           current_footprint_mb(),
           available_jetsam_mb(),
           (unsigned long long)g_main_max_hang_ms.load(std::memory_order_acquire),
           std::min(g_live_img_count.load(std::memory_order_acquire), kMaxTrackedImages),
           (unsigned)g_live_custom_count.load(std::memory_order_acquire),
           (unsigned long long)g_sdk_total.load(std::memory_order_acquire));
}

void CrashDiag_InstallFallbackHandlers(bool chain_existing) {
    g_chain_mode.store(chain_existing, std::memory_order_release);

    for (size_t i = 0; i < kCrashSignalCount; ++i) {
        struct sigaction cur = {};
        if (sigaction(kCrashSignals[i], nullptr, &cur) != 0) continue;

        bool already_ours = ((cur.sa_flags & SA_SIGINFO) && cur.sa_sigaction == cd_signal_handler);
        if (already_ours) continue;

        bool has_existing =
            ((cur.sa_flags & SA_SIGINFO) && cur.sa_sigaction != nullptr) ||
            (!(cur.sa_flags & SA_SIGINFO) && cur.sa_handler != SIG_DFL && cur.sa_handler != SIG_IGN);

        if (has_existing && !chain_existing) continue;

        struct sigaction sa = {};
        sa.sa_sigaction = cd_signal_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_SIGINFO | SA_ONSTACK;

        struct sigaction prev = {};
        if (sigaction(kCrashSignals[i], &sa, &prev) == 0) {
            if (!((prev.sa_flags & SA_SIGINFO) && prev.sa_sigaction == cd_signal_handler)) {
                g_prev_sigactions[i] = prev;
            }
            g_sig_installed[i] = true;
        }
    }

    NSUncaughtExceptionHandler* cur_ns = NSGetUncaughtExceptionHandler();
    if (cur_ns != cd_ns_exception_handler && (cur_ns == nullptr || chain_existing)) {
        g_prev_ns_handler = cur_ns;
        NSSetUncaughtExceptionHandler(cd_ns_exception_handler);
    }

    std::terminate_handler cur_term = std::get_terminate();
    if (cur_term != cd_cpp_terminate_handler) {
        g_prev_term_handler = cur_term;
        std::set_terminate(cd_cpp_terminate_handler);
    }
}

void CrashDiag_InspectRuntimeHandlers(const char* stage) {
    const char* st = stage ? stage : "inspect";
    enrich_dyld_image_paths_safe();

    exception_mask_t qmask =
        EXC_MASK_BAD_ACCESS | EXC_MASK_BAD_INSTRUCTION |
        EXC_MASK_ARITHMETIC | EXC_MASK_SOFTWARE |
        EXC_MASK_BREAKPOINT | EXC_MASK_CRASH;
#ifdef EXC_MASK_CORPSE_NOTIFY
    qmask |= EXC_MASK_CORPSE_NOTIFY;
#endif

    auto inspect_ports = [&](const char* scope, kern_return_t kr,
                             mach_msg_type_number_t cnt,
                             const exception_mask_t* masks,
                             const mach_port_t* ports,
                             const exception_behavior_t* behs,
                             const thread_state_flavor_t* flavs) {
        if (kr != KERN_SUCCESS) {
            HUDLog(HUD_LEVEL_WRN, "[DIAG:%s][Mach:%s] query failed kr=%d", st, scope, kr);
            return;
        }
        int active = 0;
        for (mach_msg_type_number_t i = 0; i < cnt; ++i) {
            if (MACH_PORT_VALID(ports[i])) {
                ++active;
                bool has_codes = (behs[i] & MACH_EXCEPTION_CODES) != 0;
                std::string mstr = decode_mach_mask(masks[i]);
                HUDLog(HUD_LEVEL_WRN,
                       "[DIAG:%s][Mach:%s] ACTIVE port=0x%x mask=0x%x(%s) beh=%s%s flavor=%d",
                       st, scope, ports[i], masks[i], mstr.c_str(),
                       mach_behavior_str(behs[i]),
                       has_codes ? "|CODES" : "",
                       flavs[i]);
                mach_port_deallocate(mach_task_self(), ports[i]);
            }
        }
        if (active == 0) {
            HUDLog(HUD_LEVEL_DBG, "[DIAG:%s][Mach:%s] no custom Mach port", st, scope);
        }
    };

    exception_mask_t      masks[EXC_TYPES_COUNT] = {};
    mach_port_t           ports[EXC_TYPES_COUNT] = {};
    exception_behavior_t  behs[EXC_TYPES_COUNT]  = {};
    thread_state_flavor_t flavs[EXC_TYPES_COUNT] = {};
    mach_msg_type_number_t cnt = EXC_TYPES_COUNT;

    kern_return_t kr = task_get_exception_ports(
        mach_task_self(), qmask, masks, &cnt, ports, behs, flavs);
    inspect_ports("TASK", kr, cnt, masks, ports, behs, flavs);

    cnt = EXC_TYPES_COUNT;
    thread_t cur_th = mach_thread_self();
    kr = thread_get_exception_ports(
        cur_th, qmask, masks, &cnt, ports, behs, flavs);
    inspect_ports("THREAD", kr, cnt, masks, ports, behs, flavs);
    mach_port_deallocate(mach_task_self(), cur_th);

    std::string sig_summary = std::string("[DIAG:") + st + "][Signals] ";
    for (size_t i = 0; i < kCrashSignalCount; ++i) {
        struct sigaction cur = {};
        if (sigaction(kCrashSignals[i], nullptr, &cur) != 0) continue;

        uint64_t fn_addr = (cur.sa_flags & SA_SIGINFO)
            ? (uint64_t)(uintptr_t)cur.sa_sigaction
            : (uint64_t)(uintptr_t)cur.sa_handler;

        sig_summary.append(sig_name(kCrashSignals[i]));
        sig_summary.push_back('=');
        if (fn_addr == (uint64_t)(uintptr_t)SIG_DFL) {
            sig_summary.append("DFL");
        } else if (fn_addr == (uint64_t)(uintptr_t)SIG_IGN) {
            sig_summary.append("IGN");
        } else if (fn_addr == (uint64_t)(uintptr_t)cd_signal_handler) {
            sig_summary.append("CD_L2");
        } else {
            uint64_t clean = fn_addr;
            const MachOImageInfo* img = lookup_image_lockfree(fn_addr, &clean);
            char buf[96];
            if (img) {
                std::snprintf(buf, sizeof(buf), "%s+0x%llx",
                              img->name, (unsigned long long)(clean - img->text_start));
            } else {
                std::snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)clean);
            }
            sig_summary.append(buf);
        }
        if (i + 1 < kCrashSignalCount) sig_summary.append(" | ");
    }
    HUDLog(HUD_LEVEL_INF, "%s", sig_summary.c_str());

    NSUncaughtExceptionHandler* nsh = NSGetUncaughtExceptionHandler();
    if (nsh) {
        uint64_t clean = (uint64_t)(uintptr_t)nsh;
        const MachOImageInfo* img = lookup_image_lockfree(clean, &clean);
        HUDLog(HUD_LEVEL_INF, "[DIAG:%s][NSException] owner=%s+0x%llx",
               st,
               img ? img->name : "unknown",
               img ? (unsigned long long)(clean - img->text_start) : (unsigned long long)clean);
    }

    bool cs_avail = false;
    int64_t cs_tid = -1;
    bool cs_last = query_crashsight_last_crash(&cs_avail, &cs_tid);
    if (cs_avail && cs_last && !g_cs_last_crash_reported.exchange(true, std::memory_order_acq_rel)) {
        HUDLog(HUD_LEVEL_ERR,
               "[CRASH-DIAG][CrashSight] IsLastSessionCrash=TRUE | CrashThreadId=%lld (0x%llx) — caught via Mach Port if sbxk/L2 empty!",
               (long long)cs_tid, (unsigned long long)cs_tid);
    } else if (cs_avail) {
        HUDLog(HUD_LEVEL_DBG, "[DIAG:%s][CrashSight] IsLastSessionCrash=false tid=%lld",
               st, (long long)cs_tid);
    }
}

void CrashDiag_RegisterCrashSightProbes(bool (*is_last_crash_fn)(void), int64_t (*get_crash_tid_fn)(void)) {
    g_probe_is_last_crash.store(is_last_crash_fn, std::memory_order_release);
    g_probe_get_crash_tid.store(get_crash_tid_fn, std::memory_order_release);
}

void CrashDiag_OnUQMCrashInit(void) {
    HUDLog(HUD_LEVEL_HOK, "[CS/UQM] UQMCrash_Init observed — auditing Mach ports & signals");
    CrashDiag_InspectRuntimeHandlers("after_uqm_init");
}

void CrashDiag_OnReportExceptionJson(const char* tag, const char* json_payload) {
    g_cs_exc_count.fetch_add(1, std::memory_order_acq_rel);
    const char* safe_tag = tag ? tag : "ReportExceptionJson";
    const char* safe_json = json_payload ? json_payload : "(null)";

    int64_t tid = -1;
    if (auto fn_tid = g_probe_get_crash_tid.load(std::memory_order_acquire)) {
        tid = fn_tid();
    }

    HUDLog(HUD_LEVEL_ERR, "[CS:EXC][%s][tid=%lld] %.600s",
           safe_tag, (long long)tid, safe_json);
    flush_l1_session_file(true);
}

void CrashDiag_OnReportStuck(const char* detail) {
    g_cs_stuck_count.fetch_add(1, std::memory_order_acq_rel);
    HUDLog(HUD_LEVEL_WRN, "[CS:STUCK] %.300s (used=%.1fMB avail=%.1fMB)",
           detail ? detail : "main thread hang detected",
           current_footprint_mb(), available_jetsam_mb());
    flush_l1_session_file(true);
}

void CrashDiag_OnReportLogInfo(const char* msg) {
    if (!msg || msg[0] == '\0') return;
    HUDLog(HUD_LEVEL_DBG, "[CS:LOG] %.240s", msg);
}

// ============================================================================
//  [v25] Mach-O Latest Libraries & Load Commands Inspector
// ============================================================================

void CrashDiag_DumpRecentMachOImages(uint32_t max_count, bool custom_only) {
    enrich_dyld_image_paths_safe();

    size_t total = std::min(g_live_img_count.load(std::memory_order_acquire), kMaxTrackedImages);
    uint32_t limit = (max_count == 0) ? 16U : std::min(max_count, 64U);

    HUDLog(HUD_LEVEL_INF,
           "[MACHO-LATEST] total=%zu custom(non-cache)=%u showing_last=%u filter=%s",
           total,
           (unsigned)g_live_custom_count.load(std::memory_order_acquire),
           (unsigned)limit,
           custom_only ? "CUSTOM_ONLY" : "ALL");

    uint32_t shown = 0;
    for (size_t i = total; i > 0 && shown < limit; --i) {
        const MachOImageInfo& img = g_live_images[i - 1];
        if (custom_only && img.in_cache) continue;

        char uuid_str[37] = "none";
        if (img.has_uuid) format_uuid_full(img.uuid, uuid_str);

        HUDLog(img.in_cache ? HUD_LEVEL_DBG : HUD_LEVEL_HOK,
               "[MACHO-LATEST] #%u %s [%s|%s%s] base=0x%llx slide=0x%llx text=%lluKB syms=%u u=%.8s%s",
               img.load_order,
               img.name,
               macho_filetype_str(img.filetype),
               img.in_cache ? "CACHE" : "CUSTOM",
               img.encrypted ? "|CRYPT" : "",
               (unsigned long long)img.text_start,
               (unsigned long long)img.slide,
               (unsigned long long)((img.text_end - img.text_start) / 1024ULL),
               (unsigned)img.nsyms,
               uuid_str,
               img.unloaded.load(std::memory_order_relaxed) ? " [UNLOADED]" : "");
        ++shown;
    }
}

void CrashDiag_InspectMachOImage(const char* name_substr) {
    if (!name_substr || name_substr[0] == '\0') return;
    enrich_dyld_image_paths_safe();

    size_t total = std::min(g_live_img_count.load(std::memory_order_acquire), kMaxTrackedImages);
    const MachOImageInfo* hit = nullptr;
    for (size_t i = total; i > 0; --i) {
        const MachOImageInfo& img = g_live_images[i - 1];
        if (icontains_cstr(img.name, name_substr) || icontains_cstr(img.path, name_substr)) {
            hit = &img;
            break;
        }
    }

    if (!hit) {
        HUDLog(HUD_LEVEL_WRN, "[MACHO-INSPECT] image not found matching '%s'", name_substr);
        return;
    }

    char uuid_str[37] = "none";
    if (hit->has_uuid) format_uuid_full(hit->uuid, uuid_str);

    HUDLog(HUD_LEVEL_INF,
           "[MACHO-INSPECT] %s (%s)\n"
           "  path=%s\n"
           "  header=0x%llx slide=0x%llx __TEXT=0x%llx..0x%llx (%lluKB)\n"
           "  UUID=%s | nsyms=%u | cache=%s | encrypted=%s",
           hit->name, macho_filetype_str(hit->filetype),
           hit->path,
           (unsigned long long)hit->header_addr,
           (unsigned long long)hit->slide,
           (unsigned long long)hit->text_start,
           (unsigned long long)hit->text_end,
           (unsigned long long)((hit->text_end - hit->text_start) / 1024ULL),
           uuid_str,
           (unsigned)hit->nsyms,
           hit->in_cache ? "YES" : "NO",
           hit->encrypted ? "YES" : "NO");

    // قراءة Load Commands الحية بأمان (LC_BUILD_VERSION + LC_LOAD_DYLIB + LC_CODE_SIGNATURE)
    struct mach_header_64 mh = {};
    if (!safe_read_bytes(hit->header_addr, &mh, sizeof(mh)) || mh.magic != MH_MAGIC_64) return;

    uint64_t cur = hit->header_addr + sizeof(struct mach_header_64);
    uint64_t end = cur + mh.sizeofcmds;
    int dep_count = 0;
    std::string deps;

    for (uint32_t c = 0; c < mh.ncmds && cur + sizeof(struct load_command) <= end; ++c) {
        struct load_command lc = {};
        if (!safe_read_bytes(cur, &lc, sizeof(lc))) break;
        if (lc.cmdsize < sizeof(struct load_command) || cur + lc.cmdsize > end) break;

#ifdef LC_BUILD_VERSION
        if (lc.cmd == LC_BUILD_VERSION && lc.cmdsize >= sizeof(struct build_version_command)) {
            struct build_version_command bv = {};
            if (safe_read_bytes(cur, &bv, sizeof(bv))) {
                HUDLog(HUD_LEVEL_DBG,
                       "[MACHO-INSPECT]   LC_BUILD_VERSION platform=%u minos=%u.%u.%u sdk=%u.%u.%u",
                       bv.platform,
                       (bv.minos >> 16) & 0xFFFF, (bv.minos >> 8) & 0xFF, bv.minos & 0xFF,
                       (bv.sdk >> 16) & 0xFFFF,   (bv.sdk >> 8) & 0xFF,   bv.sdk & 0xFF);
            }
        }
#endif
        if (lc.cmd == LC_LOAD_DYLIB || lc.cmd == LC_LOAD_WEAK_DYLIB ||
            lc.cmd == LC_REEXPORT_DYLIB || lc.cmd == LC_LAZY_LOAD_DYLIB) {
            struct dylib_command dc = {};
            if (lc.cmdsize >= sizeof(dc) && safe_read_bytes(cur, &dc, sizeof(dc)) &&
                dc.dylib.name.offset < lc.cmdsize) {
                char dep_name[128] = {};
                size_t rlen = std::min(sizeof(dep_name) - 1, (size_t)(lc.cmdsize - dc.dylib.name.offset));
                if (safe_read_bytes(cur + dc.dylib.name.offset, dep_name, rlen)) {
                    dep_name[rlen] = '\0';
                    ++dep_count;
                    if (dep_count <= 20) {
                        if (!deps.empty()) deps.append(", ");
                        deps.append(basename_ptr(dep_name));
                    }
                }
            }
        }
        cur += lc.cmdsize;
    }

    if (dep_count > 0) {
        HUDLog(HUD_LEVEL_DBG, "[MACHO-INSPECT]   Linked Dylibs (%d): %s%s",
               dep_count, deps.c_str(), dep_count > 20 ? " ..." : "");
    }
}

// ============================================================================
//  [v25] SDK & Boot Crash Analysis (Fixed Swap Bug + Seqlock Ring)
// ============================================================================

void CrashDiag_MarkBootStep(const char* step) {
    if (!step || !step[0]) return;

    {
        std::lock_guard<std::mutex> lk(g_boot_step_write_mtx);
        uint32_t g = g_boot_step_guard.load(std::memory_order_relaxed);
        g_boot_step_guard.store(g + 1U, std::memory_order_release);
        std::snprintf(g_boot_step_buf, sizeof(g_boot_step_buf), "%.63s", step);
        for (char* p = g_boot_step_buf; *p; ++p) {
            if (*p == '\n' || *p == '\r' || *p == ' ') *p = '_';
        }
        g_boot_step_guard.store(g + 2U, std::memory_order_release);
    }

    uint32_t n = g_boot_step_count.fetch_add(1, std::memory_order_relaxed) + 1;
    CrashDiag_SetPhase(step);
    CrashDiag_RecordBreadcrumb(n, "HOK", "BOOT", step);

    if (std::strcmp(step, "BOOT_COMPLETE") == 0) {
        g_boot_complete_ms.store(mono_now_ms(), std::memory_order_release);
    } else if (std::strcmp(step, "HUD_READY") == 0) {
        g_hud_ready_ms.store(mono_now_ms(), std::memory_order_release);
    }
}

void CrashDiag_RecordSDKCall(uint32_t sdk_id, uint64_t ret_val) {
    if (sdk_id >= kSDKMaxIds) return;

    uint64_t now = mono_now_ms();
    uint64_t n = g_sdk_total.fetch_add(1, std::memory_order_relaxed) + 1;

    g_sdk_per_id[sdk_id].fetch_add(1, std::memory_order_relaxed);
    g_sdk_last_ms[sdk_id].store(now, std::memory_order_release);
    uint64_t expected = 0;
    g_sdk_first_ms[sdk_id].compare_exchange_strong(expected, now, std::memory_order_release);
    g_last_sdk_id.store(sdk_id, std::memory_order_release);
    g_last_sdk_ret.store(ret_val, std::memory_order_release);
    g_last_sdk_call_ms.store(now, std::memory_order_release);

    {
        std::lock_guard<std::mutex> lk(g_sdk_ring_write_mtx);
        uint64_t ring_idx = g_sdk_call_ring_idx.load(std::memory_order_relaxed);
        SDKCallSlot& rec = g_sdk_calls[ring_idx % kSDKCallRing];
        uint32_t g = rec.guard.load(std::memory_order_relaxed);
        rec.guard.store(g + 1U, std::memory_order_release);

        rec.sdk_id       = sdk_id;
        rec.state        = (uint32_t)g_session_state.load(std::memory_order_relaxed);
        rec.ret_val      = ret_val;
        rec.timestamp_ms = now;
        read_phase_lockfree(rec.phase, sizeof(rec.phase));

        rec.guard.store(g + 2U, std::memory_order_release);
        g_sdk_call_ring_idx.store(ring_idx + 1ULL, std::memory_order_release);
    }

    // تسجيل أول 64 نداء + كل نداء أول لمعرّف جديد في الـ Breadcrumbs
    if (n <= 64 || g_sdk_per_id[sdk_id].load(std::memory_order_relaxed) == 1) {
        char buf[80];
        std::snprintf(buf, sizeof(buf), "SDK[%u] ret=0x%llx",
                      sdk_id, (unsigned long long)ret_val);
        CrashDiag_RecordBreadcrumb(n, "HOK", "SDK", buf);
        flush_l1_session_file(n <= 16);
    }
}

void CrashDiag_DumpSDKAnalysis(void) {
    uint64_t total = g_sdk_total.load(std::memory_order_acquire);
    char step_snap[64];
    read_boot_step_lockfree(step_snap, sizeof(step_snap));

    HUDLog(HUD_LEVEL_INF,
           "[SDK-ANALYSIS] boot_step=%s total_calls=%llu boot_done_ms=%llu hud_ms=%llu last_id=%u last_ret=0x%llx",
           step_snap,
           (unsigned long long)total,
           (unsigned long long)g_boot_complete_ms.load(std::memory_order_acquire),
           (unsigned long long)g_hud_ready_ms.load(std::memory_order_acquire),
           (unsigned)g_last_sdk_id.load(std::memory_order_acquire),
           (unsigned long long)g_last_sdk_ret.load(std::memory_order_acquire));

    for (uint32_t i = 0; i < kSDKMaxIds; ++i) {
        uint64_t c = g_sdk_per_id[i].load(std::memory_order_acquire);
        if (c == 0) continue;
        HUDLog(HUD_LEVEL_INF,
               "[SDK-ANALYSIS] id=%u calls=%llu first=%llu last=%llu",
               i, (unsigned long long)c,
               (unsigned long long)g_sdk_first_ms[i].load(std::memory_order_acquire),
               (unsigned long long)g_sdk_last_ms[i].load(std::memory_order_acquire));
    }

    uint64_t ring_total = g_sdk_call_ring_idx.load(std::memory_order_acquire);
    uint64_t start = ring_total > 24 ? (ring_total - 24) : 0;
    for (uint64_t i = start; i < ring_total; ++i) {
        uint32_t id = 0, st = 0;
        uint64_t ret = 0, ts = 0;
        char ph[kPhaseLen];
        if (!read_sdk_slot_lockfree((size_t)i, id, st, ret, ts, ph, sizeof(ph))) continue;
        HUDLog(HUD_LEVEL_DBG,
               "[SDK-ANALYSIS]   #%llu id=%u ret=0x%llx state=%s phase=%s",
               (unsigned long long)i, id,
               (unsigned long long)ret, state_name((int)st), ph);
    }
}

void CrashDiag_AnalyzeBootCrash(void) {
    uint64_t total = g_sdk_total.load(std::memory_order_acquire);
    char step_snap[64];
    read_boot_step_lockfree(step_snap, sizeof(step_snap));

    uint64_t boot_done = g_boot_complete_ms.load(std::memory_order_acquire);
    uint64_t hud_done  = g_hud_ready_ms.load(std::memory_order_acquire);
    uint64_t last_call = g_last_sdk_call_ms.load(std::memory_order_acquire);
    uint64_t now       = mono_now_ms();
    uint64_t since_last = (last_call > 0 && now > last_call) ? (now - last_call) : 0;

    HUDLog(HUD_LEVEL_WRN,
           "[SDK-ANALYSIS] current: %llu calls | step=%s | boot_done=%s | hud=%s | since_last=%llums | last_id=%u",
           (unsigned long long)total, step_snap,
           boot_done > 0 ? "YES" : "NO",
           hud_done  > 0 ? "YES" : "NO",
           (unsigned long long)since_last,
           (unsigned)g_last_sdk_id.load(std::memory_order_acquire));

    // نقرأ من النسخة المحفوظة g_l3_retained_report (إصلاح خلل التفريغ في v24)
    std::string prev_report;
    {
        std::lock_guard<std::mutex> lk(g_l3_mtx);
        prev_report = g_l3_retained_report;
    }

    if (prev_report.empty()) {
        HUDLog(HUD_LEVEL_INF, "[SDK-ANALYSIS][PREV] clean previous session (no crash report)");
        return;
    }

    std::string prev_step  = extract_field_token(prev_report, "BOOT_STEP=");
    std::string prev_dylib = extract_field_token(prev_report, "LAST_CUSTOM_DYLIB=");
    uint64_t prev_sdk_tot  = extract_field_u64(prev_report, "SDK_TOTAL=", 0);
    bool prev_in_boot      = (prev_report.find("STATE=BOOTING") != std::string::npos);

    int prev_calls = 0;
    int prev_last_id = -1;
    uint64_t prev_last_ret = 0;
    size_t pos = 0;
    while ((pos = prev_report.find("SDK[", pos)) != std::string::npos) {
        int id = -1;
        unsigned long long ret = 0;
        if (std::sscanf(prev_report.c_str() + pos, "SDK[%d] ret=0x%llx", &id, &ret) == 2) {
            ++prev_calls;
            prev_last_id = id;
            prev_last_ret = ret;
        }
        pos += 4;
    }

    if (prev_calls == 0 && prev_sdk_tot > 0) {
        prev_last_id  = (int)extract_field_u64(prev_report, "LAST_SDK_ID=", 0);
        prev_calls    = (int)prev_sdk_tot;
    }

    if (prev_calls > 0) {
        HUDLog(HUD_LEVEL_ERR,
               "[SDK-ANALYSIS][PREV] CORRELATION: prev crashed (%s) at step=%s after %d SDK calls "
               "(last_id=%d ret=0x%llx) | last_custom_dylib=%s",
               prev_in_boot ? "DURING_BOOT" : "RUNTIME",
               prev_step.empty() ? "?" : prev_step.c_str(),
               prev_calls, prev_last_id, (unsigned long long)prev_last_ret,
               prev_dylib.empty() ? "?" : prev_dylib.c_str());
    } else {
        HUDLog(HUD_LEVEL_INF,
               "[SDK-ANALYSIS][PREV] prev crashed (%s) at step=%s with 0 SDK calls | last_custom_dylib=%s "
               "(crash preceded GOT/SDK hooks or came from Mach-O/dyld init)",
               prev_in_boot ? "DURING_BOOT" : "RUNTIME",
               prev_step.empty() ? "?" : prev_step.c_str(),
               prev_dylib.empty() ? "?" : prev_dylib.c_str());
    }
}

void CrashDiag_OnHUDReady(void) {
    g_hud_ready.store(true, std::memory_order_release);
    CrashDiag_Bootstrap();
    stage_previous_session_l3();

    // تسجيل HUD_READY أولاً قبل التحليل لتجنب التحذيرات الكاذبة
    CrashDiag_MarkBootStep("HUD_READY");

    std::string report;
    uint64_t hash_to_commit = 0;
    {
        std::lock_guard<std::mutex> lk(g_l3_mtx);
        if (!g_l3_pending_delivery.empty()) {
            report.swap(g_l3_pending_delivery);
            hash_to_commit = g_l3_sbxk_hash_to_commit;
            g_l3_sbxk_hash_to_commit = 0;
        }
    }

    if (!report.empty()) {
        HUDLog(HUD_LEVEL_ERR, "%s", report.c_str());
        if (g_path_l3_pending[0] != '\0') {
            unlink(g_path_l3_pending);
        }
        if (hash_to_commit != 0) {
            save_committed_sbxk_hash(hash_to_commit);
        }
    }

    // [v25] تحليل شامل عند جاهزية الـ HUD: أحدث مكتبات Mach-O + SDK + منافذ Mach/Signals
    CrashDiag_DumpRecentMachOImages(12, true);
    CrashDiag_DumpSDKAnalysis();
    CrashDiag_AnalyzeBootCrash();
    CrashDiag_InspectRuntimeHandlers("hud_ready");
}

__attribute__((constructor))
static void crash_diag_ctor(void) {
    CrashDiag_Bootstrap();
}
