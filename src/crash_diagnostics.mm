// crash_diagnostics.mm — Unified 4-Layer iOS arm64/arm64e Forensic Diagnostics Engine [v27]
// Features:
//   - Fixed ARM64 Seqlock memory ordering (acquire fence before g2) + CAS dyld slot reservation
//   - Live dyld Mach-O Tracker (1536 slots) + LC_UUID / LC_BUILD_VERSION / LC_ENCRYPTION_INFO_64 /
//     LC_FUNCTION_STARTS / LC_DYLD_EXPORTS_TRIE / LC_CODE_SIGNATURE / LC_LOAD_DYLIB
//   - Two-Stage Signal Handler:
//       Stage A (Strict Async-Signal-Safe + fsync): ARM64 ESR decoder (EC/IL/WnR/DFSC/IFSC/PAC/BRK),
//                PC opcode decode, LC_SYMTAB + ULEB128 LC_FUNCTION_STARTS resolver (stripped binaries!),
//                FP StackWalk, SDK Ring, Mach-O Ring, Breadcrumbs, heuristic VERDICT
//       Stage B (Best-effort post-fsync): vm_region_64 forensics on FAR/PC (prot/max_prot/tag/gap),
//                read-only csops snapshot, stack/code hex window
//   - Read-only Code Signing / Rejection Inspector (csops: CS_OPS_STATUS/IDENTITY/TEAMID/CDHASH)
//   - Kernel Peak Memory via proc_pid_rusage(RUSAGE_INFO_V4) + TASK_VM_INFO fallback
//   - Apple MetricKit Bridge (MXMetricManagerSubscriber, iOS 14–26+) for OS terminationReason & JSON
//   - Kernel Termination Code / OS_REASON_* / EXC_GUARD 64-bit bitfield decoders
//   - Recursive NSError & subsystem rejection reporter
// Compile with: -std=c++17 -fobjc-arc
// Optional: -DCD_ENABLE_CSOPS=0 for strict public App Store builds

#if !__has_feature(objc_arc)
#error "crash_diagnostics.mm requires ARC (-fobjc-arc)"
#endif

#import "crash_diagnostics.h"
#import "log_overlay.h"

#import <UIKit/UIKit.h>
#import <mach/mach.h>
#import <mach/vm_map.h>
#import <mach/vm_statistics.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach-o/nlist.h>
#import <objc/runtime.h>
#import <dlfcn.h>
#import <pthread.h>
#import <signal.h>
#import <sys/ucontext.h>
#import <sys/resource.h>
#import <fcntl.h>
#import <sys/mman.h>
#import <unistd.h>
#import <limits.h>
#import <time.h>

#if __has_include(<os/proc.h>)
#import <os/proc.h>
#define CD_HAS_OS_PROC 1
#else
#define CD_HAS_OS_PROC 0
#endif

#if __has_include(<libproc.h>)
#import <libproc.h>
#define CD_HAS_LIBPROC 1
#else
#define CD_HAS_LIBPROC 0
#endif

#if __has_include(<MetricKit/MetricKit.h>)
#import <MetricKit/MetricKit.h>
#define CD_HAS_METRICKIT 1
#else
#define CD_HAS_METRICKIT 0
#endif

#ifndef CD_ENABLE_CSOPS
#define CD_ENABLE_CSOPS 1
#endif

#if defined(__has_feature)
#if __has_feature(ptrauth_calls)
#import <ptrauth.h>
#endif
#endif

#ifndef MH_DYLIB_IN_CACHE
#define MH_DYLIB_IN_CACHE 0x80000000U
#endif
#ifndef LC_DYLD_EXPORTS_TRIE
#define LC_DYLD_EXPORTS_TRIE (0x33 | LC_REQ_DYLD)
#endif
#ifndef LC_FUNCTION_STARTS
#define LC_FUNCTION_STARTS 0x26
#endif
#ifndef LC_CODE_SIGNATURE
#define LC_CODE_SIGNATURE 0x1D
#endif
#ifndef EXC_MASK_GUARD
#define EXC_MASK_GUARD (1 << 12)
#endif

// XNU codesign.h constants (read-only diagnostics only)
#define CD_CS_VALID                 0x00000001U
#define CD_CS_ADHOC                 0x00000002U
#define CD_CS_GET_TASK_ALLOW        0x00000004U
#define CD_CS_FORCED_LV             0x00000010U
#define CD_CS_HARD                  0x00000100U
#define CD_CS_KILL                  0x00000200U
#define CD_CS_CHECK_EXPIRATION      0x00000400U
#define CD_CS_RESTRICT              0x00000800U
#define CD_CS_ENFORCEMENT           0x00001000U
#define CD_CS_REQUIRE_LV            0x00002000U
#define CD_CS_ENTITLEMENTS_VALID    0x00004000U
#define CD_CS_RUNTIME               0x00010000U
#define CD_CS_LINKER_SIGNED         0x00020000U
#define CD_CS_KILLED                0x01000000U
#define CD_CS_NO_UNTRUSTED_HELPERS  0x02000000U
#define CD_CS_PLATFORM_BINARY       0x04000000U

#define CD_CS_OPS_STATUS            0U
#define CD_CS_OPS_CDHASH            5U
#define CD_CS_OPS_IDENTITY          11U
#define CD_CS_OPS_TEAMID            14U
#define CD_CS_OPS_VALIDATION_CAT    17U

#if CD_ENABLE_CSOPS
extern "C" int csops(pid_t pid, unsigned int ops, void* useraddr, size_t usersize);
#endif

// XNU exc_guard.h bitfield decoders
#define CD_EXC_GUARD_TYPE(code)     ((((uint64_t)(code)) >> 61) & 0x7ULL)
#define CD_EXC_GUARD_FLAVOR(code)   ((((uint64_t)(code)) >> 32) & 0x1FFFFFFFULL)
#define CD_EXC_GUARD_TARGET(code)   ((uint32_t)(code))

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <mutex>
#include <string>

#if CD_HAS_METRICKIT
@interface CDMetricKitBridge : NSObject <MXMetricManagerSubscriber>
+ (instancetype)shared;
- (void)start;
@end
#endif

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

static constexpr size_t kBreadcrumbSlots = 40;
static constexpr size_t kBreadcrumbLen   = 192;
static constexpr size_t kPhaseLen        = 96;
static constexpr size_t kMaxReportBytes  = 32768;

struct BreadcrumbSlot {
    std::atomic<uint32_t> guard{0};
    char                  text[kBreadcrumbLen];
};

static char                  g_base_dir[PATH_MAX]           = {};
static char                  g_path_l1_session[PATH_MAX]    = {};
static char                  g_path_l1_tmp[PATH_MAX]        = {};
static char                  g_path_l2_crash[PATH_MAX]      = {};
static char                  g_path_l3_pending[PATH_MAX]    = {};
static char                  g_path_l3_sbxk_hash[PATH_MAX]  = {};
static char                  g_path_l4_metrickit[PATH_MAX]  = {};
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
static std::atomic<uint64_t> g_main_cur_stall_ms{0};
static std::atomic<bool>     g_main_ping_inflight{false};
static std::atomic<uint32_t> g_cs_stuck_count{0};
static std::atomic<uint32_t> g_cs_exc_count{0};
static std::atomic<uint32_t> g_boot_cs_flags{0};
static std::atomic<uint32_t> g_rejection_count{0};

static struct timespec       g_start_mono = {};
static std::mutex            g_session_io_mtx;

// ============================================================================
//  Seqlock-Protected SDK Call Ring (Lock-free & Async-Signal-Safe)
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
//  Live Mach-O / dyld Image Tracker (1536 slots + LC_FUNCTION_STARTS)
// ============================================================================

static constexpr size_t kMaxTrackedImages = 1536;
static constexpr size_t kRecentImagesRing = 64;

struct MachOImageInfo {
    std::atomic<uint32_t> guard{0};
    uint64_t              header_addr       = 0;
    int64_t               slide             = 0;
    uint64_t              text_start        = 0;
    uint64_t              text_end          = 0;
    uint64_t              symtab_addr       = 0;
    uint64_t              strtab_addr       = 0;
    uint64_t              func_starts_addr  = 0;
    uint32_t              func_starts_size  = 0;
    uint32_t              exports_trie_size = 0;
    uint32_t              codesig_size      = 0;
    uint32_t              nsyms             = 0;
    uint32_t              strsize           = 0;
    uint32_t              filetype          = 0;
    uint32_t              flags             = 0;
    uint32_t              load_order        = 0;
    uint64_t              load_ms           = 0;
    uint8_t               uuid[16]          = {};
    bool                  has_uuid          = false;
    bool                  in_cache          = false;
    bool                  encrypted         = false;
    std::atomic<bool>     unloaded{false};
    char                  name[56]          = {};
    char                  path[160]         = {};
};

static MachOImageInfo        g_live_images[kMaxTrackedImages];
static std::atomic<size_t>   g_live_img_count{0};
static std::atomic<uint32_t> g_live_custom_count{0};
static std::atomic<uint32_t> g_img_load_seq{0};
static std::atomic<bool>     g_dyld_hooks_registered{false};
static std::atomic<uint32_t> g_last_custom_img_slot{0xFFFFFFFFU};

static std::atomic<uint32_t> g_recent_img_slots[kRecentImagesRing];
static std::atomic<uint64_t> g_recent_img_write_idx{0};
static std::atomic<uint64_t> g_recent_announced_idx{0};

// ============================================================================
//  Layer 2 & Layer 3 State
// ============================================================================

static constexpr size_t kAltStackBytes = (SIGSTKSZ > 65536 ? SIGSTKSZ : 65536);
static thread_local bool     tl_altstack_done = false;

static struct sigaction            g_prev_sigactions[kCrashSignalCount];
static bool                        g_sig_installed[kCrashSignalCount] = {};
static NSUncaughtExceptionHandler* g_prev_ns_handler   = nullptr;
static std::terminate_handler      g_prev_term_handler = nullptr;
static std::atomic<bool>           g_l2_crash_captured{false};
static std::atomic<uintptr_t>      g_crash_owner{0};
static std::atomic<bool>           g_crash_written{false};

static std::atomic<bool>     g_bootstrapped{false};
static std::atomic<bool>     g_observers_installed{false};
static std::atomic<bool>     g_l3_staged{false};
static std::atomic<bool>     g_hud_ready{false};

static std::mutex            g_l3_mtx;
static std::string           g_l3_pending_delivery;
static std::string           g_l3_retained_report;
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

static void raw_write_hex32(int fd, uint32_t val) {
    static const char hex[] = "0123456789abcdef";
    char buf[10];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 7; i >= 0; --i) {
        buf[2 + i] = hex[val & 0xF];
        val >>= 4;
    }
    raw_write_all(fd, buf, 10);
}

static void raw_write_hex16(int fd, uint16_t val) {
    static const char hex[] = "0123456789abcdef";
    char buf[6];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 3; i >= 0; --i) {
        buf[2 + i] = hex[val & 0xF];
        val >>= 4;
    }
    raw_write_all(fd, buf, 6);
}

static void raw_write_uuid_short(int fd, const uint8_t uuid[16]) {
    static const char hex[] = "0123456789ABCDEF";
    char buf[8];
    for (int i = 0; i < 4; ++i) {
        buf[i * 2]     = hex[(uuid[i] >> 4) & 0xF];
        buf[i * 2 + 1] = hex[uuid[i] & 0xF];
    }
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
            if (code == ILL_ILLOPN) return "ILL_ILLOPN (illegal operand)";
            return "Illegal instruction";
        case SIGFPE:
            if (code == FPE_INTDIV) return "FPE_INTDIV (int div by zero)";
            if (code == FPE_FLTDIV) return "FPE_FLTDIV (float div by zero)";
            if (code == FPE_INTOVF) return "FPE_INTOVF (integer overflow)";
            return "Floating point exception";
        case SIGABRT: return "Abort / assert / uncaught exception / fatal error";
        case SIGTRAP: return "Trap / BRK / PAC auth failure / debugger trap";
        case SIGSYS:  return "Bad or denied system call";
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

// Kernel termination codes (EXC_CRASH / SIGKILL) & OS_REASON_* decoders
static const char* decode_termination_code_cstr(uint64_t code) {
    switch (code) {
        case 0x2182bad2ULL: return "BG_TASK_TIMEOUT (background task failed to complete in time)";
        case 0x2182bad3ULL: return "BG_URLSESSION_TIMEOUT (background URL session failed in time)";
        case 0x2182bad4ULL: return "BG_FETCH_TIMEOUT (background fetch failed in time)";
        case 0x8badf00dULL: return "WATCHDOG (main thread / scene / launch time exhausted)";
        case 0xdead10ccULL: return "DEAD10CC (held file lock / assertion while suspended)";
        case 0xc00010ffULL: return "THERMAL_KILL (device thermal event limit)";
        case 0xbaadca11ULL: return "CALLKIT_MISSED (failed to report CallKit for PushKit)";
        case 0xbad22222ULL: return "VOIP_TOO_FREQUENT (VoIP push resumed too frequently)";
        case 0xbaddd15cULL: return "LOW_DISK_CACHE_RECLAIM (OS killed app to reclaim disk)";
        case 0xd00d2badULL: return "RESOURCE_EXHAUSTED (excessive key system resource use)";
        default:            return nullptr;
    }
}

static const char* os_reason_namespace_str(uint32_t ns) {
    switch (ns) {
        case 1:  return "OS_REASON_JETSAM";
        case 2:  return "OS_REASON_SIGNAL";
        case 3:  return "OS_REASON_CODESIGNING";
        case 6:  return "OS_REASON_DYLD";
        case 7:  return "OS_REASON_LIBXPC";
        case 8:  return "OS_REASON_OBJC";
        case 15: return "OS_REASON_RUNNINGBOARD";
        case 20: return "OS_REASON_WATCHDOG";
        case 21: return "OS_REASON_METAL";
        case 22: return "OS_REASON_WATCHKIT";
        case 23: return "OS_REASON_GUARD";
        default: return "OS_REASON_OTHER";
    }
}

static const char* guard_type_str(uint64_t t) {
    switch (t) {
        case 0x1: return "GUARD_TYPE_MACH_PORT";
        case 0x2: return "GUARD_TYPE_FD";
        case 0x3: return "GUARD_TYPE_USER";
        case 0x4: return "GUARD_TYPE_VN";
        case 0x5: return "GUARD_TYPE_VIRT_MEMORY";
        default:  return "GUARD_TYPE_NONE/OTHER";
    }
}

// Kernel memory footprint + real lifetime peak (RUSAGE_INFO_V4 -> TASK_VM_INFO fallback)
static void query_memory_footprint(double* out_cur_mb, double* out_peak_mb) {
    double cur_mb = 0.0;
    double peak_mb = 0.0;

#if CD_HAS_LIBPROC
    struct rusage_info_v4 ru = {};
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V4, (rusage_info_t*)&ru) == 0) {
        cur_mb  = (double)ru.ri_phys_footprint / (1024.0 * 1024.0);
        peak_mb = (double)ru.ri_lifetime_max_phys_footprint / (1024.0 * 1024.0);
    }
#endif
    if (cur_mb <= 0.0) {
        task_vm_info_data_t info = {};
        mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
        if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
            cur_mb = (double)info.phys_footprint / (1024.0 * 1024.0);
        }
    }

    uint64_t cur_kb = (uint64_t)(cur_mb * 1024.0);
    uint64_t krn_peak_kb = (uint64_t)(peak_mb * 1024.0);
    uint64_t cand_kb = std::max(cur_kb, krn_peak_kb);
    uint64_t prev_peak = g_mem_peak_kb.load(std::memory_order_relaxed);
    while (cand_kb > prev_peak &&
           !g_mem_peak_kb.compare_exchange_weak(prev_peak, cand_kb, std::memory_order_relaxed)) {}

    if (out_cur_mb)  *out_cur_mb  = cur_mb;
    if (out_peak_mb) *out_peak_mb = (double)std::max(prev_peak, cand_kb) / 1024.0;
}

static double current_footprint_mb(void) {
    double cur = 0.0;
    query_memory_footprint(&cur, nullptr);
    return cur;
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
//  Read-Only Code Signing Telemetry (csops)
// ============================================================================

static uint32_t query_cs_status_flags(void) {
#if CD_ENABLE_CSOPS
    uint32_t flags = 0;
    if (csops(getpid(), CD_CS_OPS_STATUS, &flags, sizeof(flags)) == 0) {
        return flags;
    }
#endif
    return 0;
}

static void raw_write_cs_flags(int fd, uint32_t f) {
    raw_write_hex32(fd, f);
    raw_write_str(fd, " [");
    bool first = true;
    auto emit = [&](uint32_t bit, const char* name) {
        if (f & bit) {
            if (!first) raw_write_str(fd, "|");
            raw_write_str(fd, name);
            first = false;
        }
    };
    emit(CD_CS_VALID,                "VALID");
    emit(CD_CS_ADHOC,                "ADHOC");
    emit(CD_CS_GET_TASK_ALLOW,       "GET_TASK_ALLOW");
    emit(CD_CS_FORCED_LV,            "FORCED_LV");
    emit(CD_CS_HARD,                 "HARD");
    emit(CD_CS_KILL,                 "KILL");
    emit(CD_CS_CHECK_EXPIRATION,     "CHECK_EXP");
    emit(CD_CS_RESTRICT,             "RESTRICT");
    emit(CD_CS_ENFORCEMENT,          "ENFORCE");
    emit(CD_CS_REQUIRE_LV,           "REQUIRE_LV");
    emit(CD_CS_ENTITLEMENTS_VALID,   "ENT_OK");
    emit(CD_CS_RUNTIME,              "RUNTIME");
    emit(CD_CS_LINKER_SIGNED,        "LINKER_SIGNED");
    emit(CD_CS_KILLED,               "CS_KILLED");
    emit(CD_CS_NO_UNTRUSTED_HELPERS, "NO_UNTRUSTED");
    emit(CD_CS_PLATFORM_BINARY,      "PLATFORM");
    if (first) raw_write_str(fd, "NONE/UNAVAILABLE");
    raw_write_str(fd, "]");
}

static std::string format_cs_flags_str(uint32_t f) {
    std::string out;
    auto add = [&](uint32_t bit, const char* name) {
        if (f & bit) {
            if (!out.empty()) out.push_back('|');
            out.append(name);
        }
    };
    add(CD_CS_VALID,                "VALID");
    add(CD_CS_ADHOC,                "ADHOC");
    add(CD_CS_GET_TASK_ALLOW,       "GET_TASK_ALLOW");
    add(CD_CS_FORCED_LV,            "FORCED_LV");
    add(CD_CS_HARD,                 "HARD");
    add(CD_CS_KILL,                 "KILL");
    add(CD_CS_CHECK_EXPIRATION,     "CHECK_EXP");
    add(CD_CS_RESTRICT,             "RESTRICT");
    add(CD_CS_ENFORCEMENT,          "ENFORCE");
    add(CD_CS_REQUIRE_LV,           "REQUIRE_LV");
    add(CD_CS_ENTITLEMENTS_VALID,   "ENT_OK");
    add(CD_CS_RUNTIME,              "RUNTIME");
    add(CD_CS_LINKER_SIGNED,        "LINKER_SIGNED");
    add(CD_CS_KILLED,               "CS_KILLED");
    add(CD_CS_NO_UNTRUSTED_HELPERS, "NO_UNTRUSTED");
    add(CD_CS_PLATFORM_BINARY,      "PLATFORM");
    return out.empty() ? "NONE/UNAVAILABLE" : out;
}

// ============================================================================
//  Fixed ARM64 Seqlock Readers (acquire fence BEFORE g2!)
// ============================================================================

static void read_seqlock_str(const std::atomic<uint32_t>& guard, const char* src,
                             size_t src_cap, char* out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    for (int tries = 0; tries < 4; ++tries) {
        uint32_t g1 = guard.load(std::memory_order_acquire);
        if ((g1 & 1U) != 0U) continue;
        size_t i = 0;
        while (i + 1 < out_sz && i + 1 < src_cap && src[i] != '\0') {
            out[i] = src[i];
            ++i;
        }
        out[i] = '\0';
        std::atomic_thread_fence(std::memory_order_acquire);
        uint32_t g2 = guard.load(std::memory_order_relaxed);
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
    for (int tries = 0; tries < 4; ++tries) {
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
        std::atomic_thread_fence(std::memory_order_acquire);
        uint32_t g2 = s.guard.load(std::memory_order_relaxed);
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
        std::atomic_thread_fence(std::memory_order_acquire);
        uint32_t g2 = slot.guard.load(std::memory_order_relaxed);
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
//  Live Mach-O Header Parser & dyld Image Tracker (CAS-Safe)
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

static void cd_dyld_add_image_cb(const struct mach_header* mh, intptr_t vmaddr_slide) {
    if (!mh || mh->magic != MH_MAGIC_64) return;

    const struct mach_header_64* mh64 = (const struct mach_header_64*)mh;
    uint64_t header_addr = (uint64_t)(uintptr_t)mh64;

    uint64_t text_start = 0, text_end = 0;
    uint64_t linkedit_vmaddr = 0, linkedit_fileoff = 0, linkedit_filesize = 0;
    uint32_t symoff = 0, nsyms = 0, stroff = 0, strsize = 0;
    uint32_t fs_off = 0, fs_size = 0;
    uint32_t exports_size = 0, codesig_size = 0;
    bool has_linkedit = false, has_symtab = false, has_fs = false;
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
        } else if (lc->cmd == LC_FUNCTION_STARTS && lc->cmdsize >= sizeof(struct linkedit_data_command)) {
            const struct linkedit_data_command* ldc = (const struct linkedit_data_command*)lc;
            fs_off  = ldc->dataoff;
            fs_size = ldc->datasize;
            has_fs  = (fs_size > 0);
        } else if (lc->cmd == LC_DYLD_EXPORTS_TRIE && lc->cmdsize >= sizeof(struct linkedit_data_command)) {
            exports_size = ((const struct linkedit_data_command*)lc)->datasize;
        } else if (lc->cmd == LC_CODE_SIGNATURE && lc->cmdsize >= sizeof(struct linkedit_data_command)) {
            codesig_size = ((const struct linkedit_data_command*)lc)->datasize;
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

    uint64_t symtab_addr = 0, strtab_addr = 0, func_starts_addr = 0;
    uint32_t valid_fs_size = 0;
    if (has_linkedit) {
        uint64_t linkedit_base = (uint64_t)((intptr_t)linkedit_vmaddr + vmaddr_slide) - linkedit_fileoff;
        if (has_symtab && nsyms > 0 && strsize > 0 &&
            symoff >= linkedit_fileoff && stroff >= linkedit_fileoff &&
            (uint64_t)stroff + (uint64_t)strsize <= linkedit_fileoff + linkedit_filesize) {
            symtab_addr = linkedit_base + symoff;
            strtab_addr = linkedit_base + stroff;
        }
        if (has_fs && fs_off >= linkedit_fileoff &&
            (uint64_t)fs_off + (uint64_t)fs_size <= linkedit_fileoff + linkedit_filesize) {
            func_starts_addr = linkedit_base + fs_off;
            valid_fs_size    = fs_size;
        }
    }

    size_t existing_count = g_live_img_count.load(std::memory_order_acquire);
    size_t slot_idx = kMaxTrackedImages;
    for (size_t i = 0; i < existing_count && i < kMaxTrackedImages; ++i) {
        if (g_live_images[i].header_addr == header_addr) {
            slot_idx = i;
            break;
        }
    }
    if (slot_idx == kMaxTrackedImages) {
        // CAS loop guarantees g_live_img_count never overflows kMaxTrackedImages
        size_t cur = g_live_img_count.load(std::memory_order_acquire);
        while (true) {
            if (cur >= kMaxTrackedImages) return;
            if (g_live_img_count.compare_exchange_weak(cur, cur + 1, std::memory_order_acq_rel)) {
                slot_idx = cur;
                break;
            }
        }
    }

    uint32_t order = g_img_load_seq.fetch_add(1, std::memory_order_acq_rel) + 1;
    MachOImageInfo& dst = g_live_images[slot_idx];
    uint32_t g = dst.guard.load(std::memory_order_relaxed);
    dst.guard.store(g + 1U, std::memory_order_release);
    std::atomic_thread_fence(std::memory_order_release);

    dst.header_addr       = header_addr;
    dst.slide             = (int64_t)vmaddr_slide;
    dst.text_start        = text_start;
    dst.text_end          = text_end;
    dst.symtab_addr       = symtab_addr;
    dst.strtab_addr       = strtab_addr;
    dst.func_starts_addr  = func_starts_addr;
    dst.func_starts_size  = valid_fs_size;
    dst.exports_trie_size = exports_size;
    dst.codesig_size      = codesig_size;
    dst.nsyms             = nsyms;
    dst.strsize           = strsize;
    dst.filetype          = mh64->filetype;
    dst.flags             = mh64->flags;
    dst.load_order        = order;
    dst.load_ms           = mono_now_ms();
    dst.has_uuid          = has_uuid;
    dst.in_cache          = in_cache;
    dst.encrypted         = encrypted;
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
                std::atomic_thread_fence(std::memory_order_release);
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
    _dyld_register_func_for_add_image(cd_dyld_add_image_cb);
    _dyld_register_func_for_remove_image(cd_dyld_remove_image_cb);
    g_recent_announced_idx.store(g_recent_img_write_idx.load(std::memory_order_acquire),
                                 std::memory_order_release);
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
            uint32_t g1 = img.guard.load(std::memory_order_acquire);
            if ((g1 & 1U) != 0U || g1 == 0U) continue;
            uint64_t ts = img.text_start;
            uint64_t te = img.text_end;
            std::atomic_thread_fence(std::memory_order_acquire);
            uint32_t g2 = img.guard.load(std::memory_order_relaxed);
            if (g1 != g2) continue;
            if (a >= ts && a < te) {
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

// Local LC_SYMTAB Symbol Resolver (async-signal-safe via vm_read_overwrite)
static bool resolve_local_macho_symbol_safe(const MachOImageInfo* img,
                                            uint64_t clean_addr,
                                            char* out_sym, size_t out_sz,
                                            uint64_t* out_delta) {
    if (!img || !out_sym || out_sz < 4) return false;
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
    for (size_t k = 0; out_sym[k] != '\0'; ++k) {
        unsigned char ch = (unsigned char)out_sym[k];
        if (ch < 32 || ch > 126) { out_sym[k] = '\0'; break; }
    }
    if (out_sym[0] == '\0') return false;
    if (out_delta) *out_delta = clean_addr - best_addr;
    return true;
}

// [v26] Stripped-Binary Function Boundary Resolver via LC_FUNCTION_STARTS (ULEB128)
// Uses a 256-byte stack read buffer to avoid per-byte kernel traps.
static bool resolve_function_start_safe(const MachOImageInfo* img,
                                        uint64_t clean_addr,
                                        uint64_t* out_fn_addr,
                                        uint64_t* out_fn_delta) {
    if (!img || img->in_cache || img->func_starts_addr == 0 || img->func_starts_size == 0) {
        return false;
    }
    if (clean_addr < img->text_start || clean_addr >= img->text_end) return false;
    uint64_t target_off = clean_addr - img->text_start;

    uint32_t total = std::min(img->func_starts_size, (uint32_t)(8U * 1024U * 1024U));
    uint32_t pos = 0;
    uint8_t  buf[256];
    uint32_t buf_pos = 0, buf_len = 0;

    auto next_byte = [&](uint8_t& b) -> bool {
        if (buf_pos >= buf_len) {
            if (pos >= total) return false;
            uint32_t want = std::min((uint32_t)sizeof(buf), total - pos);
            if (!safe_read_bytes(img->func_starts_addr + pos, buf, want)) return false;
            pos += want;
            buf_pos = 0;
            buf_len = want;
        }
        b = buf[buf_pos++];
        return true;
    };

    uint64_t cur_off = 0;
    uint64_t prev_off = 0;
    bool have_prev = false;
    bool bounded = false;

    for (uint32_t iter = 0; iter < 2000000; ++iter) {
        uint64_t delta = 0;
        uint32_t shift = 0;
        uint8_t byte = 0;
        while (true) {
            if (!next_byte(byte)) return false;
            delta |= (uint64_t)(byte & 0x7FU) << shift;
            if ((byte & 0x80U) == 0U) break;
            shift += 7;
            if (shift >= 63) return false;
        }
        if (delta == 0) { bounded = true; break; } // terminator
        cur_off += delta;
        if (cur_off > target_off) { bounded = true; break; }
        prev_off = cur_off;
        have_prev = true;
    }

    if (!bounded || !have_prev) return false;
    if (out_fn_addr)  *out_fn_addr  = img->text_start + prev_off;
    if (out_fn_delta) *out_fn_delta = target_off - prev_off;
    return true;
}

static void raw_write_resolved(int fd, const char* label, uint64_t addr, bool is_return = false) {
    if (addr == 0) return;
    uint64_t clean = strip_pac(addr);
    if (is_return && clean >= 4) clean -= 4; // تعليمة الاستدعاء وليس ما بعدها
    const MachOImageInfo* img = lookup_image_lockfree(clean, &clean);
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
        uint64_t sym_delta = 0, fn_addr = 0, fn_delta = 0;
        bool has_sym = resolve_local_macho_symbol_safe(img, clean, sym_buf, sizeof(sym_buf), &sym_delta);
        bool has_fn  = resolve_function_start_safe(img, clean, &fn_addr, &fn_delta);
        if (has_sym && has_fn && sym_delta > fn_delta) has_sym = false; // الرمز لدالة سابقة
        if (has_sym) {
            raw_write_str(fd, " ");
            raw_write_str(fd, sym_buf);
            raw_write_str(fd, "+");
            raw_write_hex(fd, sym_delta);
        } else if (has_fn) {
            raw_write_str(fd, " sub_");
            raw_write_hex(fd, fn_addr - img->text_start);
            raw_write_str(fd, "+");
            raw_write_hex(fd, fn_delta);
        }
        raw_write_str(fd, ")");
    }
    raw_write_str(fd, "\n");
}

// ============================================================================
//  [v26] ARM64 ESR Syndrome + Faulting Instruction + vm_region_64 Forensics
// ============================================================================

static const char* fsc_desc(uint32_t fsc) {
    if (fsc >= 0x04 && fsc <= 0x07) {
        static const char* kTrans[] = {
            "Translation fault L0 (unmapped)",
            "Translation fault L1 (unmapped)",
            "Translation fault L2 (unmapped)",
            "Translation fault L3 (unmapped)"
        };
        return kTrans[fsc - 0x04];
    }
    if (fsc >= 0x0C && fsc <= 0x0F) {
        static const char* kPerm[] = {
            "Permission fault L0 (r/w/x denied)",
            "Permission fault L1 (r/w/x denied)",
            "Permission fault L2 (r/w/x denied)",
            "Permission fault L3 (r/w/x denied)"
        };
        return kPerm[fsc - 0x0C];
    }
    if (fsc == 0x21) return "Alignment fault";
    if (fsc == 0x35) return "TLB conflict abort";
    return "Other MMU/abort status";
}

static void raw_decode_arm64_esr(int fd, uint32_t esr, uint64_t far) {
    uint32_t ec  = (esr >> 26) & 0x3FU;
    uint32_t il  = (esr >> 25) & 0x1U;
    uint32_t iss = esr & 0x1FFFFFFU;

    raw_write_str(fd, "ESR-Decode: EC=");
    raw_write_hex32(fd, ec);
    raw_write_str(fd, " IL=");
    raw_write_str(fd, il ? "32b" : "16b");
    raw_write_str(fd, " ISS=");
    raw_write_hex32(fd, iss);
    raw_write_str(fd, " => ");

    switch (ec) {
        case 0x00:
            raw_write_str(fd, "UNKNOWN/UNCATEGORIZED\n");
            break;
        case 0x0D:
            raw_write_str(fd, "BTI_FAULT (indirect branch landed on non-BTI instruction)\n");
            break;
        case 0x0E:
            raw_write_str(fd, "ILLEGAL_EXECUTION_STATE\n");
            break;
        case 0x1C:
            raw_write_str(fd, "PAC_AUTH_FAIL / FPAC (corrupted return/function pointer or forged PAC)\n");
            break;
        case 0x20:
        case 0x21: {
            uint32_t ifsc = iss & 0x3FU;
            raw_write_str(fd, ec == 0x20 ? "INSN_ABORT_EL0 " : "INSN_ABORT_EL1 ");
            raw_write_str(fd, fsc_desc(ifsc));
            raw_write_str(fd, " IFSC=");
            raw_write_hex32(fd, ifsc);
            raw_write_str(fd, "\n");
            break;
        }
        case 0x24:
        case 0x25: {
            uint32_t dfsc = iss & 0x3FU;
            uint32_t wnr  = (iss >> 6) & 0x1U;
            uint32_t fnv  = (iss >> 10) & 0x1U;
            raw_write_str(fd, ec == 0x24 ? "DATA_ABORT_EL0 " : "DATA_ABORT_EL1 ");
            raw_write_str(fd, wnr ? "[WRITE] " : "[READ] ");
            raw_write_str(fd, fsc_desc(dfsc));
            raw_write_str(fd, " DFSC=");
            raw_write_hex32(fd, dfsc);
            if (fnv) raw_write_str(fd, " (FAR_NOT_VALID)");
            else { raw_write_str(fd, " FAR="); raw_write_hex(fd, far); }
            raw_write_str(fd, "\n");
            break;
        }
        case 0x26:
            raw_write_str(fd, "SP_ALIGNMENT_FAULT (stack pointer misaligned to 16 bytes)\n");
            break;
        case 0x3C: {
            uint16_t imm = (uint16_t)(iss & 0xFFFFU);
            raw_write_str(fd, "BRK_AARCH64 imm=");
            raw_write_hex16(fd, imm);
            if (imm == 0x0001) {
                raw_write_str(fd, " (Swift/Clang runtime trap / assertion / fatalError)");
            } else if (imm >= 0xC470 && imm <= 0xC473) {
                raw_write_str(fd, " (arm64e PAC authentication failure trap)");
            } else if (imm == 0x5512 || imm == 0x5513 || imm == 0x5514) {
                raw_write_str(fd, " (ObjC/ARC/C++ sanitizer/ubsan trap)");
            }
            raw_write_str(fd, "\n");
            break;
        }
        default:
            raw_write_str(fd, "OTHER_EC\n");
            break;
    }
}

static void raw_decode_pc_insn(int fd, uint64_t pc) {
    uint64_t clean_pc = strip_pac(pc);
    if (clean_pc == 0 || (clean_pc & 0x3ULL) != 0) return;
    uint32_t insn = 0;
    if (!safe_read_bytes(clean_pc, &insn, sizeof(insn))) {
        raw_write_str(fd, "PC-Insn: unreadable (unmapped or execute-only?)\n");
        return;
    }
    raw_write_str(fd, "PC-Insn: ");
    raw_write_hex32(fd, insn);
    if ((insn & 0xFFE0001FU) == 0xD4200000U) {
        uint16_t imm = (uint16_t)((insn >> 5) & 0xFFFFU);
        raw_write_str(fd, " (BRK #");
        raw_write_hex16(fd, imm);
        raw_write_str(fd, ")");
    } else if ((insn & 0xFFFF0000U) == 0x00000000U) {
        raw_write_str(fd, " (UDF — deliberate illegal trap)");
    } else if (insn == 0xD65F0FFFU || insn == 0xD65F0BFFU) {
        raw_write_str(fd, " (RETAA/RETAB — PAC return auth)");
    } else if ((insn & 0xFEDFF800U) == 0xD61F0800U) {
        raw_write_str(fd, " (BRAA/BLRAA — PAC indirect branch/call)");
    }
    raw_write_str(fd, "\n");
}

static bool near_stack_limit(uint64_t far) {
    pthread_t self = pthread_self();
    uint64_t top = (uint64_t)(uintptr_t)pthread_get_stackaddr_np(self);
    uint64_t low = top - (uint64_t)pthread_get_stacksize_np(self);
    return far + 65536ULL >= low && far < low + 16384ULL;
}

static void raw_write_verdict(int fd, int sig, int code, uint32_t esr,
                              uint64_t far, uint64_t sp, uint32_t cs_flags) {
    uint32_t ec  = (esr >> 26) & 0x3FU;
    uint32_t iss = esr & 0x1FFFFFFU;
    uint32_t fsc = iss & 0x3FU;
    uint32_t wnr = (iss >> 6) & 0x1U;

    const char* v = "FATAL_CRASH";
    if (ec == 0x1C) {
        v = "PAC_AUTH_FAIL_FPAC (corrupted pointer or invalid PAC signature)";
    } else if (ec == 0x3C) {
        uint16_t imm = (uint16_t)(iss & 0xFFFFU);
        if (imm >= 0xC470 && imm <= 0xC473) v = "PAC_AUTH_FAIL_BRK_TRAP";
        else v = "SOFTWARE_TRAP_BRK (runtime check / assert / fatalError)";
    } else if (ec == 0x26) {
        v = "SP_MISALIGNED_16B";
    } else if (ec == 0x20 || ec == 0x21) {
        if (far == 0) v = "CALL_NULL_FUNCTION_POINTER";
        else if (fsc >= 0x0C && fsc <= 0x0F) v = "EXEC_PERMISSION_FAULT_NX (jumping to non-executable memory)";
        else v = "EXEC_UNMAPPED_ADDRESS (dangling/bad function pointer or unloaded dylib)";
    } else if (ec == 0x24 || ec == 0x25 || sig == SIGSEGV || sig == SIGBUS) {
        if (far < 0x10000ULL) {
            v = wnr ? "NULL_DEREF_WRITE" : "NULL_DEREF_READ";
        } else if (near_stack_limit(far)) {
            v = "LIKELY_STACK_OVERFLOW_GUARD_PAGE";
        } else if (fsc >= 0x0C && fsc <= 0x0F) {
            v = wnr ? "WRITE_TO_READONLY_PAGE (__TEXT/__DATA_CONST/RO)" : "READ_PROTECTED_OR_GUARD_PAGE";
        } else if (code == BUS_ADRALN || fsc == 0x21) {
            v = "MEMORY_ALIGNMENT_FAULT";
        } else {
            v = wnr ? "INVALID_MEMORY_WRITE (UAF / wild pointer / unmapped)"
                    : "INVALID_MEMORY_READ (UAF / wild pointer / unmapped)";
        }
    } else if (sig == SIGABRT) {
        v = "ABORT_ASSERT_OR_UNCAUGHT_EXCEPTION";
    } else if (sig == SIGILL) {
        v = "ILLEGAL_INSTRUCTION_OR_UNSUPPORTED_ISA";
    } else if (sig == SIGSYS) {
        v = "DISALLOWED_OR_INVALID_SYSCALL";
    }

    raw_write_str(fd, "VERDICT=");
    raw_write_str(fd, v);
    raw_write_str(fd, "\n");
    if (cs_flags != 0 && ((cs_flags & CD_CS_VALID) == 0 || (cs_flags & CD_CS_KILLED) != 0)) {
        raw_write_str(fd, "NOTE=CODESIGN_FLAGS_ABNORMAL_AT_BOOT\n");
    }
}

static void raw_write_prot(int fd, vm_prot_t p) {
    raw_write_str(fd, (p & VM_PROT_READ)    ? "r" : "-");
    raw_write_str(fd, (p & VM_PROT_WRITE)   ? "w" : "-");
    raw_write_str(fd, (p & VM_PROT_EXECUTE) ? "x" : "-");
}

static const char* vm_tag_name(unsigned int tag) {
    switch (tag) {
        case VM_MEMORY_MALLOC:       return "MALLOC";
        case VM_MEMORY_MALLOC_SMALL: return "MALLOC_SMALL";
        case VM_MEMORY_MALLOC_LARGE: return "MALLOC_LARGE";
        case VM_MEMORY_MALLOC_TINY:  return "MALLOC_TINY";
        case VM_MEMORY_MALLOC_NANO:  return "MALLOC_NANO";
        case VM_MEMORY_STACK:        return "STACK";
        case VM_MEMORY_GUARD:        return "GUARD";
        case VM_MEMORY_DYLIB:        return "DYLIB";
        case VM_MEMORY_MACH_MSG:     return "MACH_MSG";
        case VM_MEMORY_IOKIT:        return "IOKIT";
        case VM_MEMORY_COREGRAPHICS: return "COREGRAPHICS";
        case VM_MEMORY_APPLICATION_SPECIFIC_1: return "APP_SPECIFIC";
        default:                     return "OTHER";
    }
}

// Stage B (best-effort after Stage A fsync): inspects virtual memory protection & tag
static void raw_inspect_vm_region_best_effort(int fd, const char* label, uint64_t target) {
    uint64_t clean = strip_pac(target);
    if (clean == 0) return;

    vm_address_t raddr = (vm_address_t)clean;
    vm_size_t rsize = 0;
    vm_region_basic_info_data_64_t binfo = {};
    mach_msg_type_number_t bcnt = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t obj = MACH_PORT_NULL;

    kern_return_t kr = vm_region_64(
        mach_task_self(), &raddr, &rsize,
        VM_REGION_BASIC_INFO_64, (vm_region_info_t)&binfo, &bcnt, &obj);
    if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);

    raw_write_str(fd, "  VM[");
    raw_write_str(fd, label);
    raw_write_str(fd, "]: ");
    if (kr != KERN_SUCCESS) {
        raw_write_str(fd, "no mapped region at/after ");
        raw_write_hex(fd, clean);
        raw_write_str(fd, "\n");
        return;
    }

    if (clean < (uint64_t)raddr) {
        raw_write_str(fd, "UNMAPPED (gap=");
        raw_write_hex(fd, (uint64_t)raddr - clean);
        raw_write_str(fd, " before next ");
        raw_write_hex(fd, (uint64_t)raddr);
        raw_write_str(fd, " ");
        raw_write_prot(fd, binfo.protection);
        raw_write_str(fd, ")\n");
        return;
    }

    vm_address_t eaddr = raddr;
    vm_size_t esize = 0;
    vm_region_extended_info_data_t einfo = {};
    mach_msg_type_number_t ecnt = VM_REGION_EXTENDED_INFO_COUNT;
    obj = MACH_PORT_NULL;
    kern_return_t ekr = vm_region_64(
        mach_task_self(), &eaddr, &esize,
        VM_REGION_EXTENDED_INFO, (vm_region_info_t)&einfo, &ecnt, &obj);
    if (obj != MACH_PORT_NULL) mach_port_deallocate(mach_task_self(), obj);

    raw_write_hex(fd, (uint64_t)raddr);
    raw_write_str(fd, "..");
    raw_write_hex(fd, (uint64_t)(raddr + rsize));
    raw_write_str(fd, " prot=");
    raw_write_prot(fd, binfo.protection);
    raw_write_str(fd, "/");
    raw_write_prot(fd, binfo.max_protection);
    if (ekr == KERN_SUCCESS) {
        raw_write_str(fd, " tag=");
        raw_write_str(fd, vm_tag_name(einfo.user_tag));
        raw_write_str(fd, "(");
        raw_write_dec(fd, (int64_t)einfo.user_tag);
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
        uint32_t g1 = img.guard.load(std::memory_order_acquire);
        if ((g1 & 1U) != 0U || g1 == 0U) continue;
        std::atomic_thread_fence(std::memory_order_acquire);
        if (g1 != img.guard.load(std::memory_order_relaxed)) continue;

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
    raw_write_str(fd, "StackWalk (Async-Safe FP + SYMTAB/FUNC_STARTS):\n");
    raw_write_resolved(fd, "PC", pc);
    raw_write_resolved(fd, "LR", lr, true);

    uint64_t cur = fp;
    for (int depth = 0; depth < 20 && cur != 0; ++depth) {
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
            raw_write_resolved(fd, lbl, saved_lr, true);
        }

        if (next_fp <= cur || (next_fp - cur) > (512ULL * 1024ULL)) break;
        cur = next_fp;
    }
}

static void raw_dump_stack_hex(int fd, uint64_t sp) {
    if (sp == 0 || (sp & 0x7ULL) != 0) return;
    raw_write_str(fd, "StackQwords (SP+0..0x38):\n");
    for (int i = 0; i < 8; ++i) {
        uint64_t v = 0;
        if (!safe_read_u64(sp + (uint64_t)i * 8ULL, &v)) break;
        raw_write_str(fd, "  [SP+");
        raw_write_dec(fd, i * 8);
        raw_write_str(fd, "]=");
        raw_write_hex(fd, v);
        raw_write_str(fd, "\n");
    }
}

// ============================================================================
//  Layer 2 Handlers (Two-Stage Signal Capture + ObjC + C++)
// ============================================================================

// بصمة ثابتة بين التشغيلات لتجميع الانهيارات المتشابهة
static void raw_write_signature(int fd, int sig, uint64_t pc, uint64_t lr) {
    uint64_t h = 14695981039346656037ULL;
    auto mix = [&h](uint64_t x) { h ^= x; h *= 1099511628211ULL; };
    mix((uint64_t)sig);
    for (uint64_t addr : { strip_pac(pc), strip_pac(lr) }) {
        uint64_t clean = addr;
        const MachOImageInfo* img = lookup_image_lockfree(addr, &clean);
        mix(img ? clean - img->text_start : clean);
    }
    raw_write_str(fd, "SIGNATURE=");
    raw_write_hex(fd, h);
    raw_write_str(fd, "\n");
}

static void cd_signal_handler(int sig, siginfo_t* info, void* uap) {
    const uintptr_t self = (uintptr_t)pthread_self();
    if (!g_l2_crash_captured.exchange(true, std::memory_order_acq_rel) &&
        g_paths_ready.load(std::memory_order_acquire)) {
        g_crash_owner.store(self, std::memory_order_release);
        int fd = open(g_path_l2_crash, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            char phase[kPhaseLen];
            char bstep[64];
            read_phase_lockfree(phase, sizeof(phase));
            read_boot_step_lockfree(bstep, sizeof(bstep));

            int code = info ? info->si_code : 0;
            uint64_t fault_addr = info ? (uint64_t)(uintptr_t)info->si_addr : 0;
            uint64_t pc = 0, lr = 0, sp = 0, fp = 0, far = fault_addr;
            uint32_t esr = 0;
            uint64_t tid = 0;
            pthread_threadid_np(nullptr, &tid);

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
                    far = uc->uc_mcontext->__es.__far ? uc->uc_mcontext->__es.__far : fault_addr;
                    esr = uc->uc_mcontext->__es.__esr;
                }
            }
#endif
            // --- Stage A: strictly async-signal-safe ---
            raw_write_str(fd, "[L2-SIGNAL-V26] ");
            raw_write_str(fd, sig_name(sig));
            raw_write_str(fd, " (");
            raw_write_dec(fd, sig);
            raw_write_str(fd, ") | ");
            raw_write_str(fd, sig_reason(sig, code));
            raw_write_str(fd, "\n");

            raw_write_verdict(fd, sig, code, esr, far, sp, g_boot_cs_flags.load(std::memory_order_relaxed));

            raw_write_signature(fd, sig, pc, lr);
            raw_write_str(fd, "phase=");
            raw_write_str(fd, phase);
            raw_write_str(fd, " | boot_step=");
            raw_write_str(fd, bstep);
            raw_write_str(fd, " | tid=");
            raw_write_hex(fd, tid);
            raw_write_str(fd, " | si_addr=");
            raw_write_hex(fd, fault_addr);
            raw_write_str(fd, "\n");

            if (esr != 0) raw_decode_arm64_esr(fd, esr, far);
            if (pc != 0)  raw_decode_pc_insn(fd, pc);

            raw_write_str(fd, "SDK: total=");
            raw_write_dec(fd, (int64_t)g_sdk_total.load(std::memory_order_relaxed));
            raw_write_str(fd, " last_id=");
            raw_write_dec(fd, (int64_t)g_last_sdk_id.load(std::memory_order_relaxed));
            raw_write_str(fd, " last_ret=");
            raw_write_hex(fd, g_last_sdk_ret.load(std::memory_order_relaxed));
            raw_write_str(fd, " rej=");
            raw_write_dec(fd, (int64_t)g_rejection_count.load(std::memory_order_relaxed));
            raw_write_str(fd, "\n");

#if defined(__arm64__) || defined(__aarch64__)
            if (uap && ((ucontext_t*)uap)->uc_mcontext) {
                const auto& ss = ((ucontext_t*)uap)->uc_mcontext->__ss;
                raw_write_str(fd, "Regs: PC=");  raw_write_hex(fd, pc);
                raw_write_str(fd, " LR=");       raw_write_hex(fd, lr);
                raw_write_str(fd, " SP=");       raw_write_hex(fd, sp);
                raw_write_str(fd, " FP=");       raw_write_hex(fd, fp);
                raw_write_str(fd, "\n      FAR="); raw_write_hex(fd, far);
                raw_write_str(fd, " ESR=");      raw_write_hex32(fd, esr);
                raw_write_str(fd, " X0=");       raw_write_hex(fd, ss.__x[0]);
                raw_write_str(fd, " X1=");       raw_write_hex(fd, ss.__x[1]);
                raw_write_str(fd, "\n      X2="); raw_write_hex(fd, ss.__x[2]);
                raw_write_str(fd, " X3=");       raw_write_hex(fd, ss.__x[3]);
                raw_write_str(fd, " X4=");       raw_write_hex(fd, ss.__x[4]);
                raw_write_str(fd, " X5=");       raw_write_hex(fd, ss.__x[5]);
                raw_write_str(fd, "\n      X16="); raw_write_hex(fd, ss.__x[16]);
                raw_write_str(fd, " X17=");      raw_write_hex(fd, ss.__x[17]);
                raw_write_str(fd, "\n");
                for (int r = 6; r <= 28; ++r) {
                    if (r == 16 || r == 17) continue;
                    raw_write_str(fd, "      X"); raw_write_dec(fd, r);
                    raw_write_str(fd, "=");       raw_write_hex(fd, ss.__x[r]);
                    raw_write_str(fd, "\n");
                }
            }
#endif
            fsync(fd); // Guarantee core crash facts hit disk BEFORE deeper probes

            raw_walk_arm64_fp(fd, pc, lr, fp, sp);
            raw_dump_latest_macho_images(fd, 8);
            raw_dump_recent_sdk_calls(fd, 12);
            fsync(fd);

            // --- Stage B: best-effort deep forensics (after Stage A is committed) ---
            raw_write_str(fd, "Forensics-StageB:\n");
            raw_inspect_vm_region_best_effort(fd, "FAR", far);
            raw_inspect_vm_region_best_effort(fd, "PC", pc);
            uint32_t cs_now = query_cs_status_flags();
            if (cs_now != 0) {
                raw_write_str(fd, "  CS_NOW=");
                raw_write_cs_flags(fd, cs_now);
                raw_write_str(fd, "\n");
            }
            raw_dump_stack_hex(fd, sp);
            raw_dump_breadcrumbs(fd);
            fsync(fd);
            close(fd);
        }
        g_crash_written.store(true, std::memory_order_release);
    } else {
        // خيط آخر يكتب التقرير: انتظره حتى لا يُقتل التطبيق في منتصف الكتابة
        const uintptr_t owner = g_crash_owner.load(std::memory_order_acquire);
        if (owner != 0 && owner != self) {
            struct timespec step = { 0, 20 * 1000 * 1000 };
            for (int i = 0; i < 100 && !g_crash_written.load(std::memory_order_acquire); ++i) {
                nanosleep(&step, nullptr);
            }
        }
    }

    struct sigaction prev = {};
    prev.sa_handler = SIG_DFL;
    for (size_t i = 0; i < kCrashSignalCount; ++i) {
        if (kCrashSignals[i] == sig && g_sig_installed[i]) prev = g_prev_sigactions[i];
    }
    if (!(prev.sa_flags & SA_SIGINFO) && prev.sa_handler == SIG_IGN) prev.sa_handler = SIG_DFL;
    sigaction(sig, &prev, nullptr);

    // خطأ العتاد يتكرر عند الرجوع فيصل للنظام بحالته الأصلية
    const bool hw_fault = info && info->si_code > 0 && info->si_code < 0x10000 &&
        (sig == SIGSEGV || sig == SIGBUS || sig == SIGILL || sig == SIGFPE || sig == SIGTRAP);
    if (!hw_fault) raise(sig);
}

static void cd_write_objc_report(NSException* exception) {
    if (!g_l2_crash_captured.exchange(true, std::memory_order_acq_rel) &&
        g_paths_ready.load(std::memory_order_acquire)) {
        int fd = open(g_path_l2_crash, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            char phase[kPhaseLen];
            read_phase_lockfree(phase, sizeof(phase));

            raw_write_str(fd, "[L2-OBJC-EXC-V26]\nVERDICT=UNCAUGHT_OBJC_EXCEPTION\nname=");
            raw_write_str(fd, exception.name ? exception.name.UTF8String : "(null)");
            raw_write_str(fd, "\nreason=");
            raw_write_str(fd, exception.reason ? exception.reason.UTF8String : "(null)");
            raw_write_str(fd, "\nphase=");
            raw_write_str(fd, phase);
            raw_write_str(fd, "\n");

            if (exception.userInfo.count > 0) {
                id under = exception.userInfo[NSUnderlyingErrorKey];
                if ([under isKindOfClass:[NSError class]]) {
                    NSError* ue = (NSError*)under;
                    raw_write_str(fd, "underlying_err=");
                    raw_write_str(fd, ue.domain.UTF8String);
                    raw_write_str(fd, ":");
                    raw_write_dec(fd, (int64_t)ue.code);
                    raw_write_str(fd, " ");
                    raw_write_str(fd, ue.localizedDescription.UTF8String);
                    raw_write_str(fd, "\n");
                }
            }

            raw_write_str(fd, "CallStack (resolved):\n");
            NSArray<NSNumber*>* addrs = exception.callStackReturnAddresses;
            NSUInteger addr_lim = MIN(addrs.count, (NSUInteger)16);
            for (NSUInteger i = 0; i < addr_lim; ++i) {
                char lbl[8];
                std::snprintf(lbl, sizeof(lbl), "#%lu", (unsigned long)i);
                raw_write_resolved(fd, lbl, addrs[i].unsignedLongLongValue, true);
            }

            raw_write_str(fd, "CallStack (symbols):\n");
            NSArray<NSString*>* syms = exception.callStackSymbols;
            NSUInteger limit = MIN(syms.count, (NSUInteger)12);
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
}

static void cd_ns_exception_handler(NSException* exception) {
    cd_write_objc_report(exception);
    if (g_prev_ns_handler && g_prev_ns_handler != cd_ns_exception_handler) {
        g_prev_ns_handler(exception);
    }
}

static void cd_cpp_terminate_handler(void) {
#if defined(__cpp_exceptions)
    if (auto eptr = std::current_exception()) {
        try { std::rethrow_exception(eptr); }
        catch (NSException* e) { cd_write_objc_report(e); } // يحفظ name و reason
        catch (...) {}
    }
#endif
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

            raw_write_str(fd, "[L2-CPP-TERM-V26]\nVERDICT=UNCAUGHT_CPP_EXCEPTION_OR_TERMINATE\nwhat=");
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
//  POSIX I/O for L1 / L3 / L4 (MetricKit)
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
    std::snprintf(g_path_l4_metrickit, sizeof(g_path_l4_metrickit), "%s/anohook_l4_metrickit.log", base);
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

    double mem_mb = 0.0, peak_mb = 0.0;
    query_memory_footprint(&mem_mb, &peak_mb);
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

    char hdr[768];
    int n = std::snprintf(
        hdr, sizeof(hdr),
        "STATE=%s PHASE=%s BOOT_STEP=%s UPTIME=%.1fs PID=%d CS_FLAGS=0x%x\n"
        "MEM=%.1fMB PEAK=%.1fMB AVAIL=%.1fMB MEM_WARN=%u MAIN_HANG_MS=%llu CUR_STALL_MS=%llu CS_STUCK=%u CS_EXC=%u REJ=%u\n"
        "SDK_TOTAL=%llu LAST_SDK_ID=%u LAST_SDK_RET=0x%llx LOADED_IMGS=%zu(%u) LAST_CUSTOM_DYLIB=%s\n",
        state_name(g_session_state.load(std::memory_order_acquire)),
        phase, bstep, uptime_s, (int)getpid(),
        (unsigned)g_boot_cs_flags.load(std::memory_order_relaxed),
        mem_mb, peak_mb, avail_mb,
        (unsigned)g_mem_warnings.load(std::memory_order_acquire),
        (unsigned long long)g_main_max_hang_ms.load(std::memory_order_acquire),
        (unsigned long long)g_main_cur_stall_ms.load(std::memory_order_acquire),
        (unsigned)g_cs_stuck_count.load(std::memory_order_acquire),
        (unsigned)g_cs_exc_count.load(std::memory_order_acquire),
        (unsigned)g_rejection_count.load(std::memory_order_acquire),
        (unsigned long long)g_sdk_total.load(std::memory_order_acquire),
        (unsigned)g_last_sdk_id.load(std::memory_order_acquire),
        (unsigned long long)g_last_sdk_ret.load(std::memory_order_acquire),
        std::min(g_live_img_count.load(std::memory_order_acquire), kMaxTrackedImages),
        (unsigned)g_live_custom_count.load(std::memory_order_acquire),
        last_dylib
    );
    if (n > 0) raw_write_all(fd, hdr, (size_t)std::min(n, (int)sizeof(hdr) - 1));
    raw_dump_recent_sdk_calls(fd, 8);
    raw_dump_breadcrumbs(fd);
    close(fd);
    rename(g_path_l1_tmp, g_path_l1_session);
}

// ============================================================================
//  sbxk Reader (FNV-1a Dedup) & CrashSight Probes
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
//  L3 Staging + L4 MetricKit Consolidation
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
    bool has_l2 = posix_read_file(g_path_l2_crash, l2_text, 20480);
    unlink(g_path_l2_crash);

    std::string l4_text;
    bool has_l4 = posix_read_file(g_path_l4_metrickit, l4_text, 3072);
    unlink(g_path_l4_metrickit);

    std::string l1_text;
    bool has_l1 = posix_read_file(g_path_l1_session, l1_text, 10240);
    unlink(g_path_l1_session);

    if (has_sbxk || has_l2 || has_l4) {
        combined = "[CRASH-DIAG-V26 — ROOT-CAUSE REPORT]\n";
        if (has_l4) {
            combined.append("[L4-METRICKIT-OS-VERDICT]\n");
            combined.append(l4_text);
            if (combined.back() != '\n') combined.push_back('\n');
        }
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

        uint64_t mem_warn = extract_field_u64(l1_text, "MEM_WARN=", 0);
        uint64_t hang_ms  = extract_field_u64(l1_text, "CUR_STALL_MS=", 0);
        uint64_t cs_stuck = extract_field_u64(l1_text, "CS_STUCK=", 0);
        double   avail_mb = extract_field_double(l1_text, "AVAIL=", -1.0);

        if (!was_clean && !was_bg) {
            const char* verdict = "Uncatchable Foreground Kill (SIGKILL / OS_REASON_* / EXC_GUARD / _exit)";
            if (mem_warn > 0 || (avail_mb >= 0.0 && avail_mb < 35.0)) {
                verdict = "Likely OS_REASON_JETSAM (SIGKILL — low headroom / memory warning)";
            } else if (hang_ms >= 3000 || cs_stuck > 0) {
                verdict = "Likely OS_REASON_WATCHDOG (0x8badf00d — main thread stalled)";
            } else if (was_boot) {
                verdict = "Early Boot Kill without BSD signal (OS_REASON_CODESIGNING / DYLD / EXC_GUARD / _exit)";
            }
            combined = std::string("[CRASH-DIAG-V26 — RECOVERY] VERDICT=") + verdict + "\n" + l1_text;
        }
    }

    if (!combined.empty()) {
        if (combined.size() > kMaxReportBytes - 32) {
            combined.resize(kMaxReportBytes - 32);
            combined.append("\n...[truncated]");
        }
        posix_write_file(g_path_l3_pending, combined);
        std::lock_guard<std::mutex> lk(g_l3_mtx);
        g_l3_pending_delivery    = combined;
        g_l3_retained_report     = std::move(combined);
        g_l3_sbxk_hash_to_commit = sbxk_hash;
    }
}

static void announce_newly_loaded_custom_images(void) {
    if (!g_hud_ready.load(std::memory_order_acquire)) return;
    uint64_t cur  = g_recent_img_write_idx.load(std::memory_order_acquire);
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
               "[DYLD-LIVE] #%u LOADED %s (%s) base=0x%llx slide=0x%llx size=%lluKB fstarts=%uB uuid=%.8s%s",
               img.load_order, img.name, macho_filetype_str(img.filetype),
               (unsigned long long)img.text_start,
               (unsigned long long)img.slide,
               (unsigned long long)((img.text_end - img.text_start) / 1024ULL),
               (unsigned)img.func_starts_size,
               uuid_str,
               img.encrypted ? " [CRYPT]" : "");
    }
}

static void start_lifecycle_and_watchdog_monitors(void) {
    if (g_observers_installed.exchange(true, std::memory_order_acq_rel)) return;

    dispatch_async(dispatch_get_main_queue(), ^{
        CrashDiag_EnsureThreadAltStack();
        g_main_last_pong_ms.store(mono_now_ms(), std::memory_order_release);

#if CD_HAS_METRICKIT
        if (@available(iOS 14.0, *)) {
            [[CDMetricKitBridge shared] start];
        }
#endif
        NSNotificationCenter* nc = NSNotificationCenter.defaultCenter;
        [nc addObserverForName:UIApplicationDidFinishLaunchingNotification
                        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* n) {
            (void)n; enrich_dyld_image_paths_safe(); flush_l1_session_file(true);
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
            double cur = 0, pk = 0;
            query_memory_footprint(&cur, &pk);
            HUDLog(HUD_LEVEL_WRN, "[L1-MEM] MemoryWarning! used=%.1fMB peak=%.1fMB avail=%.1fMB",
                   cur, pk, available_jetsam_mb());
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
                    g_main_cur_stall_ms.store(stall, std::memory_order_release);
                    uint64_t prev_max = g_main_max_hang_ms.load(std::memory_order_relaxed);
                    while (stall > prev_max &&
                           !g_main_max_hang_ms.compare_exchange_weak(prev_max, stall, std::memory_order_relaxed)) {}
                    if (stall >= 1500ULL) flush_l1_session_file(true);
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
    add(EXC_MASK_GUARD,           "GUARD");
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
//  [v26] Layer 4: Apple MetricKit Bridge (OS-Confirmed Crash/Exit Forensics)
// ============================================================================

#if CD_HAS_METRICKIT
@implementation CDMetricKitBridge {
    BOOL _started;
}

+ (instancetype)shared {
    static CDMetricKitBridge* inst = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ inst = [CDMetricKitBridge new]; });
    return inst;
}

- (void)start {
    if (_started) return;
    _started = YES;
    if (@available(iOS 14.0, *)) {
        MXMetricManager* mgr = [MXMetricManager sharedManager];
        [mgr addSubscriber:self];
        NSArray<MXDiagnosticPayload*>* past = mgr.pastDiagnosticPayloads;
        if (past.count > 0) [self processPayloads:past source:@"PAST"];
    }
}

- (void)didReceiveDiagnosticPayloads:(NSArray<MXDiagnosticPayload *> *)payloads
    API_AVAILABLE(ios(14.0)) {
    [self processPayloads:payloads source:@"LIVE"];
}

- (void)processPayloads:(NSArray<MXDiagnosticPayload *> *)payloads source:(NSString*)src
    API_AVAILABLE(ios(14.0)) {
    NSMutableString* summary = [NSMutableString string];
    for (MXDiagnosticPayload* p in payloads) {
        for (MXCrashDiagnostic* c in p.crashDiagnostics) {
            uint64_t exc_code = c.exceptionCode ? c.exceptionCode.unsignedLongLongValue : 0;
            const char* known = decode_termination_code_cstr(exc_code);
            [summary appendFormat:
                @"[MX-CRASH:%@] term=%@ | excType=%@ excCode=0x%llx(%s) sig=%@ | vm=%@\n",
                src,
                c.terminationReason ?: @"n/a",
                c.exceptionType ?: @"n/a",
                (unsigned long long)exc_code,
                known ?: "raw",
                c.signal ?: @"n/a",
                c.virtualMemoryRegionInfo ?: @"n/a"];
        }
        if (p.hangDiagnostics.count > 0) {
            [summary appendFormat:@"[MX-HANG:%@] count=%lu\n",
                src, (unsigned long)p.hangDiagnostics.count];
        }
        if (p.cpuExceptionDiagnostics.count > 0) {
            [summary appendFormat:@"[MX-CPU-EXC:%@] count=%lu\n",
                src, (unsigned long)p.cpuExceptionDiagnostics.count];
        }
        if (p.diskWriteExceptionDiagnostics.count > 0) {
            [summary appendFormat:@"[MX-DISK-EXC:%@] count=%lu\n",
                src, (unsigned long)p.diskWriteExceptionDiagnostics.count];
        }
        if (@available(iOS 16.0, *)) {
            if (p.appLaunchDiagnostics.count > 0) {
                [summary appendFormat:@"[MX-LAUNCH-SLOW:%@] count=%lu\n",
                    src, (unsigned long)p.appLaunchDiagnostics.count];
            }
        }
        // Save full JSONRepresentation slice for deep offline symbolication
        NSData* jdata = [p JSONRepresentation];
        if (jdata.length > 0 && g_paths_ready.load(std::memory_order_acquire)) {
            std::string json_path = std::string(g_base_dir) + "/anohook_l4_metrickit_last.json";
            posix_write_file(json_path.c_str(),
                             std::string((const char*)jdata.bytes,
                                         std::min((size_t)jdata.length, (size_t)65536)));
        }
    }

    if (summary.length == 0) return;
    std::string s = summary.UTF8String ?: "";
    if (g_hud_ready.load(std::memory_order_acquire)) {
        HUDLog(HUD_LEVEL_ERR, "%s", s.c_str());
    } else if (g_paths_ready.load(std::memory_order_acquire)) {
        posix_write_file(g_path_l4_metrickit, s);
    }
}
@end
#endif

// ============================================================================
//  Public C / ObjC++ API
// ============================================================================

void CrashDiag_Bootstrap(void) {
    if (g_bootstrapped.exchange(true, std::memory_order_acq_rel)) return;

    clock_gettime(CLOCK_MONOTONIC, &g_start_mono);
    g_main_last_pong_ms.store(mono_now_ms(), std::memory_order_release);
    g_boot_cs_flags.store(query_cs_status_flags(), std::memory_order_release);

    init_paths_posix_early();
    stage_previous_session_l3();

    CrashDiag_EnsureThreadAltStack();
    register_dyld_live_trackers();
    CrashDiag_InstallFallbackHandlers(false);

    g_session_state.store(kStateBooting, std::memory_order_release);
    flush_l1_session_file(true);

    start_lifecycle_and_watchdog_monitors();
}

static pthread_key_t  g_altstack_key;
static pthread_once_t g_altstack_once = PTHREAD_ONCE_INIT;

static void altstack_free(void* mem) {
    stack_t off = {};
    off.ss_flags = SS_DISABLE;
    off.ss_size  = kAltStackBytes;
    sigaltstack(&off, nullptr);
    munmap(mem, kAltStackBytes);
}

static void altstack_make_key(void) { pthread_key_create(&g_altstack_key, altstack_free); }

void CrashDiag_EnsureThreadAltStack(void) {
    if (tl_altstack_done) return;
    tl_altstack_done = true;

    stack_t cur = {};
    if (sigaltstack(nullptr, &cur) == 0 && !(cur.ss_flags & SS_DISABLE)) return; // لا نستبدل مكدساً موجوداً

    void* mem = mmap(nullptr, kAltStackBytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    if (mem == MAP_FAILED) return;
    stack_t ss = {};
    ss.ss_sp   = (char*)mem;
    ss.ss_size = kAltStackBytes;
    if (sigaltstack(&ss, nullptr) != 0) { munmap(mem, kAltStackBytes); return; }
    pthread_once(&g_altstack_once, altstack_make_key);
    pthread_setspecific(g_altstack_key, mem);
}

void CrashDiag_SetPhase(const char* phase) {
    if (!phase || phase[0] == '\0') return;
    {
        std::lock_guard<std::mutex> lk(g_phase_write_mtx);
        uint32_t g = g_phase_guard.load(std::memory_order_relaxed);
        g_phase_guard.store(g + 1U, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_release);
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
        std::atomic_thread_fence(std::memory_order_release);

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
    double cur = 0, pk = 0;
    query_memory_footprint(&cur, &pk);
    HUDLog(HUD_LEVEL_INF,
           "[SNAPSHOT:%s] mem=%.1fMB peak=%.1fMB avail=%.1fMB hang=%llums imgs=%zu(custom=%u) sdk=%llu rej=%u",
           reason ? reason : "manual", cur, pk, available_jetsam_mb(),
           (unsigned long long)g_main_max_hang_ms.load(std::memory_order_acquire),
           std::min(g_live_img_count.load(std::memory_order_acquire), kMaxTrackedImages),
           (unsigned)g_live_custom_count.load(std::memory_order_acquire),
           (unsigned long long)g_sdk_total.load(std::memory_order_acquire),
           (unsigned)g_rejection_count.load(std::memory_order_acquire));
}

// [v26] New: Explicit OS/Server/Entitlement/SDK Rejection Diagnostics
const char* CrashDiag_DecodeTerminationCode(uint64_t code) {
    const char* s = decode_termination_code_cstr(code);
    return s ? s : "UNKNOWN_TERMINATION_CODE";
}

void CrashDiag_DecodeExcGuard(uint64_t code, uint64_t subcode) {
    uint64_t type   = CD_EXC_GUARD_TYPE(code);
    uint64_t flavor = CD_EXC_GUARD_FLAVOR(code);
    uint32_t target = CD_EXC_GUARD_TARGET(code);
    HUDLog(HUD_LEVEL_ERR,
           "[EXC-GUARD] type=%s(0x%llx) flavor=0x%llx target=0x%x(%u) guard_id=0x%llx",
           guard_type_str(type), (unsigned long long)type,
           (unsigned long long)flavor, target, target, (unsigned long long)subcode);
}

void CrashDiag_DecodeOSReason(uint32_t ns, uint64_t code, const char* desc) {
    const char* known = decode_termination_code_cstr(code);
    HUDLog(HUD_LEVEL_ERR,
           "[OS-REASON] ns=%s(%u) code=0x%llx(%s) desc=%s",
           os_reason_namespace_str(ns), ns,
           (unsigned long long)code, known ?: "raw",
           desc ? desc : "");
}

void CrashDiag_InspectCodeSigning(const char* stage) {
#if CD_ENABLE_CSOPS
    uint32_t flags = query_cs_status_flags();
    char team[65] = {};
    char ident[160] = {};
    uint8_t cdhash[20] = {};
    uint32_t val_cat = 0;

    bool has_team = (csops(getpid(), CD_CS_OPS_TEAMID, team, sizeof(team) - 1) == 0 && team[0]);
    bool has_id   = (csops(getpid(), CD_CS_OPS_IDENTITY, ident, sizeof(ident) - 1) == 0 && ident[0]);
    bool has_hash = (csops(getpid(), CD_CS_OPS_CDHASH, cdhash, sizeof(cdhash)) == 0);
    bool has_cat  = (csops(getpid(), CD_CS_OPS_VALIDATION_CAT, &val_cat, sizeof(val_cat)) == 0);

    std::string fstr = format_cs_flags_str(flags);
    char hbuf[41] = "n/a";
    if (has_hash) {
        for (int i = 0; i < 20; ++i) std::snprintf(hbuf + i * 2, 3, "%02x", cdhash[i]);
    }

    int lvl = (flags == 0 || (flags & CD_CS_VALID) == 0 || (flags & CD_CS_KILLED) != 0)
        ? HUD_LEVEL_ERR : HUD_LEVEL_INF;
    HUDLog(lvl,
           "[CSOPS:%s] flags=0x%x(%s) team=%s id=%s cat=%u cdhash=%.16s",
           stage ? stage : "inspect",
           flags, fstr.c_str(),
           has_team ? team : "n/a",
           has_id ? ident : "n/a",
           has_cat ? val_cat : 0U,
           hbuf);
#else
    HUDLog(HUD_LEVEL_DBG, "[CSOPS:%s] disabled at compile time (CD_ENABLE_CSOPS=0)",
           stage ? stage : "inspect");
#endif
}

void CrashDiag_ReportRejection(const char* subsystem, int64_t code, const char* detail) {
    uint32_t n = g_rejection_count.fetch_add(1, std::memory_order_acq_rel) + 1;
    char msg[192];
    std::snprintf(msg, sizeof(msg), "REJ[%s] code=%lld(0x%llx) %.110s",
                  subsystem ? subsystem : "SYS",
                  (long long)code, (unsigned long long)code,
                  detail ? detail : "");
    HUDLog(HUD_LEVEL_ERR, "[REJECT #%u] %s", n, msg);
    CrashDiag_RecordBreadcrumb(n, "ERR", "REJ", msg);
    flush_l1_session_file(true);
}

static void log_nserror_recursive(const char* ctx, NSError* err, int depth) {
    if (!err || depth > 6) return;
    NSString* fail = err.localizedFailureReason ?: @"";
    NSString* rec  = err.localizedRecoverySuggestion ?: @"";
    char detail[256];
    std::snprintf(detail, sizeof(detail),
                  "%s[d=%d] domain=%s code=%ld desc=%s fail=%s rec=%s",
                  ctx ?: "ERR", depth,
                  err.domain.UTF8String ?: "?",
                  (long)err.code,
                  err.localizedDescription.UTF8String ?: "",
                  fail.UTF8String ?: "",
                  rec.UTF8String ?: "");
    CrashDiag_ReportRejection(err.domain.UTF8String ?: "NSError", (int64_t)err.code, detail);

    NSError* under = err.userInfo[NSUnderlyingErrorKey];
    if ([under isKindOfClass:[NSError class]]) {
        log_nserror_recursive(ctx, under, depth + 1);
    }
    if (@available(iOS 14.5, *)) {
        NSArray<NSError*>* multi = err.userInfo[NSMultipleUnderlyingErrorsKey];
        if ([multi isKindOfClass:[NSArray class]]) {
            for (NSError* sub in multi) {
                if ([sub isKindOfClass:[NSError class]]) log_nserror_recursive(ctx, sub, depth + 1);
            }
        }
    }
}

void CrashDiag_ReportNSError(const char* context, NSError* error) {
    log_nserror_recursive(context, error, 0);
}

void CrashDiag_InstallFallbackHandlers(bool chain_existing) {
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
        EXC_MASK_BREAKPOINT | EXC_MASK_CRASH | EXC_MASK_GUARD;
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
                       has_codes ? "|CODES" : "", flavs[i]);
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
        if (fn_addr == (uint64_t)(uintptr_t)SIG_DFL) sig_summary.append("DFL");
        else if (fn_addr == (uint64_t)(uintptr_t)SIG_IGN) sig_summary.append("IGN");
        else if (fn_addr == (uint64_t)(uintptr_t)cd_signal_handler) sig_summary.append("CD_L2");
        else {
            uint64_t clean = fn_addr;
            const MachOImageInfo* img = lookup_image_lockfree(fn_addr, &clean);
            char buf[96];
            if (img) std::snprintf(buf, sizeof(buf), "%s+0x%llx", img->name, (unsigned long long)(clean - img->text_start));
            else std::snprintf(buf, sizeof(buf), "0x%llx", (unsigned long long)clean);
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
               st, img ? img->name : "unknown",
               img ? (unsigned long long)(clean - img->text_start) : (unsigned long long)clean);
    }

    bool cs_avail = false;
    int64_t cs_tid = -1;
    bool cs_last = query_crashsight_last_crash(&cs_avail, &cs_tid);
    if (cs_avail && cs_last && !g_cs_last_crash_reported.exchange(true, std::memory_order_acq_rel)) {
        HUDLog(HUD_LEVEL_ERR,
               "[CRASH-DIAG][CrashSight] IsLastSessionCrash=TRUE | CrashThreadId=%lld (0x%llx)",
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
    int64_t tid = -1;
    if (auto fn_tid = g_probe_get_crash_tid.load(std::memory_order_acquire)) tid = fn_tid();
    HUDLog(HUD_LEVEL_ERR, "[CS:EXC][%s][tid=%lld] %.600s",
           tag ?: "ReportExceptionJson", (long long)tid, json_payload ?: "(null)");
    flush_l1_session_file(true);
}

void CrashDiag_OnReportStuck(const char* detail) {
    g_cs_stuck_count.fetch_add(1, std::memory_order_acq_rel);
    double cur = 0, pk = 0;
    query_memory_footprint(&cur, &pk);
    HUDLog(HUD_LEVEL_WRN, "[CS:STUCK] %.300s (used=%.1fMB peak=%.1fMB avail=%.1fMB)",
           detail ?: "main thread hang detected", cur, pk, available_jetsam_mb());
    flush_l1_session_file(true);
}

void CrashDiag_OnReportLogInfo(const char* msg) {
    if (!msg || msg[0] == '\0') return;
    HUDLog(HUD_LEVEL_DBG, "[CS:LOG] %.240s", msg);
}

void CrashDiag_DumpRecentMachOImages(uint32_t max_count, bool custom_only) {
    enrich_dyld_image_paths_safe();
    size_t total = std::min(g_live_img_count.load(std::memory_order_acquire), kMaxTrackedImages);
    uint32_t limit = (max_count == 0) ? 16U : std::min(max_count, 64U);

    HUDLog(HUD_LEVEL_INF,
           "[MACHO-LATEST] total=%zu custom(non-cache)=%u showing_last=%u filter=%s",
           total, (unsigned)g_live_custom_count.load(std::memory_order_acquire),
           (unsigned)limit, custom_only ? "CUSTOM_ONLY" : "ALL");

    uint32_t shown = 0;
    for (size_t i = total; i > 0 && shown < limit; --i) {
        const MachOImageInfo& img = g_live_images[i - 1];
        if (custom_only && img.in_cache) continue;
        char uuid_str[37] = "none";
        if (img.has_uuid) format_uuid_full(img.uuid, uuid_str);

        HUDLog(img.in_cache ? HUD_LEVEL_DBG : HUD_LEVEL_HOK,
               "[MACHO-LATEST] #%u %s [%s|%s%s] base=0x%llx slide=0x%llx text=%lluKB syms=%u fstarts=%uB exp=%uB cs=%uB u=%.8s%s",
               img.load_order, img.name, macho_filetype_str(img.filetype),
               img.in_cache ? "CACHE" : "CUSTOM", img.encrypted ? "|CRYPT" : "",
               (unsigned long long)img.text_start, (unsigned long long)img.slide,
               (unsigned long long)((img.text_end - img.text_start) / 1024ULL),
               (unsigned)img.nsyms, (unsigned)img.func_starts_size,
               (unsigned)img.exports_trie_size, (unsigned)img.codesig_size,
               uuid_str, img.unloaded.load(std::memory_order_relaxed) ? " [UNLOADED]" : "");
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
           "  UUID=%s | nsyms=%u | func_starts=%uB | exports_trie=%uB | codesig=%uB | cache=%s | crypt=%s",
           hit->name, macho_filetype_str(hit->filetype), hit->path,
           (unsigned long long)hit->header_addr, (unsigned long long)hit->slide,
           (unsigned long long)hit->text_start, (unsigned long long)hit->text_end,
           (unsigned long long)((hit->text_end - hit->text_start) / 1024ULL),
           uuid_str, (unsigned)hit->nsyms, (unsigned)hit->func_starts_size,
           (unsigned)hit->exports_trie_size, (unsigned)hit->codesig_size,
           hit->in_cache ? "YES" : "NO", hit->encrypted ? "YES" : "NO");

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

void CrashDiag_MarkBootStep(const char* step) {
    if (!step || !step[0]) return;
    {
        std::lock_guard<std::mutex> lk(g_boot_step_write_mtx);
        uint32_t g = g_boot_step_guard.load(std::memory_order_relaxed);
        g_boot_step_guard.store(g + 1U, std::memory_order_release);
        std::atomic_thread_fence(std::memory_order_release);
        std::snprintf(g_boot_step_buf, sizeof(g_boot_step_buf), "%.63s", step);
        for (char* p = g_boot_step_buf; *p; ++p) {
            if (*p == '\n' || *p == '\r' || *p == ' ') *p = '_';
        }
        g_boot_step_guard.store(g + 2U, std::memory_order_release);
    }
    uint32_t n = g_boot_step_count.fetch_add(1, std::memory_order_relaxed) + 1;
    CrashDiag_SetPhase(step);
    CrashDiag_RecordBreadcrumb(n, "HOK", "BOOT", step);

    if (std::strcmp(step, "BOOT_COMPLETE") == 0) g_boot_complete_ms.store(mono_now_ms(), std::memory_order_release);
    else if (std::strcmp(step, "HUD_READY") == 0) g_hud_ready_ms.store(mono_now_ms(), std::memory_order_release);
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
        std::atomic_thread_fence(std::memory_order_release);

        rec.sdk_id       = sdk_id;
        rec.state        = (uint32_t)g_session_state.load(std::memory_order_relaxed);
        rec.ret_val      = ret_val;
        rec.timestamp_ms = now;
        read_phase_lockfree(rec.phase, sizeof(rec.phase));

        rec.guard.store(g + 2U, std::memory_order_release);
        g_sdk_call_ring_idx.store(ring_idx + 1ULL, std::memory_order_release);
    }

    if (n <= 64 || g_sdk_per_id[sdk_id].load(std::memory_order_relaxed) == 1) {
        char buf[80];
        std::snprintf(buf, sizeof(buf), "SDK[%u] ret=0x%llx", sdk_id, (unsigned long long)ret_val);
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
           step_snap, (unsigned long long)total,
           (unsigned long long)g_boot_complete_ms.load(std::memory_order_acquire),
           (unsigned long long)g_hud_ready_ms.load(std::memory_order_acquire),
           (unsigned)g_last_sdk_id.load(std::memory_order_acquire),
           (unsigned long long)g_last_sdk_ret.load(std::memory_order_acquire));

    for (uint32_t i = 0; i < kSDKMaxIds; ++i) {
        uint64_t c = g_sdk_per_id[i].load(std::memory_order_acquire);
        if (c == 0) continue;
        HUDLog(HUD_LEVEL_INF, "[SDK-ANALYSIS] id=%u calls=%llu first=%llu last=%llu",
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
        HUDLog(HUD_LEVEL_DBG, "[SDK-ANALYSIS]   #%llu id=%u ret=0x%llx state=%s phase=%s",
               (unsigned long long)i, id, (unsigned long long)ret, state_name((int)st), ph);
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
           boot_done > 0 ? "YES" : "NO", hud_done > 0 ? "YES" : "NO",
           (unsigned long long)since_last,
           (unsigned)g_last_sdk_id.load(std::memory_order_acquire));

    std::string prev_report;
    {
        std::lock_guard<std::mutex> lk(g_l3_mtx);
        prev_report = g_l3_retained_report;
    }
    if (prev_report.empty()) {
        HUDLog(HUD_LEVEL_INF, "[SDK-ANALYSIS][PREV] clean previous session (no crash report)");
        return;
    }

    std::string prev_verdict = extract_field_token(prev_report, "VERDICT=");
    std::string prev_step    = extract_field_token(prev_report, "BOOT_STEP=");
    std::string prev_dylib   = extract_field_token(prev_report, "LAST_CUSTOM_DYLIB=");
    uint64_t prev_sdk_tot    = extract_field_u64(prev_report, "SDK_TOTAL=", 0);
    bool prev_in_boot        = (prev_report.find("STATE=BOOTING") != std::string::npos);

    int prev_calls = 0, prev_last_id = -1;
    uint64_t prev_last_ret = 0;
    size_t pos = 0;
    while ((pos = prev_report.find("SDK[", pos)) != std::string::npos) {
        int id = -1;
        unsigned long long ret = 0;
        if (std::sscanf(prev_report.c_str() + pos, "SDK[%d] ret=0x%llx", &id, &ret) == 2) {
            ++prev_calls; prev_last_id = id; prev_last_ret = ret;
        }
        pos += 4;
    }
    if (prev_calls == 0 && prev_sdk_tot > 0) {
        prev_last_id = (int)extract_field_u64(prev_report, "LAST_SDK_ID=", 0);
        prev_calls   = (int)prev_sdk_tot;
    }

    HUDLog(prev_calls > 0 ? HUD_LEVEL_ERR : HUD_LEVEL_INF,
           "[SDK-ANALYSIS][PREV] verdict=%s | %s step=%s | sdk_calls=%d (last_id=%d ret=0x%llx) | dylib=%s",
           prev_verdict.empty() ? "?" : prev_verdict.c_str(),
           prev_in_boot ? "DURING_BOOT" : "RUNTIME",
           prev_step.empty() ? "?" : prev_step.c_str(),
           prev_calls, prev_last_id, (unsigned long long)prev_last_ret,
           prev_dylib.empty() ? "?" : prev_dylib.c_str());
}

void CrashDiag_OnHUDReady(void) {
    g_hud_ready.store(true, std::memory_order_release);
    CrashDiag_Bootstrap();
    stage_previous_session_l3();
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
            // احتفظ بالتقرير كاملاً لأن الواجهة تقص الرسائل الطويلة
            std::string last = std::string(g_base_dir) + "/anohook_last_report.log";
            rename(g_path_l3_pending, last.c_str());
        }
        if (hash_to_commit != 0) save_committed_sbxk_hash(hash_to_commit);
    }

    CrashDiag_InspectCodeSigning("hud_ready");
    CrashDiag_DumpRecentMachOImages(12, true);
    CrashDiag_DumpSDKAnalysis();
    CrashDiag_AnalyzeBootCrash();
    CrashDiag_InspectRuntimeHandlers("hud_ready");
}

__attribute__((constructor))
static void crash_diag_ctor(void) {
    CrashDiag_Bootstrap();
}
