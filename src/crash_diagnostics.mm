// crash_diagnostics.mm — Unified 3-Layer iOS arm64 Crash Diagnostics Engine
// [v24] + SDK call tracking: RecordSDKCall / MarkBootStep / DumpSDKAnalysis /
//        AnalyzeBootCrash. Analyzes AnoSDK activity across the runtime and
//        correlates it with boot-phase crashes.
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

#include <algorithm>
#include <atomic>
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
//  Layer 1 (POSIX paths + breadcrumbs seqlock + hang/OOM monitors)
// ============================================================================

static constexpr size_t kBreadcrumbSlots = 24;
static constexpr size_t kBreadcrumbLen   = 192;
static constexpr size_t kPhaseLen        = 96;
static constexpr size_t kMaxReportBytes  = 7800;

struct BreadcrumbSlot {
    std::atomic<uint32_t> guard{0};
    char                  text[kBreadcrumbLen];
};

static char                  g_base_dir[PATH_MAX]         = {};
static char                  g_path_l1_session[PATH_MAX]  = {};
static char                  g_path_l1_tmp[PATH_MAX]      = {};
static char                  g_path_l2_crash[PATH_MAX]    = {};
static char                  g_path_l3_pending[PATH_MAX]  = {};
static char                  g_path_l3_sbxk_hash[PATH_MAX]= {};
static std::atomic<bool>     g_paths_ready{false};

static BreadcrumbSlot        g_breadcrumbs[kBreadcrumbSlots];
static std::atomic<uint64_t> g_bc_write_idx{0};
static std::mutex            g_bc_write_mtx;

static std::atomic<uint32_t> g_phase_guard{0};
static char                  g_phase_buf[kPhaseLen] = "boot";
static std::mutex            g_phase_write_mtx;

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
//  [v24] SDK call tracking
// ============================================================================
static constexpr uint32_t kSDKMaxIds   = 32;
static constexpr size_t   kSDKCallRing = 128;

struct SDKCallRecord {
    uint32_t sdk_id;
    uint32_t state;
    uint64_t ret_val;
    uint64_t timestamp_ms;
    char     phase[kPhaseLen];
};

static SDKCallRecord         g_sdk_calls[kSDKCallRing];
static std::atomic<uint64_t> g_sdk_call_ring_idx{0};
static std::atomic<uint64_t> g_sdk_total{0};
static std::atomic<uint64_t> g_sdk_per_id[kSDKMaxIds] = {};
static std::atomic<uint64_t> g_sdk_first_ms[kSDKMaxIds] = {};
static std::atomic<uint64_t> g_sdk_last_ms[kSDKMaxIds] = {};
static std::atomic<uint32_t> g_last_sdk_id{0xFFFFFFFF};
static std::atomic<uint64_t> g_last_sdk_call_ms{0};
static std::atomic<uint64_t> g_boot_complete_ms{0};
static std::atomic<uint32_t> g_boot_step_count{0};
static std::mutex            g_boot_step_mtx;
static char                  g_boot_step_name[64] = "BOOT_START";

// ============================================================================
//  Layer 2 (AltStack pool + image cache + fallback handlers)
// ============================================================================

static constexpr size_t kAltStackSlots = 8;
static constexpr size_t kAltStackBytes = (SIGSTKSZ > 65536 ? SIGSTKSZ : 65536);
static uint8_t               g_alt_stack_pool[kAltStackSlots][kAltStackBytes];
static std::atomic<size_t>   g_alt_stack_next{0};
static thread_local bool     tl_altstack_done = false;

static constexpr size_t kMaxCachedImages = 512;
struct CachedImage {
    uint64_t start;
    uint64_t end;
    char     name[48];
};

static CachedImage           g_img_cache[2][kMaxCachedImages];
static size_t                g_img_count[2] = {0, 0};
static std::atomic<int>      g_img_active{0};
static std::mutex            g_img_refresh_mtx;

static struct sigaction      g_prev_sigactions[kCrashSignalCount];
static bool                  g_sig_installed[kCrashSignalCount] = {};
static NSUncaughtExceptionHandler* g_prev_ns_handler = nullptr;
static std::terminate_handler      g_prev_term_handler = nullptr;
static std::atomic<bool>     g_l2_crash_captured{false};
static std::atomic<bool>     g_chain_mode{false};

// ============================================================================
//  Layer 3 (recovery + sbxk + CrashSight)
// ============================================================================

static std::atomic<bool>     g_bootstrapped{false};
static std::atomic<bool>     g_observers_installed{false};
static std::atomic<bool>     g_l3_staged{false};
static std::atomic<bool>     g_hud_ready{false};

static std::mutex            g_l3_mtx;
static std::string           g_l3_report;
static uint64_t              g_l3_sbxk_hash_to_commit = 0;

static std::atomic<bool (*)(void)>    g_probe_is_last_crash{nullptr};
static std::atomic<int64_t (*)(void)> g_probe_get_crash_tid{nullptr};
static std::atomic<bool>              g_cs_last_crash_reported{false};

static dispatch_source_t     g_watchdog_timer = nil;

// ============================================================================
//  Async-Signal-Safe primitives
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

// ============================================================================
//  Seqlock reads
// ============================================================================

static void read_phase_lockfree(char* out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    for (int tries = 0; tries < 3; ++tries) {
        uint32_t g1 = g_phase_guard.load(std::memory_order_acquire);
        if ((g1 & 1U) != 0U) continue;
        size_t i = 0;
        while (i + 1 < out_sz && i + 1 < kPhaseLen && g_phase_buf[i] != '\0') {
            out[i] = g_phase_buf[i];
            ++i;
        }
        out[i] = '\0';
        uint32_t g2 = g_phase_guard.load(std::memory_order_acquire);
        if (g1 == g2) return;
    }
    out[0] = '?';
    out[1] = '\0';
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
        if ((g1 & 1U) != 0U) continue;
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

// ============================================================================
//  Mach-O image cache + arm64 FP unwind (no dladdr, no backtrace)
// ============================================================================

static void refresh_image_cache(void) {
    std::unique_lock<std::mutex> lk(g_img_refresh_mtx, std::try_to_lock);
    if (!lk.owns_lock()) return;

    int cur = g_img_active.load(std::memory_order_relaxed);
    int next = 1 - cur;
    CachedImage* dst = g_img_cache[next];

    uint32_t total = _dyld_image_count();
    size_t count = 0;

    for (uint32_t i = 0; i < total && count < kMaxCachedImages; ++i) {
        const struct mach_header* mh = _dyld_get_image_header(i);
        const char* path = _dyld_get_image_name(i);
        if (!mh || !path || mh->magic != MH_MAGIC_64) continue;

        const struct mach_header_64* mh64 = (const struct mach_header_64*)mh;
        intptr_t slide = _dyld_get_image_vmaddr_slide(i);
        const uint8_t* ptr = (const uint8_t*)(mh64 + 1);

        uint64_t text_start = 0;
        uint64_t text_end = 0;
        for (uint32_t c = 0; c < mh64->ncmds; ++c) {
            const struct load_command* lc = (const struct load_command*)ptr;
            if (lc->cmdsize == 0) break;
            if (lc->cmd == LC_SEGMENT_64) {
                const struct segment_command_64* seg = (const struct segment_command_64*)lc;
                if (std::strcmp(seg->segname, SEG_TEXT) == 0) {
                    text_start = (uint64_t)((intptr_t)seg->vmaddr + slide);
                    text_end   = text_start + seg->vmsize;
                    break;
                }
            }
            ptr += lc->cmdsize;
        }
        if (text_start == 0 || text_end <= text_start) continue;

        const char* short_name = std::strrchr(path, '/');
        short_name = short_name ? (short_name + 1) : path;

        dst[count].start = text_start;
        dst[count].end   = text_end;
        std::snprintf(dst[count].name, sizeof(dst[count].name), "%s", short_name);
        ++count;
    }

    g_img_count[next] = count;
    g_img_active.store(next, std::memory_order_release);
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

static const CachedImage* lookup_image_lockfree(uint64_t addr, uint64_t* out_clean) {
    int active = g_img_active.load(std::memory_order_acquire);
    size_t count = g_img_count[active];
    const CachedImage* tbl = g_img_cache[active];

    auto scan = [&](uint64_t a) -> const CachedImage* {
        for (size_t i = 0; i < count; ++i) {
            if (a >= tbl[i].start && a < tbl[i].end) {
                if (out_clean) *out_clean = a;
                return &tbl[i];
            }
        }
        return nullptr;
    };

    if (const CachedImage* hit = scan(addr)) return hit;
    uint64_t clean = strip_pac(addr);
    if (clean != addr) {
        if (const CachedImage* hit = scan(clean)) return hit;
    }
    if (out_clean) *out_clean = clean;
    return nullptr;
}

static void raw_write_resolved(int fd, const char* label, uint64_t addr) {
    if (addr == 0) return;
    uint64_t clean = addr;
    const CachedImage* img = lookup_image_lockfree(addr, &clean);
    raw_write_str(fd, "  ");
    raw_write_str(fd, label);
    raw_write_str(fd, ": ");
    raw_write_hex(fd, clean);
    if (img) {
        raw_write_str(fd, " (");
        raw_write_str(fd, img->name);
        raw_write_str(fd, " + ");
        raw_write_hex(fd, clean - img->start);
        raw_write_str(fd, ")");
    }
    raw_write_str(fd, "\n");
}

static bool safe_read_u64(uint64_t addr, uint64_t* out) {
    if (addr == 0 || (addr & 0x7ULL) != 0ULL) return false;
    vm_size_t got = 0;
    kern_return_t kr = vm_read_overwrite(
        mach_task_self(),
        (vm_address_t)addr,
        sizeof(uint64_t),
        (vm_address_t)out,
        &got
    );
    return (kr == KERN_SUCCESS && got == sizeof(uint64_t));
}

static void raw_walk_arm64_fp(int fd, uint64_t pc, uint64_t lr, uint64_t fp, uint64_t sp) {
    raw_write_str(fd, "StackWalk (Async-Safe FP):\n");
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
//  Layer 2 handlers
// ============================================================================

static void cd_signal_handler(int sig, siginfo_t* info, void* uap) {
    if (!g_l2_crash_captured.exchange(true, std::memory_order_acq_rel) &&
        g_paths_ready.load(std::memory_order_acquire)) {
        int fd = open(g_path_l2_crash, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            char phase[kPhaseLen];
            read_phase_lockfree(phase, sizeof(phase));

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
            raw_write_str(fd, " | tid=");
            raw_write_hex(fd, tid);
            raw_write_str(fd, " | si_addr=");
            raw_write_hex(fd, fault_addr);
            raw_write_str(fd, "\n");

            // [v24] SDK summary — async-safe atomic reads
            raw_write_str(fd, "SDK: total=");
            raw_write_dec(fd, (int64_t)g_sdk_total.load(std::memory_order_relaxed));
            raw_write_str(fd, " last_id=");
            raw_write_dec(fd, (int64_t)g_last_sdk_id.load(std::memory_order_relaxed));
            raw_write_str(fd, " last_ms=");
            raw_write_dec(fd, (int64_t)g_last_sdk_call_ms.load(std::memory_order_relaxed));
            raw_write_str(fd, " boot_complete_ms=");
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

                    raw_write_str(fd, "Regs: PC=");  raw_write_hex(fd, pc);
                    raw_write_str(fd, " LR=");       raw_write_hex(fd, lr);
                    raw_write_str(fd, " SP=");       raw_write_hex(fd, sp);
                    raw_write_str(fd, " FP=");       raw_write_hex(fd, fp);
                    raw_write_str(fd, "\n      FAR="); raw_write_hex(fd, far);
                    raw_write_str(fd, " ESR=");      raw_write_hex(fd, esr);
                    raw_write_str(fd, " X0=");       raw_write_hex(fd, x0);
                    raw_write_str(fd, " X1=");       raw_write_hex(fd, x1);
                    raw_write_str(fd, " X2=");       raw_write_hex(fd, x2);
                    raw_write_str(fd, " X3=");       raw_write_hex(fd, x3);
                    raw_write_str(fd, "\n");
                }
            }
#endif
            fsync(fd);
            raw_walk_arm64_fp(fd, pc, lr, fp, sp);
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
    read_phase_lockfree(phase, sizeof(phase));

    int fd = open(g_path_l1_tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return;

    char hdr[384];
    int n = std::snprintf(
        hdr, sizeof(hdr),
        "STATE=%s PHASE=%s UPTIME=%.1fs PID=%d\n"
        "MEM=%.1fMB PEAK=%.1fMB AVAIL=%.1fMB MEM_WARN=%u MAIN_HANG_MS=%llu CS_STUCK=%u CS_EXC=%u\n",
        state_name(g_session_state.load(std::memory_order_acquire)),
        phase,
        uptime_s,
        (int)getpid(),
        mem_mb,
        peak_mb,
        avail_mb,
        (unsigned)g_mem_warnings.load(std::memory_order_acquire),
        (unsigned long long)g_main_max_hang_ms.load(std::memory_order_acquire),
        (unsigned)g_cs_stuck_count.load(std::memory_order_acquire),
        (unsigned)g_cs_exc_count.load(std::memory_order_acquire)
    );
    if (n > 0) {
        raw_write_all(fd, hdr, (size_t)std::min(n, (int)sizeof(hdr) - 1));
    }
    raw_dump_breadcrumbs(fd);
    close(fd);
    rename(g_path_l1_tmp, g_path_l1_session);
}

// ============================================================================
//  sbxk (with FNV-1a dedup)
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
//  CrashSight probes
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
//  L3 staging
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
    bool has_l2 = posix_read_file(g_path_l2_crash, l2_text, 4096);
    unlink(g_path_l2_crash);

    std::string l1_text;
    bool has_l1 = posix_read_file(g_path_l1_session, l1_text, 3072);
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
        g_l3_report = std::move(combined);
        g_l3_sbxk_hash_to_commit = sbxk_hash;
    }
}

// ============================================================================
//  Lifecycle + watchdog
// ============================================================================

static void start_lifecycle_and_watchdog_monitors(void) {
    if (g_observers_installed.exchange(true, std::memory_order_acq_rel)) return;

    dispatch_async(dispatch_get_main_queue(), ^{
        CrashDiag_EnsureThreadAltStack();
        g_main_last_pong_ms.store(mono_now_ms(), std::memory_order_release);

        NSNotificationCenter* nc = NSNotificationCenter.defaultCenter;
        [nc addObserverForName:UIApplicationDidFinishLaunchingNotification
                        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* n) {
            (void)n;
            refresh_image_cache();
            flush_l1_session_file(true);
        }];
        [nc addObserverForName:UIApplicationDidBecomeActiveNotification
                        object:nil queue:NSOperationQueue.mainQueue usingBlock:^(NSNotification* n) {
            (void)n;
            g_session_state.store(kStateForeground, std::memory_order_release);
            g_main_last_pong_ms.store(mono_now_ms(), std::memory_order_release);
            refresh_image_cache();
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
            flush_l1_session_file(false);
        });
        dispatch_resume(g_watchdog_timer);

        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(3 * NSEC_PER_SEC)),
                       dispatch_get_main_queue(), ^{
            refresh_image_cache();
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

// Helper for analysis: snapshot boot step name (safe read)
static void read_boot_step_snapshot(char* out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    std::unique_lock<std::mutex> lk(g_boot_step_mtx, std::try_to_lock);
    if (!lk.owns_lock()) {
        std::snprintf(out, out_sz, "?");
        return;
    }
    std::snprintf(out, out_sz, "%s", g_boot_step_name);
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
    refresh_image_cache();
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
    refresh_image_cache();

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
                HUDLog(HUD_LEVEL_WRN,
                       "[DIAG:%s][Mach:%s] ACTIVE port=0x%x mask=0x%x beh=%s%s flavor=%d (intercepts before BSD signals!)",
                       st, scope, ports[i], masks[i],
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
            const CachedImage* img = lookup_image_lockfree(fn_addr, &clean);
            char buf[96];
            if (img) {
                std::snprintf(buf, sizeof(buf), "%s+0x%llx",
                              img->name, (unsigned long long)(clean - img->start));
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
        const CachedImage* img = lookup_image_lockfree(clean, &clean);
        HUDLog(HUD_LEVEL_INF, "[DIAG:%s][NSException] owner=%s+0x%llx",
               st,
               img ? img->name : "unknown",
               img ? (unsigned long long)(clean - img->start) : (unsigned long long)clean);
    }

    bool cs_avail = false;
    int64_t cs_tid = -1;
    bool cs_last = query_crashsight_last_crash(&cs_avail, &cs_tid);
    if (cs_avail && cs_last && !g_cs_last_crash_reported.exchange(true, std::memory_order_acq_rel)) {
        HUDLog(HUD_LEVEL_ERR,
               "[CRASH-DIAG][CrashSight] IsLastSessionCrash=TRUE | CrashThreadId=%lld (0x%llx) — if sbxk/L2 empty, caught via Mach Port!",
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
//  [v24] SDK analysis
// ============================================================================

void CrashDiag_MarkBootStep(const char* step) {
    if (!step || !step[0]) return;

    {
        std::lock_guard<std::mutex> lk(g_boot_step_mtx);
        std::snprintf(g_boot_step_name, sizeof(g_boot_step_name), "%.63s", step);
    }

    uint32_t n = g_boot_step_count.fetch_add(1, std::memory_order_relaxed) + 1;
    CrashDiag_SetPhase(step);
    CrashDiag_RecordBreadcrumb(n, "HOK", "BOOT", step);

    if (std::strcmp(step, "BOOT_COMPLETE") == 0 ||
        std::strcmp(step, "HUD_READY") == 0) {
        g_boot_complete_ms.store(mono_now_ms(), std::memory_order_release);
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
    g_last_sdk_call_ms.store(now, std::memory_order_release);

    uint64_t ring_idx = g_sdk_call_ring_idx.fetch_add(1, std::memory_order_acq_rel);
    SDKCallRecord& rec = g_sdk_calls[ring_idx % kSDKCallRing];
    rec.sdk_id = sdk_id;
    rec.state = (uint32_t)g_session_state.load(std::memory_order_relaxed);
    rec.ret_val = ret_val;
    rec.timestamp_ms = now;
    read_phase_lockfree(rec.phase, sizeof(rec.phase));

    // Breadcrumb — first N calls to survive crashes (24-slot ring)
    if (n <= 64) {
        char buf[80];
        std::snprintf(buf, sizeof(buf), "SDK[%u] ret=0x%llx",
                      sdk_id, (unsigned long long)ret_val);
        CrashDiag_RecordBreadcrumb(n, "HOK", "SDK", buf);
        flush_l1_session_file(true);
    }
}

void CrashDiag_DumpSDKAnalysis(void) {
    uint64_t total = g_sdk_total.load(std::memory_order_acquire);
    char step_snap[64];
    read_boot_step_snapshot(step_snap, sizeof(step_snap));

    HUDLog(HUD_LEVEL_INF,
           "[SDK-ANALYSIS] boot_step=%s total_calls=%llu boot_complete_ms=%llu last_id=%u last_ms=%llu",
           step_snap,
           (unsigned long long)total,
           (unsigned long long)g_boot_complete_ms.load(std::memory_order_acquire),
           (unsigned)g_last_sdk_id.load(std::memory_order_acquire),
           (unsigned long long)g_last_sdk_call_ms.load(std::memory_order_acquire));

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
    uint64_t start = ring_total > kSDKCallRing ? (ring_total - kSDKCallRing) : 0;
    for (uint64_t i = start; i < ring_total; ++i) {
        SDKCallRecord& r = g_sdk_calls[i % kSDKCallRing];
        HUDLog(HUD_LEVEL_INF,
               "[SDK-ANALYSIS]   #%llu id=%u ret=0x%llx phase=%s",
               (unsigned long long)i, r.sdk_id,
               (unsigned long long)r.ret_val, r.phase);
    }
}

void CrashDiag_AnalyzeBootCrash(void) {
    // Current session
    uint64_t total = g_sdk_total.load(std::memory_order_acquire);
    char step_snap[64];
    read_boot_step_snapshot(step_snap, sizeof(step_snap));

    uint64_t boot_done = g_boot_complete_ms.load(std::memory_order_acquire);
    uint64_t last_call = g_last_sdk_call_ms.load(std::memory_order_acquire);
    uint64_t now = mono_now_ms();
    uint64_t since_last = (last_call > 0 && now > last_call) ? (now - last_call) : 0;

    HUDLog(HUD_LEVEL_WRN,
           "[SDK-ANALYSIS] current: %llu calls | step=%s | boot_complete=%s | since_last=%llums | last_id=%u",
           (unsigned long long)total, step_snap,
           boot_done > 0 ? "YES" : "NO",
           (unsigned long long)since_last,
           (unsigned)g_last_sdk_id.load(std::memory_order_acquire));

    if (boot_done == 0 && last_call > 0) {
        HUDLog(HUD_LEVEL_ERR,
               "[SDK-ANALYSIS] CORRELATION: SDK called BEFORE BOOT_COMPLETE — "
               "game proceeded with fake return values. Suspect one function's "
               "return (0 or -1) is incompatible with what the game expects.");
    }

    // Previous session (via L3 report — has L1 breadcrumbs)
    std::string l3_report;
    {
        std::lock_guard<std::mutex> lk(g_l3_mtx);
        l3_report = g_l3_report;
    }
    if (l3_report.empty()) {
        HUDLog(HUD_LEVEL_INF, "[SDK-ANALYSIS][PREV] no previous session report");
        return;
    }

    // Parse previous session's SDK breadcrumbs from L1 section
    int prev_calls = 0;
    int prev_last_id = -1;
    uint64_t prev_last_ret = 0;
    size_t pos = 0;
    while ((pos = l3_report.find("[HOK][SDK] ", pos)) != std::string::npos) {
        prev_calls++;
        size_t body_start = pos + 11;
        size_t body_end = l3_report.find('\n', body_start);
        if (body_end == std::string::npos) body_end = l3_report.length();
        std::string body = l3_report.substr(body_start, body_end - body_start);

        int id = -1;
        unsigned long long ret = 0;
        if (sscanf(body.c_str(), "SDK[%d] ret=0x%llx", &id, &ret) == 2) {
            prev_last_id = id;
            prev_last_ret = ret;
        }
        pos = body_start;
    }

    if (prev_calls > 0) {
        HUDLog(HUD_LEVEL_WRN,
               "[SDK-ANALYSIS][PREV] %d SDK calls in previous session, last_id=%d ret=0x%llx — "
               "if crash followed these, likely cause is in the return path",
               prev_calls, prev_last_id, prev_last_ret);
    } else {
        HUDLog(HUD_LEVEL_INF, "[SDK-ANALYSIS][PREV] no SDK calls recorded before previous crash "
               "(crash happened before our GOT fakes were installed, OR no SDK call preceded crash)");
    }
}

void CrashDiag_OnHUDReady(void) {
    g_hud_ready.store(true, std::memory_order_release);
    CrashDiag_Bootstrap();
    stage_previous_session_l3();

    std::string report;
    uint64_t hash_to_commit = 0;
    {
        std::lock_guard<std::mutex> lk(g_l3_mtx);
        if (!g_l3_report.empty()) {
            report.swap(g_l3_report);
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

    // [v24] SDK analysis — always run at HUD ready
    CrashDiag_DumpSDKAnalysis();
    CrashDiag_AnalyzeBootCrash();
    CrashDiag_MarkBootStep("HUD_READY");

    CrashDiag_InspectRuntimeHandlers("hud_ready");
}

__attribute__((constructor))
static void crash_diag_ctor(void) {
    CrashDiag_Bootstrap();
}
