// log_overlay.mm — Advanced Live Telemetry & Forensics HUD [v25]
// Linked with: log_overlay.h / crash_diagnostics.h / crash_diagnostics.mm [v25]
// Compile with: -std=c++17 -fobjc-arc

#if !__has_feature(objc_arc)
#error "log_overlay.mm requires ARC (-fobjc-arc)"
#endif

#import "log_overlay.h"
#import "crash_diagnostics.h"

#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <os/log.h>
#import <mach/mach.h>
#import <mach/thread_info.h>
#import <execinfo.h>
#import <pthread.h>
#import <sys/time.h>
#import <sys/utsname.h>
#import <string.h>
#import <time.h>

#if __has_include(<os/proc.h>)
#import <os/proc.h>
#define HUD_HAS_OS_PROC 1
#else
#define HUD_HAS_OS_PROC 0
#endif

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <mutex>
#include <string>
#include <vector>

namespace {

static constexpr size_t   kMaxEntries        = 3000;
static constexpr size_t   kMaxMessageBytes   = 8192;
static constexpr size_t   kMaxHexBytes       = 4096;
static constexpr size_t   kSparkSamples      = 48;
static constexpr double   kCoalesceWindowSec = 2.0;

static constexpr CGFloat  kDefaultWidth      = 380.0;
static constexpr CGFloat  kDefaultHeight     = 450.0;
static constexpr CGFloat  kMinOverlayWidth   = 276.0;
static constexpr CGFloat  kMinOverlayHeight  = 230.0;
static constexpr CGFloat  kHeaderHeight      = 30.0;
static constexpr CGFloat  kTelemetryHeight   = 24.0;
static constexpr CGFloat  kChipBarHeight     = 24.0;
static constexpr CGFloat  kToolbarHeight     = 28.0;
static constexpr CGFloat  kDiagDrawerHeight  = 26.0;
static constexpr CGFloat  kBubbleWidth       = 64.0;
static constexpr CGFloat  kBubbleHeight      = 34.0;
static constexpr uint64_t kFlushIntervalNs   = 65ULL * 1000000ULL; // ~15Hz UI coalesce

// قنوات التصفية الحديثة (تتطابق تلقائياً مع وسوم crash_diagnostics v25)
enum HUDChannelMode : int {
    HUDChanAll = 0,
    HUDChanCrash,
    HUDChanMachO,
    HUDChanSDK,
    HUDChanCS,
    HUDChanMem,
    HUDChanErr,
    HUDChanWarnErr,
    HUDChanHook,
    HUDChanOk,
    HUDChanDbg,
    HUDChanMark,
    HUDChanCount
};

enum class QueryField : uint8_t {
    Any = 0,
    Thread,
    File,
    Func,
    Level,
    Body
};

struct QueryToken {
    QueryField  field  = QueryField::Any;
    bool        negate = false;
    std::string needle_lower;
};

struct LogRecord {
    uint64_t        seq            = 0;
    int             level          = HUD_LEVEL_INF;
    int             hour = 0, min = 0, sec = 0, ms = 0;
    int             last_hour = 0, last_min = 0, last_sec = 0, last_ms = 0;
    double          elapsed_s      = 0.0;
    double          delta_ms       = 0.0;
    int             line           = 0;
    uint32_t        repeat_count   = 1;
    bool            is_marker      = false;
    struct timespec last_seen_mono = {};
    std::string     thread_tag;
    std::string     file_short;
    std::string     func_name;
    std::string     body;

    std::string formatMeta() const {
        char buf[144];
        int h = (repeat_count > 1) ? last_hour : hour;
        int m = (repeat_count > 1) ? last_min  : min;
        int s = (repeat_count > 1) ? last_sec  : sec;
        int l = (repeat_count > 1) ? last_ms   : ms;
        std::snprintf(buf, sizeof(buf), "#%04llu %02d:%02d:%02d.%03d +%6.2fs Δ%5.1fms [%s] ",
                      (unsigned long long)seq, h, m, s, l,
                      elapsed_s, delta_ms, thread_tag.c_str());
        return std::string(buf);
    }

    std::string formatLoc() const {
        if (!file_short.empty() && !func_name.empty()) {
            char buf[256];
            std::snprintf(buf, sizeof(buf), "<%s:%d %s> ",
                          file_short.c_str(), line, func_name.c_str());
            return std::string(buf);
        }
        if (!file_short.empty()) {
            char buf[160];
            std::snprintf(buf, sizeof(buf), "<%s:%d> ", file_short.c_str(), line);
            return std::string(buf);
        }
        return {};
    }
};

struct TelemetrySnapshot {
    double   mem_mb       = 0.0;
    double   avail_mb     = -1.0;
    double   cpu_pct      = 0.0;
    uint32_t thread_count = 0;
};

struct ThreadEntry {
    uint64_t    tid        = 0;
    double      cpu_pct    = 0.0;
    double      cpu_time_s = 0.0;
    int         run_state  = 0;
    int         flags      = 0;
    bool        is_main    = false;
    std::string name;
};

static const char* tag_for_level(int level) {
    switch (level) {
        case HUD_LEVEL_OK:  return "OK ";
        case HUD_LEVEL_WRN: return "WRN";
        case HUD_LEVEL_ERR: return "ERR";
        case HUD_LEVEL_DBG: return "DBG";
        case HUD_LEVEL_HOK: return "HOK";
        default:            return "INF";
    }
}

static const char* tag_trimmed(int level) {
    switch (level) {
        case HUD_LEVEL_OK:  return "OK";
        case HUD_LEVEL_WRN: return "WRN";
        case HUD_LEVEL_ERR: return "ERR";
        case HUD_LEVEL_DBG: return "DBG";
        case HUD_LEVEL_HOK: return "HOK";
        default:            return "INF";
    }
}

static const char* chan_title(HUDChannelMode mode) {
    switch (mode) {
        case HUDChanCrash:   return "CRASH";
        case HUDChanMachO:   return "MACHO";
        case HUDChanSDK:     return "SDK";
        case HUDChanCS:      return "CS";
        case HUDChanMem:     return "MEM";
        case HUDChanErr:     return "ERR";
        case HUDChanWarnErr: return "W+E";
        case HUDChanHook:    return "HOK";
        case HUDChanOk:      return "OK";
        case HUDChanDbg:     return "DBG";
        case HUDChanMark:    return "MRK";
        default:             return "ALL";
    }
}

static bool icontains(const std::string& haystack, const std::string& needle_lower) {
    if (needle_lower.empty()) return true;
    auto it = std::search(
        haystack.begin(), haystack.end(),
        needle_lower.begin(), needle_lower.end(),
        [](unsigned char a, unsigned char b) {
            return std::tolower(a) == b;
        });
    return it != haystack.end();
}

static bool starts_with(const std::string& s, const char* prefix) {
    return s.rfind(prefix, 0) == 0;
}

static bool rec_matches_channel(const LogRecord& rec, HUDChannelMode ch) {
    switch (ch) {
        case HUDChanAll:     return true;
        case HUDChanErr:     return rec.level == HUD_LEVEL_ERR;
        case HUDChanWarnErr: return rec.level == HUD_LEVEL_WRN || rec.level == HUD_LEVEL_ERR;
        case HUDChanHook:    return rec.level == HUD_LEVEL_HOK;
        case HUDChanOk:      return rec.level == HUD_LEVEL_OK;
        case HUDChanDbg:     return rec.level == HUD_LEVEL_DBG;
        case HUDChanMark:    return rec.is_marker;
        case HUDChanCrash:
            return (rec.body.find("[CRASH-DIAG") != std::string::npos) ||
                   (rec.body.find("[L2-")        != std::string::npos) ||
                   (rec.body.find("[SBXK:")      != std::string::npos) ||
                   (rec.body.find("[DIAG:")      != std::string::npos) ||
                   (rec.body.find("[THREADS]")   != std::string::npos);
        case HUDChanMachO:
            return (rec.body.find("[MACHO-")    != std::string::npos) ||
                   (rec.body.find("[DYLD-LIVE") != std::string::npos) ||
                   (rec.body.find("Mach-O")     != std::string::npos);
        case HUDChanSDK:
            return (rec.body.find("[SDK-ANALYSIS") != std::string::npos) ||
                   (rec.body.find("SDK[")          != std::string::npos);
        case HUDChanCS:
            return (rec.body.find("[CS:")         != std::string::npos) ||
                   (rec.body.find("[CS/UQM]")     != std::string::npos) ||
                   (rec.body.find("[CrashSight]") != std::string::npos) ||
                   (rec.body.find("CrashSight")   != std::string::npos);
        case HUDChanMem:
            return (rec.body.find("[L1-MEM]")  != std::string::npos) ||
                   (rec.body.find("[SNAPSHOT") != std::string::npos) ||
                   (rec.body.find("Jetsam")    != std::string::npos);
        default: return true;
    }
}

static bool rec_matches_tokens(const LogRecord& rec, const std::vector<QueryToken>& tokens) {
    if (tokens.empty()) return true;
    const std::string lvl_s = tag_trimmed(rec.level);
    for (const auto& tok : tokens) {
        bool hit = false;
        switch (tok.field) {
            case QueryField::Thread: hit = icontains(rec.thread_tag, tok.needle_lower); break;
            case QueryField::File:   hit = icontains(rec.file_short, tok.needle_lower); break;
            case QueryField::Func:   hit = icontains(rec.func_name,  tok.needle_lower); break;
            case QueryField::Level:  hit = icontains(lvl_s,          tok.needle_lower); break;
            case QueryField::Body:   hit = icontains(rec.body,       tok.needle_lower); break;
            case QueryField::Any:
                hit = icontains(rec.body,       tok.needle_lower) ||
                      icontains(rec.func_name,  tok.needle_lower) ||
                      icontains(rec.file_short, tok.needle_lower) ||
                      icontains(rec.thread_tag, tok.needle_lower) ||
                      icontains(lvl_s,          tok.needle_lower);
                break;
        }
        if (tok.negate ? hit : !hit) return false;
    }
    return true;
}

static std::string to_lower_copy(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char c : s) out.push_back((char)std::tolower(c));
    return out;
}

static std::vector<QueryToken> parse_query_tokens(const std::string& raw) {
    std::vector<QueryToken> tokens;
    size_t i = 0, n = raw.size();
    while (i < n) {
        while (i < n && std::isspace((unsigned char)raw[i])) ++i;
        if (i >= n) break;
        size_t start = i;
        while (i < n && !std::isspace((unsigned char)raw[i])) ++i;
        std::string word = to_lower_copy(raw.substr(start, i - start));
        if (word.empty()) continue;

        QueryToken tok;
        if (word[0] == '-' && word.size() > 1) {
            tok.negate = true;
            word.erase(word.begin());
        }

        if (starts_with(word, "t:"))         { tok.field = QueryField::Thread; word.erase(0, 2); }
        else if (starts_with(word, "thr:"))  { tok.field = QueryField::Thread; word.erase(0, 4); }
        else if (starts_with(word, "f:"))    { tok.field = QueryField::File;   word.erase(0, 2); }
        else if (starts_with(word, "file:")) { tok.field = QueryField::File;   word.erase(0, 5); }
        else if (starts_with(word, "fn:"))   { tok.field = QueryField::Func;   word.erase(0, 3); }
        else if (starts_with(word, "l:"))    { tok.field = QueryField::Level;  word.erase(0, 2); }
        else if (starts_with(word, "lvl:"))  { tok.field = QueryField::Level;  word.erase(0, 4); }
        else if (starts_with(word, "b:"))    { tok.field = QueryField::Body;   word.erase(0, 2); }
        else if (starts_with(word, "body:")) { tok.field = QueryField::Body;   word.erase(0, 5); }

        if (word.empty()) continue;
        tok.needle_lower = std::move(word);
        tokens.push_back(std::move(tok));
    }
    return tokens;
}

static void json_append_escaped(std::string& out, const std::string& s) {
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
            case '"':  out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b");  break;
            case '\f': out.append("\\f");  break;
            case '\n': out.append("\\n");  break;
            case '\r': out.append("\\r");  break;
            case '\t': out.append("\\t");  break;
            default:
                if (c < 0x20) {
                    char esc[8];
                    std::snprintf(esc, sizeof(esc), "\\u%04x", c);
                    out.append(esc);
                } else {
                    out.push_back((char)c);
                }
                break;
        }
    }
    out.push_back('"');
}

static std::string format_record_jsonl(const LogRecord& rec) {
    std::string out;
    out.reserve(rec.body.size() + 160);
    int h = (rec.repeat_count > 1) ? rec.last_hour : rec.hour;
    int m = (rec.repeat_count > 1) ? rec.last_min  : rec.min;
    int s = (rec.repeat_count > 1) ? rec.last_sec  : rec.sec;
    int l = (rec.repeat_count > 1) ? rec.last_ms   : rec.ms;

    char head[160];
    std::snprintf(head, sizeof(head),
                  "{\"seq\":%llu,\"ts\":\"%02d:%02d:%02d.%03d\",\"t\":%.3f,\"dt_ms\":%.2f,"
                  "\"lvl\":\"%s\",\"repeat\":%u,\"marker\":%s,\"thr\":",
                  (unsigned long long)rec.seq, h, m, s, l,
                  rec.elapsed_s, rec.delta_ms,
                  tag_trimmed(rec.level),
                  (unsigned)rec.repeat_count,
                  rec.is_marker ? "true" : "false");
    out.append(head);
    json_append_escaped(out, rec.thread_tag);
    if (!rec.file_short.empty() || !rec.func_name.empty()) {
        std::string loc = rec.file_short;
        if (rec.line > 0) loc.append(":" + std::to_string(rec.line));
        if (!rec.func_name.empty()) loc.append(" " + rec.func_name);
        out.append(",\"loc\":");
        json_append_escaped(out, loc);
    }
    out.append(",\"msg\":");
    json_append_escaped(out, rec.body);
    out.append("}\n");
    return out;
}

static double current_memory_mb() {
    task_vm_info_data_t info = {};
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
        return (double)info.phys_footprint / (1024.0 * 1024.0);
    }
    return 0.0;
}

static double current_avail_mb() {
#if HUD_HAS_OS_PROC
    if (@available(iOS 13.0, *)) {
        return (double)os_proc_available_memory() / (1024.0 * 1024.0);
    }
#endif
    return -1.0;
}

static const char* mach_run_state_str(int st) {
    switch (st) {
        case TH_STATE_RUNNING:         return "RUN";
        case TH_STATE_STOPPED:         return "STOP";
        case TH_STATE_WAITING:         return "WAIT";
        case TH_STATE_UNINTERRUPTIBLE: return "UNINT";
        case TH_STATE_HALTED:          return "HALT";
        default:                       return "?";
    }
}

// قراءة آمنة لجميع الخيوط (بدون thread_suspend لتفادي deadlocks أو تحفيز حراس التوقيت)
static TelemetrySnapshot sample_telemetry(bool include_cpu_threads, std::vector<ThreadEntry>* out_threads) {
    TelemetrySnapshot snap;
    snap.mem_mb   = current_memory_mb();
    snap.avail_mb = current_avail_mb();
    if (!include_cpu_threads && !out_threads) return snap;

    thread_act_array_t threads = nullptr;
    mach_msg_type_number_t tcount = 0;
    kern_return_t kr = task_threads(mach_task_self(), &threads, &tcount);
    if (kr != KERN_SUCCESS || !threads) return snap;

    snap.thread_count = tcount;
    mach_port_t main_mach = pthread_mach_thread_np(pthread_main_np() ? pthread_self() : nullptr);
    (void)main_mach;

    double cpu_sum = 0.0;
    if (out_threads) out_threads->reserve(tcount);

    for (mach_msg_type_number_t i = 0; i < tcount; ++i) {
        thread_basic_info_data_t tbi = {};
        mach_msg_type_number_t icnt = THREAD_BASIC_INFO_COUNT;
        if (thread_info(threads[i], THREAD_BASIC_INFO, (thread_info_t)&tbi, &icnt) == KERN_SUCCESS) {
            double pct = 0.0;
            if ((tbi.flags & TH_FLAGS_IDLE) == 0) {
                pct = ((double)tbi.cpu_usage / (double)TH_USAGE_SCALE) * 100.0;
                cpu_sum += pct;
            }
            if (out_threads) {
                ThreadEntry te;
                te.cpu_pct    = pct;
                te.cpu_time_s = (double)tbi.user_time.seconds + (double)tbi.user_time.microseconds / 1e6 +
                                (double)tbi.system_time.seconds + (double)tbi.system_time.microseconds / 1e6;
                te.run_state  = tbi.run_state;
                te.flags      = tbi.flags;

                thread_identifier_info_data_t tid_info = {};
                mach_msg_type_number_t tid_cnt = THREAD_IDENTIFIER_INFO_COUNT;
                if (thread_info(threads[i], THREAD_IDENTIFIER_INFO,
                                (thread_info_t)&tid_info, &tid_cnt) == KERN_SUCCESS) {
                    te.tid = tid_info.thread_id;
                }

                pthread_t pt = pthread_from_mach_thread_np(threads[i]);
                if (pt) {
                    char tname[64] = {};
                    if (pthread_getname_np(pt, tname, sizeof(tname)) == 0 && tname[0] != '\0') {
                        te.name = tname;
                    }
                    if (pthread_main_np() != 0 && pt == pthread_self()) {
                        te.is_main = true;
                    }
                }
                if (te.name.empty() && te.is_main) te.name = "main";
                out_threads->push_back(std::move(te));
            }
        }
        mach_port_deallocate(mach_task_self(), threads[i]);
    }
    vm_deallocate(mach_task_self(), (vm_address_t)threads, (vm_size_t)tcount * sizeof(thread_act_t));
    snap.cpu_pct = cpu_sum;
    return snap;
}

static std::string device_model_string() {
    struct utsname u = {};
    if (uname(&u) == 0) return std::string(u.machine);
    return "iOS";
}

static NSString* safe_nsstring(const std::string& s) {
    if (s.empty()) return @"";
    NSString* str = [[NSString alloc] initWithBytes:s.data()
                                             length:s.size()
                                           encoding:NSUTF8StringEncoding];
    if (!str) {
        str = [[NSString alloc] initWithBytes:s.data()
                                       length:s.size()
                                     encoding:NSISOLatin1StringEncoding];
    }
    return str ?: @"";
}

// Singleton لا يُدمّر أبداً لتجنب Static Destruction Order Fiasco
struct LogEngine {
    std::mutex            mtx;
    std::deque<LogRecord> ring;
    uint64_t              seq         = 0;
    uint64_t              cnt_ok      = 0;
    uint64_t              cnt_wrn     = 0;
    uint64_t              cnt_err     = 0;
    uint64_t              cnt_hok     = 0;
    uint64_t              cnt_dropped_dup = 0;
    uint64_t              generation  = 0;
    struct timespec       t0          = {};
    struct timespec       last_ts     = {};
    std::atomic<bool>     coalesce_on{true};
    std::atomic<bool>     flush_pending{false};
    std::atomic<bool>     ui_installed{false};
    std::atomic<bool>     bootstrap_started{false};
    os_log_t              oslog       = nullptr;

    LogEngine() {
        oslog = os_log_create("com.anohook.hud", "overlay.v25");
    }
};

static LogEngine& engine() {
    static LogEngine* s_instance = new LogEngine();
    return *s_instance;
}

static thread_local bool tl_reentrant_guard = false;

static bool should_forward_repeat_breadcrumb(uint32_t rc) {
    return rc == 1 || rc == 2 || rc == 10 || rc == 50 || (rc % 100 == 0);
}

} // namespace

// إعلانات مسبقة
static void schedule_ui_flush(void);
static void hud_flush_ui_on_main(BOOL force);

static void append_record_internal(int level,
                                   const char* file,
                                   int line,
                                   const char* func,
                                   const char* body_cstr,
                                   bool is_marker) {
    if (tl_reentrant_guard) return;
    tl_reentrant_guard = true;

    struct GuardReset {
        ~GuardReset() { tl_reentrant_guard = false; }
    } reset_guard;

    CrashDiag_EnsureThreadAltStack();

    struct timeval tv = {};
    gettimeofday(&tv, nullptr);
    struct tm tm_now = {};
    localtime_r(&tv.tv_sec, &tm_now);

    uint64_t tid = 0;
    pthread_threadid_np(nullptr, &tid);
    char tname[32] = {};
    pthread_getname_np(pthread_self(), tname, sizeof(tname));

    char tbuf[48];
    if (pthread_main_np() != 0) {
        std::snprintf(tbuf, sizeof(tbuf), "MAIN");
    } else if (tname[0] != '\0') {
        std::snprintf(tbuf, sizeof(tbuf), "T:%04llx/%.10s",
                      (unsigned long long)(tid & 0xFFFF), tname);
    } else {
        std::snprintf(tbuf, sizeof(tbuf), "T:%04llx",
                      (unsigned long long)(tid & 0xFFFF));
    }

    const char* short_file = "";
    if (file && file[0] != '\0') {
        const char* slash = std::strrchr(file, '/');
        short_file = slash ? (slash + 1) : file;
    }

    struct timespec now_mono = {};
    clock_gettime(CLOCK_MONOTONIC, &now_mono);

    const char* safe_body = body_cstr ? body_cstr : "(null)";
    size_t body_len = strnlen(safe_body, kMaxMessageBytes);
    std::string body_str(safe_body, body_len);
    if (body_len == kMaxMessageBytes) {
        body_str.append(" …[truncated]");
    }
    while (!body_str.empty() && (body_str.back() == '\n' || body_str.back() == '\r')) {
        body_str.pop_back();
    }

    std::string func_str = (func && func[0] != '\0') ? func : "";
    uint64_t emitted_seq = 0;
    uint32_t repeat_val  = 1;
    bool forward_bc      = true;

    LogEngine& eng = engine();
    {
        std::lock_guard<std::mutex> lk(eng.mtx);
        if (eng.t0.tv_sec == 0 && eng.t0.tv_nsec == 0) {
            eng.t0 = now_mono;
            eng.last_ts = now_mono;
        }
        double elapsed_s = (now_mono.tv_sec - eng.t0.tv_sec) +
                           (now_mono.tv_nsec - eng.t0.tv_nsec) / 1e9;
        double delta_ms  = ((now_mono.tv_sec - eng.last_ts.tv_sec) * 1000.0) +
                           ((now_mono.tv_nsec - eng.last_ts.tv_nsec) / 1e6);
        eng.last_ts = now_mono;

        bool coalesced = false;
        if (!is_marker && eng.coalesce_on.load(std::memory_order_relaxed) && !eng.ring.empty()) {
            LogRecord& back = eng.ring.back();
            double since_prev = (now_mono.tv_sec - back.last_seen_mono.tv_sec) +
                                (now_mono.tv_nsec - back.last_seen_mono.tv_nsec) / 1e9;
            if (!back.is_marker &&
                since_prev >= 0.0 && since_prev <= kCoalesceWindowSec &&
                back.level == level &&
                back.thread_tag == tbuf &&
                back.func_name == func_str &&
                back.body == body_str) {
                back.repeat_count++;
                back.last_hour      = tm_now.tm_hour;
                back.last_min       = tm_now.tm_min;
                back.last_sec       = tm_now.tm_sec;
                back.last_ms        = (int)(tv.tv_usec / 1000);
                back.last_seen_mono = now_mono;
                back.elapsed_s      = elapsed_s;
                back.delta_ms       = delta_ms;
                repeat_val          = back.repeat_count;
                emitted_seq         = back.seq;
                eng.cnt_dropped_dup++;
                eng.generation++;
                coalesced  = true;
                forward_bc = should_forward_repeat_breadcrumb(repeat_val);
            }
        }

        if (!coalesced) {
            LogRecord rec;
            rec.seq            = ++eng.seq;
            rec.level          = level;
            rec.hour           = rec.last_hour = tm_now.tm_hour;
            rec.min            = rec.last_min  = tm_now.tm_min;
            rec.sec            = rec.last_sec  = tm_now.tm_sec;
            rec.ms             = rec.last_ms   = (int)(tv.tv_usec / 1000);
            rec.elapsed_s      = elapsed_s;
            rec.delta_ms       = delta_ms;
            rec.line           = line;
            rec.repeat_count   = 1;
            rec.is_marker      = is_marker;
            rec.last_seen_mono = now_mono;
            rec.thread_tag     = tbuf;
            rec.file_short     = short_file;
            rec.func_name      = std::move(func_str);
            rec.body           = body_str;

            emitted_seq = rec.seq;
            if (level == HUD_LEVEL_OK)       eng.cnt_ok++;
            else if (level == HUD_LEVEL_WRN) eng.cnt_wrn++;
            else if (level == HUD_LEVEL_ERR) eng.cnt_err++;
            else if (level == HUD_LEVEL_HOK) eng.cnt_hok++;

            eng.ring.push_back(std::move(rec));
            while (eng.ring.size() > kMaxEntries) {
                eng.ring.pop_front();
            }
            eng.generation++;
        }
    }

    if (forward_bc) {
        if (repeat_val > 1) {
            char bc_buf[180];
            std::snprintf(bc_buf, sizeof(bc_buf), "(x%u) %.150s", repeat_val, body_str.c_str());
            CrashDiag_RecordBreadcrumb(emitted_seq, tag_for_level(level), tbuf, bc_buf);
        } else {
            CrashDiag_RecordBreadcrumb(emitted_seq, tag_for_level(level), tbuf, body_str.c_str());
        }
    }

    if (repeat_val == 1 && eng.oslog) {
        os_log_type_t otype = OS_LOG_TYPE_DEFAULT;
        if (level == HUD_LEVEL_ERR)      otype = OS_LOG_TYPE_ERROR;
        else if (level == HUD_LEVEL_DBG) otype = OS_LOG_TYPE_DEBUG;
        os_log_with_type(eng.oslog, otype, "[%{public}s][%{public}s] %{public}s",
                         tag_for_level(level), tbuf, body_str.c_str());
    }

    schedule_ui_flush();
}

static void hud_log_v(int level,
                      const char* file,
                      int line,
                      const char* func,
                      const char* fmt,
                      va_list ap) {
    if (!fmt) {
        append_record_internal(level, file, line, func, "(null)", false);
        return;
    }

    char stack_buf[1024];
    va_list ap_copy;
    va_copy(ap_copy, ap);
    int needed = std::vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);

    if (needed >= 0 && (size_t)needed < sizeof(stack_buf)) {
        va_end(ap_copy);
        append_record_internal(level, file, line, func, stack_buf, false);
        return;
    }

    size_t alloc_size = (needed > 0) ? std::min((size_t)needed + 1, kMaxMessageBytes + 1) : 2048;
    std::string heap_buf(alloc_size, '\0');
    std::vsnprintf(&heap_buf[0], heap_buf.size(), fmt, ap_copy);
    va_end(ap_copy);
    append_record_internal(level, file, line, func, heap_buf.c_str(), false);
}

// --- واجهات C العامة ---

void HUDLog(int level, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    hud_log_v(level, nullptr, 0, nullptr, fmt, ap);
    va_end(ap);
}

void HUDLogEx(int level, const char* file, int line, const char* func, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    hud_log_v(level, file, line, func, fmt, ap);
    va_end(ap);
}

void HUDLogHex(int level, const char* label, const void* data, size_t len) {
    const char* safe_label = label ? label : "HEX";
    if (!data || len == 0) {
        HUDLog(level, "%s: <empty len=%zu>", safe_label, len);
        return;
    }

    size_t capped = std::min(len, kMaxHexBytes);
    const uint8_t* bytes = (const uint8_t*)data;

    std::string out;
    out.reserve(capped * 4 + 128);

    char hdr[128];
    std::snprintf(hdr, sizeof(hdr), "%s (%zu bytes%s):\n",
                  safe_label, len, (len > capped ? ", capped" : ""));
    out.append(hdr);

    for (size_t i = 0; i < capped; i += 16) {
        char line_buf[128];
        int pos = std::snprintf(line_buf, sizeof(line_buf), "  %04zx: ", i);
        for (size_t j = 0; j < 16; j++) {
            if (i + j < capped) {
                pos += std::snprintf(line_buf + pos, sizeof(line_buf) - pos, "%02X ", bytes[i + j]);
            } else {
                pos += std::snprintf(line_buf + pos, sizeof(line_buf) - pos, "   ");
            }
        }
        pos += std::snprintf(line_buf + pos, sizeof(line_buf) - pos, "| ");
        for (size_t j = 0; j < 16 && (i + j) < capped; j++) {
            uint8_t c = bytes[i + j];
            line_buf[pos++] = (c >= 32 && c <= 126) ? (char)c : '.';
        }
        line_buf[pos] = '\0';
        out.append(line_buf);
        if (i + 16 < capped) out.push_back('\n');
    }

    if (len > capped) {
        char tail[64];
        std::snprintf(tail, sizeof(tail), "\n  ... (+%zu more bytes)", len - capped);
        out.append(tail);
    }

    append_record_internal(level, nullptr, 0, nullptr, out.c_str(), false);
}

void HUDLogBacktrace(int level, const char* label, int max_frames) {
    int count = std::max(1, std::min(max_frames, 32));
    void* frames[32];
    int captured = backtrace(frames, count);
    char** syms = backtrace_symbols(frames, captured);

    std::string out = std::string(label ? label : "Backtrace") + ":\n";
    for (int i = 1; i < captured; i++) {
        if (syms && syms[i]) {
            out.append("  ");
            out.append(syms[i]);
        } else {
            char addr[32];
            std::snprintf(addr, sizeof(addr), "  #%d %p", i, frames[i]);
            out.append(addr);
        }
        if (i + 1 < captured) out.push_back('\n');
    }
    if (syms) std::free(syms);

    append_record_internal(level, nullptr, 0, nullptr, out.c_str(), false);
}

// ============================================================================
//  طبقة الواجهة الرسومية (Main Thread Only)
// ============================================================================

static UIFont* hud_mono_font(CGFloat size, BOOL bold) {
    if (bold) {
        return [UIFont fontWithName:@"Menlo-Bold" size:size]
               ?: [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightBold];
    }
    return [UIFont fontWithName:@"Menlo" size:size]
           ?: [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightRegular];
}

static UIColor* hud_color_for_level(int level, bool is_marker) {
    if (is_marker) return [UIColor colorWithRed:0.35 green:0.95 blue:0.90 alpha:1.0];
    switch (level) {
        case HUD_LEVEL_OK:  return [UIColor colorWithRed:0.32 green:0.98 blue:0.55 alpha:1.0];
        case HUD_LEVEL_WRN: return [UIColor colorWithRed:1.00 green:0.84 blue:0.28 alpha:1.0];
        case HUD_LEVEL_ERR: return [UIColor colorWithRed:1.00 green:0.38 blue:0.38 alpha:1.0];
        case HUD_LEVEL_DBG: return [UIColor colorWithRed:0.75 green:0.65 blue:1.00 alpha:1.0];
        case HUD_LEVEL_HOK: return [UIColor colorWithRed:1.00 green:0.62 blue:0.26 alpha:1.0];
        default:            return [UIColor colorWithRed:0.48 green:0.90 blue:1.00 alpha:1.0];
    }
}

static NSAttributedString* format_record_attributed(const LogRecord& rec) {
    static UIFont*  s_reg       = nil;
    static UIFont*  s_bold      = nil;
    static UIColor* s_metaColor = nil;
    static UIColor* s_locColor  = nil;
    static UIColor* s_dupColor  = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        s_reg       = hud_mono_font(9.5, NO);
        s_bold      = hud_mono_font(9.5, YES);
        s_metaColor = [UIColor colorWithWhite:0.56 alpha:1.0];
        s_locColor  = [UIColor colorWithRed:0.52 green:0.76 blue:0.98 alpha:0.95];
        s_dupColor  = [UIColor colorWithRed:1.00 green:0.96 blue:0.60 alpha:1.0];
    });

    UIColor* lvlColor = hud_color_for_level(rec.level, rec.is_marker);
    NSMutableAttributedString* rich = [[NSMutableAttributedString alloc] init];

    NSString* meta = safe_nsstring(rec.formatMeta());
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:meta attributes:@{
        NSFontAttributeName: s_reg,
        NSForegroundColorAttributeName: s_metaColor
    }]];

    NSString* tag = rec.is_marker
        ? @"[MRK] "
        : [NSString stringWithFormat:@"[%s] ", tag_for_level(rec.level)];
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:tag attributes:@{
        NSFontAttributeName: s_bold,
        NSForegroundColorAttributeName: lvlColor
    }]];

    if (rec.repeat_count > 1) {
        NSString* rep = [NSString stringWithFormat:@"[x%u] ", rec.repeat_count];
        [rich appendAttributedString:[[NSAttributedString alloc] initWithString:rep attributes:@{
            NSFontAttributeName: s_bold,
            NSForegroundColorAttributeName: s_dupColor
        }]];
    }

    std::string loc_cpp = rec.formatLoc();
    if (!loc_cpp.empty()) {
        [rich appendAttributedString:[[NSAttributedString alloc] initWithString:safe_nsstring(loc_cpp) attributes:@{
            NSFontAttributeName: s_reg,
            NSForegroundColorAttributeName: s_locColor
        }]];
    }

    NSString* body = safe_nsstring(rec.body);
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:body attributes:@{
        NSFontAttributeName: rec.is_marker ? s_bold : s_reg,
        NSForegroundColorAttributeName: lvlColor
    }]];

    return rich;
}

static NSString* format_record_plain(const LogRecord& rec) {
    std::string s = rec.formatMeta();
    s.append(rec.is_marker ? "[MRK] " : (std::string("[") + tag_for_level(rec.level) + "] "));
    if (rec.repeat_count > 1) {
        char rbuf[24];
        std::snprintf(rbuf, sizeof(rbuf), "[x%u] ", rec.repeat_count);
        s.append(rbuf);
    }
    s.append(rec.formatLoc());
    s.append(rec.body);
    s.push_back('\n');
    return safe_nsstring(s);
}

// --- Weak Proxy لـ CADisplayLink (صفر Retain Cycle) ---

@interface HUDDisplayLinkProxy : NSObject
@property (nonatomic, weak) id target;
@property (nonatomic, assign) SEL selector;
- (instancetype)initWithTarget:(id)target selector:(SEL)selector;
- (void)onTick:(CADisplayLink*)link;
@end

@implementation HUDDisplayLinkProxy
- (instancetype)initWithTarget:(id)target selector:(SEL)selector {
    if ((self = [super init])) {
        _target = target;
        _selector = selector;
    }
    return self;
}
- (void)onTick:(CADisplayLink*)link {
    id tgt = _target;
    if (tgt && [tgt respondsToSelector:_selector]) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Warc-performSelector-leaks"
        [tgt performSelector:_selector withObject:link];
#pragma clang diagnostic pop
    }
}
@end

// --- رسم بياني مصغّر (Memory MB + Frame Jank ms) خفيف الوزن ---

@interface HUDSparklineView : UIView
- (void)pushMemoryMB:(float)memMB maxFrameMs:(float)frameMs;
@end

@implementation HUDSparklineView {
    float  _mem[kSparkSamples];
    float  _frameMs[kSparkSamples];
    size_t _head;
    size_t _count;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.05];
        self.layer.cornerRadius = 3.0;
        self.layer.masksToBounds = YES;
        self.opaque = NO;
        std::memset(_mem, 0, sizeof(_mem));
        std::memset(_frameMs, 0, sizeof(_frameMs));
    }
    return self;
}

- (void)pushMemoryMB:(float)memMB maxFrameMs:(float)frameMs {
    _mem[_head]     = memMB;
    _frameMs[_head] = frameMs;
    _head = (_head + 1) % kSparkSamples;
    if (_count < kSparkSamples) _count++;
    [self setNeedsDisplay];
}

- (void)drawRect:(CGRect)rect {
    if (_count < 2) return;
    CGFloat w = rect.size.width;
    CGFloat h = rect.size.height;

    float minM = _mem[0], maxM = _mem[0];
    size_t start = (_head + kSparkSamples - _count) % kSparkSamples;
    for (size_t i = 0; i < _count; ++i) {
        float v = _mem[(start + i) % kSparkSamples];
        if (i == 0 || v < minM) minM = v;
        if (i == 0 || v > maxM) maxM = v;
    }
    float spanM = MAX(8.0f, (maxM - minM) * 1.15f);
    float baseM = MAX(0.0f, minM - spanM * 0.08f);

    // أعمدة قفزات الإطار (Frame Stall): أصفر فوق 25ms وأحمر فوق 50ms
    CGFloat stepX = w / (CGFloat)(kSparkSamples - 1);
    for (size_t i = 0; i < _count; ++i) {
        float fm = _frameMs[(start + i) % kSparkSamples];
        if (fm < 22.0f) continue;
        CGFloat x = (CGFloat)(kSparkSamples - _count + i) * stepX;
        CGFloat barH = MIN(h, (CGFloat)(fm / 100.0f) * h);
        UIColor* barCol = (fm >= 50.0f)
            ? [UIColor colorWithRed:1.0 green:0.32 blue:0.32 alpha:0.65]
            : [UIColor colorWithRed:1.0 green:0.80 blue:0.25 alpha:0.45];
        [barCol setFill];
        UIRectFillUsingBlendMode(CGRectMake(x - 0.8, h - barH, 1.8, barH), kCGBlendModeNormal);
    }

    // خط الذاكرة الفيزيائية (Cyan)
    UIBezierPath* path = [UIBezierPath bezierPath];
    path.lineWidth = 1.2;
    for (size_t i = 0; i < _count; ++i) {
        float v = _mem[(start + i) % kSparkSamples];
        CGFloat x = (CGFloat)(kSparkSamples - _count + i) * stepX;
        CGFloat ny = (CGFloat)((v - baseM) / spanM);
        ny = MAX(0.05, MIN(0.95, ny));
        CGFloat y = h - (ny * h);
        if (i == 0) [path moveToPoint:CGPointMake(x, y)];
        else        [path addLineToPoint:CGPointMake(x, y)];
    }
    [[UIColor colorWithRed:0.30 green:0.88 blue:1.0 alpha:0.95] setStroke];
    [path stroke];
}

@end

// --- خلية الجدول مع شريط خطورة جانبي لوني ---

@interface HUDLogCell : UITableViewCell
@property (nonatomic, strong) UIView*  stripeView;
@property (nonatomic, strong) UILabel* logLabel;
@end

@implementation HUDLogCell
- (instancetype)initWithStyle:(UITableViewCellStyle)style reuseIdentifier:(NSString*)reuseIdentifier {
    if ((self = [super initWithStyle:style reuseIdentifier:reuseIdentifier])) {
        self.backgroundColor = [UIColor clearColor];
        self.contentView.backgroundColor = [UIColor clearColor];
        self.selectionStyle = UITableViewCellSelectionStyleNone;

        _stripeView = [[UIView alloc] init];
        _stripeView.translatesAutoresizingMaskIntoConstraints = NO;
        [self.contentView addSubview:_stripeView];

        _logLabel = [[UILabel alloc] init];
        _logLabel.translatesAutoresizingMaskIntoConstraints = NO;
        _logLabel.numberOfLines = 0;
        _logLabel.lineBreakMode = NSLineBreakByCharWrapping;
        [self.contentView addSubview:_logLabel];

        [NSLayoutConstraint activateConstraints:@[
            [_stripeView.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:2.0],
            [_stripeView.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:1.5],
            [_stripeView.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-1.5],
            [_stripeView.widthAnchor constraintEqualToConstant:2.0],

            [_logLabel.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:1.5],
            [_logLabel.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-1.5],
            [_logLabel.leadingAnchor constraintEqualToAnchor:_stripeView.trailingAnchor constant:4.0],
            [_logLabel.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-6.0],
        ]];
    }
    return self;
}
@end

// --- نافذة شفافة تمرّر اللمسات للتطبيق بالخلف ---

@interface HUDPassthroughWindow : UIWindow
@end

@implementation HUDPassthroughWindow
- (UIView*)hitTest:(CGPoint)point withEvent:(UIEvent*)event {
    UIView* hit = [super hitTest:point withEvent:event];
    if (hit == self || hit == self.rootViewController.view) {
        return nil;
    }
    return hit;
}
@end

// --- المتحكم الرئيسي ---

@interface HUDRootViewController : UIViewController <UITableViewDataSource, UITableViewDelegate, UITextFieldDelegate, UIScrollViewDelegate>
@property (nonatomic, strong) UIView*             container;
@property (nonatomic, strong) UILabel*            titleLabel;
@property (nonatomic, strong) HUDSparklineView*   sparkline;
@property (nonatomic, strong) UILabel*            telemetryLabel;
@property (nonatomic, strong) UILabel*            toastLabel;
@property (nonatomic, strong) UITableView*        tableView;
@property (nonatomic, strong) UITextField*        searchField;
@property (nonatomic, strong) UIButton*           floatingBtn;
@property (nonatomic, strong) UIButton*           jumpBtn;
@property (nonatomic, strong) UIButton*           pauseBtn;
@property (nonatomic, strong) UIButton*           dupBtn;       // لا يبدأ بـ copy (ARC)
@property (nonatomic, strong) UIButton*           exportBtn;
@property (nonatomic, strong) UIButton*           diagToggleBtn;
@property (nonatomic, strong) UIButton*           dedupBtn;
@property (nonatomic, strong) UIButton*           alphaBtn;
@property (nonatomic, strong) UIScrollView*       chipScroll;
@property (nonatomic, strong) UIScrollView*       diagDrawer;
@property (nonatomic, strong) NSLayoutConstraint* diagHeightConstraint;
@property (nonatomic, strong) NSArray<UIButton*>* chipButtons;
@property (nonatomic, strong) CADisplayLink*      displayLink;
@property (nonatomic, weak)   UIWindow*           previousKeyWindow;

@property (nonatomic, assign) HUDChannelMode      channelMode;
@property (nonatomic, assign) BOOL                autoScroll;
@property (nonatomic, assign) BOOL                diagExpanded;
@property (nonatomic, assign) uint64_t            lastRenderedGen;

- (void)refreshFromEngineForce:(BOOL)force;
- (void)setOverlayVisible:(BOOL)visible;
@end

@implementation HUDRootViewController {
    std::vector<LogRecord>  _visible;
    std::vector<QueryToken> _queryTokens;
    NSRegularExpression*    _queryRegex;
    BOOL                    _queryRegexInvalid;
    BOOL                    _initializedLayout;
    BOOL                    _programmaticScroll;
    uint32_t                _unreadCount;
    uint64_t                _lastSeenVisibleSeq;
    uint32_t                _markerSeq;
    double                  _lastMarkerElapsed;
    double                  _lastMarkerMemMB;
    int                     _alphaPresetIdx;

    // عدّادات Telemetry و FPS
    CFTimeInterval          _lastTickTs;
    CFTimeInterval          _windowStartTs;
    uint32_t                _frameCount;
    float                   _maxFrameMs;
    double                  _lastFPS;
    uint64_t                _prevSampleSeq;
    uint32_t                _sampleTickDiv;
    TelemetrySnapshot       _lastSnap;
}

- (instancetype)init {
    if ((self = [super init])) {
        _channelMode       = HUDChanAll;
        _autoScroll        = YES;
        _lastRenderedGen   = UINT64_MAX;
        _alphaPresetIdx    = 0;
        _lastMarkerMemMB   = current_memory_mb();
    }
    return self;
}

- (void)dealloc {
    [self.displayLink invalidate];
    self.displayLink = nil;
}

- (BOOL)shouldAutorotate { return YES; }
- (UIInterfaceOrientationMask)supportedInterfaceOrientations { return UIInterfaceOrientationMaskAll; }
- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor clearColor];
    [self setupViews];
    [self startDisplayTelemetry];
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    if (!_initializedLayout && CGRectGetWidth(self.view.bounds) > 50.0) {
        _initializedLayout = YES;
        UIEdgeInsets safe = self.view.safeAreaInsets;
        CGFloat maxW = CGRectGetWidth(self.view.bounds) - safe.left - safe.right - 16.0;
        CGFloat maxH = CGRectGetHeight(self.view.bounds) - safe.top - safe.bottom - 24.0;
        CGFloat w = MAX(kMinOverlayWidth, MIN(kDefaultWidth, maxW));
        CGFloat h = MAX(kMinOverlayHeight, MIN(kDefaultHeight, maxH));
        self.container.frame = CGRectMake(safe.left + 8.0, safe.top + 8.0, w, h);
        self.floatingBtn.frame = CGRectMake(CGRectGetWidth(self.view.bounds) - safe.right - kBubbleWidth - 10.0,
                                            safe.top + 12.0,
                                            kBubbleWidth,
                                            kBubbleHeight);
    } else {
        [self clampFramesToBounds];
    }
}

- (void)clampFramesToBounds {
    CGRect b = self.view.bounds;
    if (CGRectIsEmpty(b)) return;
    UIEdgeInsets safe = self.view.safeAreaInsets;

    CGRect cf = self.container.frame;
    CGFloat maxW = MAX(kMinOverlayWidth, b.size.width - safe.left - safe.right - 8.0);
    CGFloat maxH = MAX(kMinOverlayHeight, b.size.height - safe.top - safe.bottom - 8.0);
    cf.size.width  = MIN(MAX(cf.size.width, kMinOverlayWidth), maxW);
    cf.size.height = MIN(MAX(cf.size.height, kMinOverlayHeight), maxH);
    cf.origin.x = MAX(safe.left + 4.0, MIN(b.size.width - safe.right - cf.size.width - 4.0, cf.origin.x));
    cf.origin.y = MAX(safe.top + 4.0,  MIN(b.size.height - safe.bottom - kHeaderHeight - 4.0, cf.origin.y));
    self.container.frame = cf;

    CGRect bf = self.floatingBtn.frame;
    bf.origin.x = MAX(safe.left + 4.0, MIN(b.size.width - safe.right - bf.size.width - 4.0, bf.origin.x));
    bf.origin.y = MAX(safe.top + 4.0,  MIN(b.size.height - safe.bottom - bf.size.height - 4.0, bf.origin.y));
    self.floatingBtn.frame = bf;
}

- (UIButton*)makeBtn:(NSString*)title action:(SEL)action width:(CGFloat)w fontSize:(CGFloat)fs {
    UIButton* btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    btn.backgroundColor = [UIColor colorWithRed:0.10 green:0.16 blue:0.24 alpha:0.92];
    btn.layer.cornerRadius = 4.5;
    btn.layer.borderWidth = 0.7;
    btn.layer.borderColor = [UIColor colorWithRed:0.30 green:0.80 blue:1.00 alpha:0.48].CGColor;
    btn.titleLabel.font = hud_mono_font(fs, YES);
    [btn setTitle:title forState:UIControlStateNormal];
    [btn setTitleColor:[UIColor colorWithRed:0.86 green:0.96 blue:1.00 alpha:1.0] forState:UIControlStateNormal];
    [btn addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    if (w > 0) {
        [btn.widthAnchor constraintEqualToConstant:w].active = YES;
    }
    return btn;
}

- (void)setupViews {
    // الحاوية الرئيسية
    UIView* container = [[UIView alloc] initWithFrame:CGRectMake(8, 48, kDefaultWidth, kDefaultHeight)];
    container.backgroundColor = [UIColor colorWithRed:0.03 green:0.04 blue:0.07 alpha:0.90];
    container.layer.cornerRadius = 10.0;
    container.layer.borderWidth = 1.0;
    container.layer.borderColor = [UIColor colorWithRed:0.28 green:0.78 blue:1.00 alpha:0.55].CGColor;
    container.layer.masksToBounds = YES;
    [self.view addSubview:container];
    self.container = container;

    // 1) الشريط العلوي (قابل للسحب)
    UIView* header = [[UIView alloc] init];
    header.translatesAutoresizingMaskIntoConstraints = NO;
    header.backgroundColor = [UIColor colorWithRed:0.06 green:0.10 blue:0.16 alpha:0.96];
    [header addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPanContainer:)]];
    [container addSubview:header];

    UILabel* title = [[UILabel alloc] init];
    title.translatesAutoresizingMaskIntoConstraints = NO;
    title.text = @"AnoHook HUD v25";
    title.textColor = [UIColor colorWithWhite:0.94 alpha:1.0];
    title.font = hud_mono_font(9.2, YES);
    title.adjustsFontSizeToFitWidth = YES;
    title.minimumScaleFactor = 0.65;
    [header addSubview:title];
    self.titleLabel = title;

    UIButton* alphaBtn = [self makeBtn:@"α" action:@selector(onCycleAlpha) width:24.0 fontSize:10.0];
    UIButton* diagBtn  = [self makeBtn:@"DIAG" action:@selector(onToggleDiag) width:38.0 fontSize:8.5];
    UIButton* minBtn   = [self makeBtn:@"—" action:@selector(onMinimize) width:26.0 fontSize:10.0];
    self.alphaBtn      = alphaBtn;
    self.diagToggleBtn = diagBtn;
    [header addSubview:alphaBtn];
    [header addSubview:diagBtn];
    [header addSubview:minBtn];

    // 2) شريط القياس الحي + Sparkline
    UIView* telemBar = [[UIView alloc] init];
    telemBar.translatesAutoresizingMaskIntoConstraints = NO;
    telemBar.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.10 alpha:0.92];
    [container addSubview:telemBar];

    HUDSparklineView* spark = [[HUDSparklineView alloc] initWithFrame:CGRectZero];
    spark.translatesAutoresizingMaskIntoConstraints = NO;
    [telemBar addSubview:spark];
    self.sparkline = spark;

    UILabel* tlbl = [[UILabel alloc] init];
    tlbl.translatesAutoresizingMaskIntoConstraints = NO;
    tlbl.font = hud_mono_font(8.8, NO);
    tlbl.textColor = [UIColor colorWithRed:0.72 green:0.90 blue:0.98 alpha:0.95];
    tlbl.adjustsFontSizeToFitWidth = YES;
    tlbl.minimumScaleFactor = 0.7;
    tlbl.text = @"--fps · --%cpu · --MB · --th · 0/s";
    [telemBar addSubview:tlbl];
    self.telemetryLabel = tlbl;

    // 3) شريط وسوم القنوات القابل للتمرير أفقياً
    UIScrollView* chipScroll = [[UIScrollView alloc] init];
    chipScroll.translatesAutoresizingMaskIntoConstraints = NO;
    chipScroll.backgroundColor = [UIColor colorWithRed:0.035 green:0.05 blue:0.085 alpha:0.94];
    chipScroll.showsHorizontalScrollIndicator = NO;
    [container addSubview:chipScroll];
    self.chipScroll = chipScroll;

    UIStackView* chipStack = [[UIStackView alloc] init];
    chipStack.translatesAutoresizingMaskIntoConstraints = NO;
    chipStack.axis = UILayoutConstraintAxisHorizontal;
    chipStack.spacing = 4.0;
    [chipScroll addSubview:chipStack];

    NSMutableArray<UIButton*>* cbtns = [NSMutableArray arrayWithCapacity:HUDChanCount];
    for (int i = 0; i < HUDChanCount; ++i) {
        UIButton* cb = [self makeBtn:safe_nsstring(chan_title((HUDChannelMode)i))
                              action:@selector(onChipTapped:) width:0 fontSize:8.5];
        cb.tag = i;
        cb.contentEdgeInsets = UIEdgeInsetsMake(0, 7, 0, 7);
        [cb.heightAnchor constraintEqualToConstant:18.0].active = YES;
        [chipStack addArrangedSubview:cb];
        [cbtns addObject:cb];
    }
    self.chipButtons = cbtns;
    [self updateChipStyles];

    // 4) شريط البحث والأزرار الأساسية
    UIView* toolbar = [[UIView alloc] init];
    toolbar.translatesAutoresizingMaskIntoConstraints = NO;
    toolbar.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.10 alpha:0.94];
    [container addSubview:toolbar];

    UITextField* search = [[UITextField alloc] init];
    search.translatesAutoresizingMaskIntoConstraints = NO;
    search.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.08];
    search.layer.cornerRadius = 4.5;
    search.layer.borderWidth = 0.7;
    search.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.14].CGColor;
    search.font = hud_mono_font(9.5, NO);
    search.textColor = [UIColor whiteColor];
    search.tintColor = [UIColor colorWithRed:0.30 green:0.85 blue:1.0 alpha:1.0];
    search.autocorrectionType = UITextAutocorrectionTypeNo;
    search.autocapitalizationType = UITextAutocapitalizationTypeNone;
    search.clearButtonMode = UITextFieldViewModeWhileEditing;
    search.returnKeyType = UIReturnKeyDone;
    search.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 6, 1)];
    search.leftViewMode = UITextFieldViewModeAlways;
    search.attributedPlaceholder = [[NSAttributedString alloc] initWithString:@"t:MAIN -dbg /re/"
        attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:0.52 alpha:1.0]}];
    search.delegate = self;
    [search addTarget:self action:@selector(onSearchChanged:) forControlEvents:UIControlEventEditingChanged];
    [toolbar addSubview:search];
    self.searchField = search;

    UIButton* clrBtn = [self makeBtn:@"CLR" action:@selector(onClear) width:0 fontSize:8.5];
    UIButton* cpyBtn = [self makeBtn:@"CPY" action:@selector(onCopy)  width:0 fontSize:8.5];
    UIButton* expBtn = [self makeBtn:@"EXP" action:@selector(onExport) width:0 fontSize:8.5];
    UIButton* pauBtn = [self makeBtn:@"⏸"   action:@selector(onPause) width:0 fontSize:9.5];
    self.dupBtn    = cpyBtn;
    self.exportBtn = expBtn;
    self.pauseBtn  = pauBtn;

    UIStackView* btnStack = [[UIStackView alloc] initWithArrangedSubviews:@[clrBtn, cpyBtn, expBtn, pauBtn]];
    btnStack.translatesAutoresizingMaskIntoConstraints = NO;
    btnStack.axis = UILayoutConstraintAxisHorizontal;
    btnStack.spacing = 3.5;
    btnStack.distribution = UIStackViewDistributionFillEqually;
    [toolbar addSubview:btnStack];

    // 5) درج الأدوات التشخيصية القابل للطي (مربوط مباشرة بـ crash_diagnostics v25)
    UIScrollView* diagDrawer = [[UIScrollView alloc] init];
    diagDrawer.translatesAutoresizingMaskIntoConstraints = NO;
    diagDrawer.backgroundColor = [UIColor colorWithRed:0.06 green:0.04 blue:0.10 alpha:0.95];
    diagDrawer.showsHorizontalScrollIndicator = NO;
    diagDrawer.clipsToBounds = YES;
    [container addSubview:diagDrawer];
    self.diagDrawer = diagDrawer;

    UIStackView* diagStack = [[UIStackView alloc] init];
    diagStack.translatesAutoresizingMaskIntoConstraints = NO;
    diagStack.axis = UILayoutConstraintAxisHorizontal;
    diagStack.spacing = 4.0;
    [diagDrawer addSubview:diagStack];

    auto addDiagBtn = ^UIButton*(NSString* t, SEL sel, UIColor* borderCol) {
        UIButton* b = [self makeBtn:t action:sel width:0 fontSize:8.5];
        b.contentEdgeInsets = UIEdgeInsetsMake(0, 7, 0, 7);
        b.layer.borderColor = borderCol.CGColor;
        [b.heightAnchor constraintEqualToConstant:19.0].active = YES;
        [diagStack addArrangedSubview:b];
        return b;
    };

    UIColor* colMachO = [UIColor colorWithRed:1.00 green:0.62 blue:0.26 alpha:0.75];
    UIColor* colDiag  = [UIColor colorWithRed:0.35 green:0.88 blue:1.00 alpha:0.75];
    UIColor* colWarn  = [UIColor colorWithRed:1.00 green:0.82 blue:0.28 alpha:0.75];
    UIColor* colMark  = [UIColor colorWithRed:0.35 green:0.95 blue:0.85 alpha:0.75];

    addDiagBtn(@"MACHO", @selector(onDiagMachO),        colMachO);
    addDiagBtn(@"INSP",  @selector(onDiagInspectImage), colMachO);
    addDiagBtn(@"SDK",   @selector(onDiagSDK),          colDiag);
    addDiagBtn(@"PORTS", @selector(onDiagPorts),        colWarn);
    addDiagBtn(@"THRD",  @selector(onDiagThreads),      colDiag);
    addDiagBtn(@"SNAP",  @selector(onDiagSnapshot),     colDiag);
    addDiagBtn(@"MARK",  @selector(onDiagMarker),       colMark);
    self.dedupBtn = addDiagBtn(@"DEDUP:ON", @selector(onDiagToggleDedup), colMark);
    addDiagBtn(@"JSONL", @selector(onExportJSONL),      colWarn);

    // 6) جدول السجلات
    UITableView* tv = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.backgroundColor = [UIColor clearColor];
    tv.separatorStyle = UITableViewCellSeparatorStyleNone;
    tv.dataSource = self;
    tv.delegate = self;
    tv.rowHeight = UITableViewAutomaticDimension;
    tv.estimatedRowHeight = 28.0;
    tv.indicatorStyle = UIScrollViewIndicatorStyleWhite;
    tv.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    [tv registerClass:[HUDLogCell class] forCellReuseIdentifier:@"HUDLogCell"];

    UILongPressGestureRecognizer* lp = [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(onLongPressTable:)];
    lp.minimumPressDuration = 0.4;
    [tv addGestureRecognizer:lp];
    [container addSubview:tv];
    self.tableView = tv;

    // 7) زر القفز للأسفل عند إيقاف التمرير التلقائي
    UIButton* jumpBtn = [self makeBtn:@"↓" action:@selector(onJumpBottom) width:0 fontSize:9.5];
    jumpBtn.contentEdgeInsets = UIEdgeInsetsMake(0, 8, 0, 8);
    jumpBtn.backgroundColor = [UIColor colorWithRed:0.08 green:0.25 blue:0.38 alpha:0.94];
    jumpBtn.layer.cornerRadius = 11.0;
    jumpBtn.hidden = YES;
    [container addSubview:jumpBtn];
    self.jumpBtn = jumpBtn;

    // 8) مقبض تغيير الحجم
    UILabel* resizeGrip = [[UILabel alloc] init];
    resizeGrip.translatesAutoresizingMaskIntoConstraints = NO;
    resizeGrip.text = @"◢";
    resizeGrip.textAlignment = NSTextAlignmentCenter;
    resizeGrip.font = [UIFont systemFontOfSize:12.0];
    resizeGrip.textColor = [UIColor colorWithRed:0.35 green:0.85 blue:1.0 alpha:0.85];
    resizeGrip.userInteractionEnabled = YES;
    [resizeGrip addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onResizePan:)]];
    [container addSubview:resizeGrip];

    // 9) Toast مؤقت
    UILabel* toast = [[UILabel alloc] init];
    toast.translatesAutoresizingMaskIntoConstraints = NO;
    toast.backgroundColor = [UIColor colorWithRed:0.08 green:0.22 blue:0.34 alpha:0.96];
    toast.textColor = [UIColor whiteColor];
    toast.font = hud_mono_font(9.5, YES);
    toast.textAlignment = NSTextAlignmentCenter;
    toast.layer.cornerRadius = 6.0;
    toast.layer.masksToBounds = YES;
    toast.alpha = 0.0;
    [container addSubview:toast];
    self.toastLabel = toast;

    self.diagHeightConstraint = [diagDrawer.heightAnchor constraintEqualToConstant:0.0];

    [NSLayoutConstraint activateConstraints:@[
        // Header
        [header.topAnchor constraintEqualToAnchor:container.topAnchor],
        [header.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [header.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [header.heightAnchor constraintEqualToConstant:kHeaderHeight],

        [minBtn.trailingAnchor constraintEqualToAnchor:header.trailingAnchor constant:-5.0],
        [minBtn.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [minBtn.heightAnchor constraintEqualToConstant:21.0],

        [diagBtn.trailingAnchor constraintEqualToAnchor:minBtn.leadingAnchor constant:-4.0],
        [diagBtn.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [diagBtn.heightAnchor constraintEqualToConstant:21.0],

        [alphaBtn.trailingAnchor constraintEqualToAnchor:diagBtn.leadingAnchor constant:-4.0],
        [alphaBtn.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [alphaBtn.heightAnchor constraintEqualToConstant:21.0],

        [title.leadingAnchor constraintEqualToAnchor:header.leadingAnchor constant:7.0],
        [title.trailingAnchor constraintEqualToAnchor:alphaBtn.leadingAnchor constant:-5.0],
        [title.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],

        // Telemetry strip
        [telemBar.topAnchor constraintEqualToAnchor:header.bottomAnchor],
        [telemBar.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [telemBar.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [telemBar.heightAnchor constraintEqualToConstant:kTelemetryHeight],

        [spark.leadingAnchor constraintEqualToAnchor:telemBar.leadingAnchor constant:6.0],
        [spark.centerYAnchor constraintEqualToAnchor:telemBar.centerYAnchor],
        [spark.widthAnchor constraintEqualToConstant:78.0],
        [spark.heightAnchor constraintEqualToConstant:17.0],

        [tlbl.leadingAnchor constraintEqualToAnchor:spark.trailingAnchor constant:6.0],
        [tlbl.trailingAnchor constraintEqualToAnchor:telemBar.trailingAnchor constant:-6.0],
        [tlbl.centerYAnchor constraintEqualToAnchor:telemBar.centerYAnchor],

        // Channel chips
        [chipScroll.topAnchor constraintEqualToAnchor:telemBar.bottomAnchor],
        [chipScroll.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [chipScroll.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [chipScroll.heightAnchor constraintEqualToConstant:kChipBarHeight],

        [chipStack.leadingAnchor constraintEqualToAnchor:chipScroll.contentLayoutGuide.leadingAnchor constant:6.0],
        [chipStack.trailingAnchor constraintEqualToAnchor:chipScroll.contentLayoutGuide.trailingAnchor constant:-6.0],
        [chipStack.topAnchor constraintEqualToAnchor:chipScroll.frameLayoutGuide.topAnchor constant:3.0],
        [chipStack.bottomAnchor constraintEqualToAnchor:chipScroll.frameLayoutGuide.bottomAnchor constant:-3.0],

        // Toolbar
        [toolbar.topAnchor constraintEqualToAnchor:chipScroll.bottomAnchor],
        [toolbar.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [toolbar.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [toolbar.heightAnchor constraintEqualToConstant:kToolbarHeight],

        [btnStack.trailingAnchor constraintEqualToAnchor:toolbar.trailingAnchor constant:-6.0],
        [btnStack.centerYAnchor constraintEqualToAnchor:toolbar.centerYAnchor],
        [btnStack.widthAnchor constraintEqualToConstant:134.0],
        [btnStack.heightAnchor constraintEqualToConstant:21.0],

        [search.leadingAnchor constraintEqualToAnchor:toolbar.leadingAnchor constant:6.0],
        [search.trailingAnchor constraintEqualToAnchor:btnStack.leadingAnchor constant:-5.0],
        [search.centerYAnchor constraintEqualToAnchor:toolbar.centerYAnchor],
        [search.heightAnchor constraintEqualToConstant:21.0],

        // Collapsible DIAG Drawer
        [diagDrawer.topAnchor constraintEqualToAnchor:toolbar.bottomAnchor],
        [diagDrawer.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [diagDrawer.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        self.diagHeightConstraint,

        [diagStack.leadingAnchor constraintEqualToAnchor:diagDrawer.contentLayoutGuide.leadingAnchor constant:6.0],
        [diagStack.trailingAnchor constraintEqualToAnchor:diagDrawer.contentLayoutGuide.trailingAnchor constant:-6.0],
        [diagStack.centerYAnchor constraintEqualToAnchor:diagDrawer.frameLayoutGuide.centerYAnchor],

        // Table
        [tv.topAnchor constraintEqualToAnchor:diagDrawer.bottomAnchor constant:2.0],
        [tv.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [tv.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [tv.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-2.0],

        // Jump-bottom pill
        [jumpBtn.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-26.0],
        [jumpBtn.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-8.0],
        [jumpBtn.heightAnchor constraintEqualToConstant:22.0],

        // Resize grip
        [resizeGrip.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-1.0],
        [resizeGrip.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-1.0],
        [resizeGrip.widthAnchor constraintEqualToConstant:24.0],
        [resizeGrip.heightAnchor constraintEqualToConstant:24.0],

        // Toast
        [toast.centerXAnchor constraintEqualToAnchor:container.centerXAnchor],
        [toast.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-10.0],
        [toast.heightAnchor constraintEqualToConstant:22.0],
        [toast.widthAnchor constraintGreaterThanOrEqualToConstant:110.0],
    ]];

    // الزر العائم عند التصغير
    UIButton* bubble = [UIButton buttonWithType:UIButtonTypeCustom];
    bubble.frame = CGRectMake(12, 60, kBubbleWidth, kBubbleHeight);
    bubble.backgroundColor = [UIColor colorWithRed:0.05 green:0.10 blue:0.18 alpha:0.94];
    bubble.layer.cornerRadius = kBubbleHeight / 2.0;
    bubble.layer.borderWidth = 1.2;
    bubble.layer.borderColor = [UIColor colorWithRed:0.30 green:0.82 blue:1.00 alpha:0.85].CGColor;
    bubble.titleLabel.font = hud_mono_font(9.5, YES);
    [bubble setTitle:@"LOG" forState:UIControlStateNormal];
    [bubble setTitleColor:[UIColor colorWithRed:0.75 green:0.96 blue:1.00 alpha:1.0] forState:UIControlStateNormal];
    bubble.hidden = YES;
    [bubble addTarget:self action:@selector(onRestore) forControlEvents:UIControlEventTouchUpInside];
    [bubble addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPanBubble:)]];
    [self.view addSubview:bubble];
    self.floatingBtn = bubble;
}

- (void)startDisplayTelemetry {
    HUDDisplayLinkProxy* proxy = [[HUDDisplayLinkProxy alloc] initWithTarget:self selector:@selector(onDisplayLinkTick:)];
    CADisplayLink* link = [CADisplayLink displayLinkWithTarget:proxy selector:@selector(onTick:)];
    [link addToRunLoop:NSRunLoop.mainRunLoop forMode:NSRunLoopCommonModes];
    self.displayLink = link;
}

- (void)onDisplayLinkTick:(CADisplayLink*)link {
    CFTimeInterval ts = link.timestamp;
    if (_lastTickTs > 0.0) {
        float frameMs = (float)((ts - _lastTickTs) * 1000.0);
        if (frameMs > _maxFrameMs) _maxFrameMs = frameMs;
    }
    _lastTickTs = ts;
    _frameCount++;

    if (_windowStartTs <= 0.0) {
        _windowStartTs = ts;
        return;
    }
    CFTimeInterval dt = ts - _windowStartTs;
    if (dt < 0.5) return;

    _lastFPS = (double)_frameCount / dt;
    float peakMs = _maxFrameMs;
    _frameCount = 0;
    _maxFrameMs = 0.0f;
    _windowStartTs = ts;

    // أخذ عيّنة الخيوط/CPU كل 1 ثانية (كل دورتين) لضمان شبه صفر حمل
    bool fullSample = ((_sampleTickDiv++ & 1U) == 0U);
    TelemetrySnapshot snap = sample_telemetry(fullSample, nullptr);
    if (!fullSample) {
        snap.cpu_pct      = _lastSnap.cpu_pct;
        snap.thread_count = _lastSnap.thread_count;
    }
    _lastSnap = snap;

    uint64_t curSeq = 0;
    {
        LogEngine& eng = engine();
        std::lock_guard<std::mutex> lk(eng.mtx);
        curSeq = eng.seq;
    }
    double rate = (_prevSampleSeq == 0 || curSeq < _prevSampleSeq) ? 0.0 : ((double)(curSeq - _prevSampleSeq) / dt);
    _prevSampleSeq = curSeq;

    if (!self.container.hidden) {
        [self.sparkline pushMemoryMB:(float)snap.mem_mb maxFrameMs:peakMs];
        NSString* avStr = (snap.avail_mb >= 0.0)
            ? [NSString stringWithFormat:@"av:%.0f", snap.avail_mb]
            : @"av:?";
        self.telemetryLabel.text = [NSString stringWithFormat:
            @"%.0ffps · %.0f%%cpu · %.0fMB(%@) · %uth · %.0f/s",
            _lastFPS, snap.cpu_pct, snap.mem_mb, avStr, snap.thread_count, rate];
    }
}

- (void)updateChipStyles {
    for (UIButton* btn in self.chipButtons) {
        BOOL active = (btn.tag == (NSInteger)self.channelMode);
        if (active) {
            btn.backgroundColor = [UIColor colorWithRed:0.18 green:0.52 blue:0.78 alpha:0.95];
            btn.layer.borderColor = [UIColor colorWithRed:0.45 green:0.92 blue:1.0 alpha:0.95].CGColor;
            [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        } else {
            btn.backgroundColor = [UIColor colorWithRed:0.08 green:0.12 blue:0.18 alpha:0.88];
            btn.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.18].CGColor;
            [btn setTitleColor:[UIColor colorWithWhite:0.75 alpha:1.0] forState:UIControlStateNormal];
        }
    }
}

- (void)showToast:(NSString*)msg {
    self.toastLabel.text = [NSString stringWithFormat:@"  %@  ", msg];
    [UIView animateWithDuration:0.14 animations:^{
        self.toastLabel.alpha = 1.0;
    } completion:^(BOOL finished) {
        (void)finished;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(950 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            [UIView animateWithDuration:0.22 animations:^{
                self.toastLabel.alpha = 0.0;
            }];
        });
    }];
}

- (void)updateJumpBadge {
    if (self.autoScroll) {
        self.jumpBtn.hidden = YES;
        _unreadCount = 0;
        return;
    }
    self.jumpBtn.hidden = NO;
    NSString* t = (_unreadCount > 0)
        ? [NSString stringWithFormat:@"↓ %u", _unreadCount]
        : @"↓";
    [self.jumpBtn setTitle:t forState:UIControlStateNormal];
}

- (BOOL)recordMatchesActiveQuery:(const LogRecord&)rec {
    if (!rec_matches_channel(rec, self.channelMode)) return false;
    if (_queryRegex) {
        NSString* s = safe_nsstring(rec.body);
        NSRange full = NSMakeRange(0, s.length);
        if ([_queryRegex numberOfMatchesInString:s options:0 range:full] == 0) {
            return false;
        }
        return true;
    }
    return rec_matches_tokens(rec, _queryTokens);
}

- (void)refreshFromEngineForce:(BOOL)force {
    LogEngine& eng = engine();

    uint64_t total = 0, ok = 0, wrn = 0, err = 0, hok = 0, dup = 0, gen = 0;
    std::vector<LogRecord> snapshot;

    {
        std::lock_guard<std::mutex> lk(eng.mtx);
        gen = eng.generation;
        if (!force && gen == self.lastRenderedGen) return;
        total = eng.seq;
        ok    = eng.cnt_ok;
        wrn   = eng.cnt_wrn;
        err   = eng.cnt_err;
        hok   = eng.cnt_hok;
        dup   = eng.cnt_dropped_dup;
        snapshot.assign(eng.ring.begin(), eng.ring.end());
    }

    self.lastRenderedGen = gen;

    _visible.clear();
    _visible.reserve(snapshot.size());
    uint64_t newestSeq = 0;
    uint32_t newlyAdded = 0;
    for (auto& rec : snapshot) {
        if (![self recordMatchesActiveQuery:rec]) continue;
        if (rec.seq > newestSeq) newestSeq = rec.seq;
        if (!self.autoScroll && _lastSeenVisibleSeq > 0 && rec.seq > _lastSeenVisibleSeq) {
            newlyAdded++;
        }
        _visible.push_back(std::move(rec));
    }
    if (self.autoScroll) {
        _lastSeenVisibleSeq = newestSeq;
        _unreadCount = 0;
    } else if (newlyAdded > 0) {
        _unreadCount += newlyAdded;
        _lastSeenVisibleSeq = std::max(_lastSeenVisibleSeq, newestSeq);
    }

    if (dup > 0) {
        self.titleLabel.text = [NSString stringWithFormat:
            @"#%llu(%zu) O:%llu W:%llu E:%llu H:%llu ~%llu",
            (unsigned long long)total, _visible.size(),
            (unsigned long long)ok, (unsigned long long)wrn,
            (unsigned long long)err, (unsigned long long)hok,
            (unsigned long long)dup];
    } else {
        self.titleLabel.text = [NSString stringWithFormat:
            @"#%llu(%zu) O:%llu W:%llu E:%llu H:%llu",
            (unsigned long long)total, _visible.size(),
            (unsigned long long)ok, (unsigned long long)wrn,
            (unsigned long long)err, (unsigned long long)hok];
    }

    if (err > 0) {
        [self.floatingBtn setTitle:[NSString stringWithFormat:@"E:%llu", (unsigned long long)err]
                          forState:UIControlStateNormal];
        self.floatingBtn.layer.borderColor = [UIColor colorWithRed:1.0 green:0.38 blue:0.38 alpha:0.95].CGColor;
    } else {
        [self.floatingBtn setTitle:[NSString stringWithFormat:@"%.0fMB", _lastSnap.mem_mb]
                          forState:UIControlStateNormal];
        self.floatingBtn.layer.borderColor = [UIColor colorWithRed:0.30 green:0.82 blue:1.00 alpha:0.85].CGColor;
    }

    if (self.container.hidden) return;

    [self.tableView reloadData];
    [self updateJumpBadge];

    if (self.autoScroll &&
        !_visible.empty() &&
        !self.tableView.isDragging &&
        !self.tableView.isDecelerating &&
        self.tableView.window != nil &&
        CGRectGetHeight(self.tableView.bounds) > 0.0) {
        NSInteger rows = [self.tableView numberOfRowsInSection:0];
        if (rows > 0) {
            _programmaticScroll = YES;
            NSIndexPath* last = [NSIndexPath indexPathForRow:(rows - 1) inSection:0];
            [self.tableView scrollToRowAtIndexPath:last
                                  atScrollPosition:UITableViewScrollPositionBottom
                                          animated:NO];
            _programmaticScroll = NO;
        }
    }
}

- (void)setOverlayVisible:(BOOL)visible {
    self.container.hidden = !visible;
    self.floatingBtn.hidden = visible;
    if (!visible) {
        [self.searchField resignFirstResponder];
    } else {
        [self refreshFromEngineForce:YES];
    }
}

// --- UIScrollViewDelegate (Smart Auto-Scroll Lock) ---

- (void)scrollViewDidScroll:(UIScrollView*)scrollView {
    if (scrollView != self.tableView || _programmaticScroll) return;
    if (!scrollView.isDragging && !scrollView.isDecelerating) return;

    CGFloat distFromBottom = scrollView.contentSize.height - (scrollView.contentOffset.y + CGRectGetHeight(scrollView.bounds));
    if (distFromBottom > 48.0 && self.autoScroll) {
        self.autoScroll = NO;
        [self.pauseBtn setTitle:@"▶" forState:UIControlStateNormal];
        [self updateJumpBadge];
    } else if (distFromBottom <= 16.0 && !self.autoScroll && scrollView.contentSize.height > 0) {
        self.autoScroll = YES;
        [self.pauseBtn setTitle:@"⏸" forState:UIControlStateNormal];
        [self updateJumpBadge];
    }
}

// --- UITableViewDataSource / Delegate ---

- (NSInteger)tableView:(UITableView*)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView; (void)section;
    return (NSInteger)_visible.size();
}

- (UITableViewCell*)tableView:(UITableView*)tableView cellForRowAtIndexPath:(NSIndexPath*)indexPath {
    HUDLogCell* cell = [tableView dequeueReusableCellWithIdentifier:@"HUDLogCell" forIndexPath:indexPath];
    if (indexPath.row >= 0 && (size_t)indexPath.row < _visible.size()) {
        const LogRecord& rec = _visible[(size_t)indexPath.row];
        cell.stripeView.backgroundColor = hud_color_for_level(rec.level, rec.is_marker);
        cell.contentView.backgroundColor = rec.is_marker
            ? [UIColor colorWithRed:0.08 green:0.24 blue:0.25 alpha:0.45]
            : [UIColor clearColor];
        cell.logLabel.attributedText = format_record_attributed(rec);
    } else {
        cell.stripeView.backgroundColor = [UIColor clearColor];
        cell.contentView.backgroundColor = [UIColor clearColor];
        cell.logLabel.attributedText = nil;
    }
    return cell;
}

- (void)tableView:(UITableView*)tableView didSelectRowAtIndexPath:(NSIndexPath*)indexPath {
    (void)tableView;
    if (indexPath.row < 0 || (size_t)indexPath.row >= _visible.size()) return;
    const LogRecord& rec = _visible[(size_t)indexPath.row];
    UIPasteboard.generalPasteboard.string = format_record_plain(rec);
    [self showToast:[NSString stringWithFormat:@"Copied #%llu", (unsigned long long)rec.seq]];
}

// مفتّش السجل الجنائي (مع Context ±5 وتصفية فورية بالخيط أو الدالة ونسخ JSON)
- (void)onLongPressTable:(UILongPressGestureRecognizer*)gr {
    if (gr.state != UIGestureRecognizerStateBegan) return;
    CGPoint pt = [gr locationInView:self.tableView];
    NSIndexPath* idx = [self.tableView indexPathForRowAtPoint:pt];
    if (!idx || idx.row < 0 || (size_t)idx.row >= _visible.size()) return;

    LogRecord rec = _visible[(size_t)idx.row];
    NSString* plainText = format_record_plain(rec);
    NSString* jsonText  = safe_nsstring(format_record_jsonl(rec));

    UIAlertController* ac = [UIAlertController alertControllerWithTitle:
        [NSString stringWithFormat:@"Inspect #%llu [%s] x%u",
         (unsigned long long)rec.seq, tag_trimmed(rec.level), rec.repeat_count]
                                                                message:plainText
                                                         preferredStyle:UIAlertControllerStyleAlert];

    [ac addAction:[UIAlertAction actionWithTitle:@"Copy Plain" style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
        (void)a;
        UIPasteboard.generalPasteboard.string = plainText;
        [self showToast:@"Copied plain"];
    }]];

    [ac addAction:[UIAlertAction actionWithTitle:@"Copy JSON" style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
        (void)a;
        UIPasteboard.generalPasteboard.string = jsonText;
        [self showToast:@"Copied JSON"];
    }]];

    NSString* thrQuery = [NSString stringWithFormat:@"t:%s", rec.thread_tag.c_str()];
    [ac addAction:[UIAlertAction actionWithTitle:[NSString stringWithFormat:@"Filter %@", thrQuery]
                                           style:UIAlertActionStyleDefault
                                         handler:^(UIAlertAction* a) {
        (void)a;
        self.searchField.text = thrQuery;
        [self onSearchChanged:self.searchField];
    }]];

    if (!rec.func_name.empty()) {
        NSString* fnQuery = [NSString stringWithFormat:@"fn:%s", rec.func_name.c_str()];
        [ac addAction:[UIAlertAction actionWithTitle:@"Filter Function"
                                               style:UIAlertActionStyleDefault
                                             handler:^(UIAlertAction* a) {
            (void)a;
            self.searchField.text = fnQuery;
            [self onSearchChanged:self.searchField];
        }]];
    }

    [ac addAction:[UIAlertAction actionWithTitle:@"Context ±5" style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
        (void)a;
        [self showContextWindowForSeq:rec.seq];
    }]];

    [ac addAction:[UIAlertAction actionWithTitle:@"Close" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

- (void)showContextWindowForSeq:(uint64_t)targetSeq {
    LogEngine& eng = engine();
    NSMutableString* ctx = [[NSMutableString alloc] init];
    {
        std::lock_guard<std::mutex> lk(eng.mtx);
        size_t found = eng.ring.size();
        for (size_t i = 0; i < eng.ring.size(); ++i) {
            if (eng.ring[i].seq == targetSeq) { found = i; break; }
        }
        if (found == eng.ring.size()) {
            [self showToast:@"Evicted from ring"];
            return;
        }
        size_t start = (found > 5) ? (found - 5) : 0;
        size_t end   = std::min(eng.ring.size(), found + 6);
        for (size_t i = start; i < end; ++i) {
            if (eng.ring[i].seq == targetSeq) [ctx appendString:@"> "];
            [ctx appendString:format_record_plain(eng.ring[i])];
        }
    }

    UIAlertController* ac = [UIAlertController alertControllerWithTitle:
        [NSString stringWithFormat:@"Context around #%llu", (unsigned long long)targetSeq]
                                                                message:ctx
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"Copy Context" style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
        (void)a;
        UIPasteboard.generalPasteboard.string = ctx;
        [self showToast:@"Context copied"];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Close" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

// --- UITextFieldDelegate + Query DSL / Regex Compiler ---

- (BOOL)textFieldShouldBeginEditing:(UITextField*)textField {
    (void)textField;
    if (@available(iOS 13.0, *)) {
        for (UIWindow* w in self.view.window.windowScene.windows) {
            if (w.isKeyWindow && w != self.view.window) {
                self.previousKeyWindow = w;
                break;
            }
        }
    }
    [self.view.window makeKeyWindow];
    return YES;
}

- (void)textFieldDidEndEditing:(UITextField*)textField {
    (void)textField;
    if (self.previousKeyWindow) {
        [self.previousKeyWindow makeKeyWindow];
        self.previousKeyWindow = nil;
    }
}

- (BOOL)textFieldShouldReturn:(UITextField*)textField {
    [textField resignFirstResponder];
    return YES;
}

- (void)onSearchChanged:(UITextField*)tf {
    NSString* q = tf.text ?: @"";
    _queryRegex = nil;
    _queryRegexInvalid = NO;
    _queryTokens.clear();

    if (q.length >= 2 && [q hasPrefix:@"/"] && [q hasSuffix:@"/"]) {
        NSString* pattern = [q substringWithRange:NSMakeRange(1, q.length - 2)];
        NSError* err = nil;
        NSRegularExpression* rx = [NSRegularExpression regularExpressionWithPattern:pattern
                                                                            options:NSRegularExpressionCaseInsensitive
                                                                              error:&err];
        if (rx && !err) {
            _queryRegex = rx;
        } else {
            _queryRegexInvalid = YES;
        }
    } else if (q.UTF8String) {
        _queryTokens = parse_query_tokens(std::string(q.UTF8String));
    }

    self.searchField.layer.borderColor = _queryRegexInvalid
        ? [UIColor colorWithRed:1.0 green:0.30 blue:0.30 alpha:0.95].CGColor
        : [UIColor colorWithWhite:1.0 alpha:0.14].CGColor;

    [self refreshFromEngineForce:YES];
}

// --- إجراءات الواجهة والأدوات التشخيصية ---

- (void)onMinimize { [self setOverlayVisible:NO]; }
- (void)onRestore  { [self setOverlayVisible:YES]; }

- (void)onChipTapped:(UIButton*)btn {
    self.channelMode = (HUDChannelMode)btn.tag;
    [self updateChipStyles];
    [self refreshFromEngineForce:YES];
}

- (void)onCycleAlpha {
    static const CGFloat kAlphas[] = { 0.90, 0.72, 0.50, 0.32 };
    _alphaPresetIdx = (_alphaPresetIdx + 1) % 4;
    CGFloat a = kAlphas[_alphaPresetIdx];
    self.container.backgroundColor = [UIColor colorWithRed:0.03 green:0.04 blue:0.07 alpha:a];
    [self showToast:[NSString stringWithFormat:@"Alpha %.0f%%", a * 100.0]];
}

- (void)onToggleDiag {
    self.diagExpanded = !self.diagExpanded;
    self.diagHeightConstraint.constant = self.diagExpanded ? kDiagDrawerHeight : 0.0;
    self.diagToggleBtn.backgroundColor = self.diagExpanded
        ? [UIColor colorWithRed:0.20 green:0.48 blue:0.72 alpha:0.95]
        : [UIColor colorWithRed:0.10 green:0.16 blue:0.24 alpha:0.92];
    [UIView animateWithDuration:0.18 animations:^{
        [self.container layoutIfNeeded];
    }];
}

- (void)onJumpBottom {
    self.autoScroll = YES;
    [self.pauseBtn setTitle:@"⏸" forState:UIControlStateNormal];
    [self refreshFromEngineForce:YES];
}

- (void)onClear {
    HUDLogClear();
    _lastSeenVisibleSeq = 0;
    _unreadCount = 0;
    [self updateJumpBadge];
    [self showToast:@"Cleared"];
}

- (void)onCopy {
    NSMutableString* dump = [[NSMutableString alloc] init];
    for (const auto& rec : _visible) {
        [dump appendString:format_record_plain(rec)];
    }
    UIPasteboard.generalPasteboard.string = dump;
    [self showToast:[NSString stringWithFormat:@"Copied %zu lines", _visible.size()]];
}

- (void)shareText:(NSString*)content filename:(NSString*)filename {
    NSString* path = [NSTemporaryDirectory() stringByAppendingPathComponent:filename];
    NSError* err = nil;
    [content writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&err];
    if (err) {
        [self showToast:@"Export failed"];
        return;
    }

    NSURL* fileURL = [NSURL fileURLWithPath:path];
    UIActivityViewController* avc = [[UIActivityViewController alloc] initWithActivityItems:@[fileURL]
                                                                      applicationActivities:nil];
    UIView* anchor = (self.exportBtn.window && !CGRectIsEmpty(self.exportBtn.bounds)) ? self.exportBtn : self.container;
    avc.popoverPresentationController.sourceView = anchor;
    avc.popoverPresentationController.sourceRect = anchor.bounds;
    [self presentViewController:avc animated:YES completion:nil];
}

- (void)onExport {
    NSMutableString* dump = [[NSMutableString alloc] init];
    std::string model = device_model_string();
    NSString* osVer = NSProcessInfo.processInfo.operatingSystemVersionString ?: @"iOS";
    [dump appendFormat:@"# AnoHook HUD v25 | model=%s | os=%@ | pid=%d | mem=%.1fMB | avail=%.1fMB | threads=%u\n",
     model.c_str(), osVer, (int)getpid(), _lastSnap.mem_mb, _lastSnap.avail_mb, _lastSnap.thread_count];
    for (const auto& rec : _visible) {
        [dump appendString:format_record_plain(rec)];
    }
    NSString* filename = [NSString stringWithFormat:@"anohook_%lld.log", (long long)time(NULL)];
    [self shareText:dump filename:filename];
}

- (void)onExportJSONL {
    std::string out;
    out.reserve(_visible.size() * 192 + 256);

    std::string model = device_model_string();
    NSString* osVer = NSProcessInfo.processInfo.operatingSystemVersionString ?: @"iOS";
    char hdr[320];
    std::snprintf(hdr, sizeof(hdr),
                  "{\"type\":\"session\",\"hud\":\"v25\",\"device\":\"%s\",\"pid\":%d,"
                  "\"mem_mb\":%.1f,\"avail_mb\":%.1f,\"threads\":%u,\"count\":%zu,\"os\":",
                  model.c_str(), (int)getpid(),
                  _lastSnap.mem_mb, _lastSnap.avail_mb, _lastSnap.thread_count, _visible.size());
    out.append(hdr);
    json_append_escaped(out, osVer.UTF8String ?: "iOS");
    out.append("}\n");

    for (const auto& rec : _visible) {
        out.append(format_record_jsonl(rec));
    }
    NSString* filename = [NSString stringWithFormat:@"anohook_%lld.jsonl", (long long)time(NULL)];
    [self shareText:safe_nsstring(out) filename:filename];
}

- (void)onPause {
    self.autoScroll = !self.autoScroll;
    [self.pauseBtn setTitle:(self.autoScroll ? @"⏸" : @"▶") forState:UIControlStateNormal];
    [self updateJumpBadge];
    if (self.autoScroll) [self refreshFromEngineForce:YES];
}

// --- إجراءات درج الأدوات التشخيصية ---

- (void)onDiagMachO {
    CrashDiag_DumpRecentMachOImages(20, true);
    [self showToast:@"Dumped Mach-O"];
}

- (void)onDiagInspectImage {
    UIAlertController* ac = [UIAlertController alertControllerWithTitle:@"Inspect Mach-O Image"
                                                                message:@"Enter partial image/dylib name (e.g. AnoSDK, CrashSight, ShadowTracker)"
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addTextFieldWithConfigurationHandler:^(UITextField* tf) {
        tf.placeholder = @"Image name...";
        tf.autocorrectionType = UITextAutocorrectionTypeNo;
        tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    }];
    [ac addAction:[UIAlertAction actionWithTitle:@"Inspect" style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
        (void)a;
        NSString* q = ac.textFields.firstObject.text ?: @"";
        if (q.length > 0 && q.UTF8String) {
            CrashDiag_InspectMachOImage(q.UTF8String);
            [self showToast:[NSString stringWithFormat:@"Inspected %@", q]];
        }
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Cancel" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

- (void)onDiagSDK {
    CrashDiag_DumpSDKAnalysis();
    CrashDiag_AnalyzeBootCrash();
    [self showToast:@"SDK analysis logged"];
}

- (void)onDiagPorts {
    CrashDiag_InspectRuntimeHandlers("manual_hud");
    [self showToast:@"Ports audited"];
}

- (void)onDiagThreads {
    std::vector<ThreadEntry> list;
    TelemetrySnapshot snap = sample_telemetry(true, &list);
    std::sort(list.begin(), list.end(), [](const ThreadEntry& a, const ThreadEntry& b) {
        return a.cpu_pct > b.cpu_pct;
    });

    std::string out;
    char hdr[160];
    std::snprintf(hdr, sizeof(hdr),
                  "[THREADS] total=%u cpu_sum=%.1f%% mem=%.1fMB avail=%.1fMB (top 14):\n",
                  snap.thread_count, snap.cpu_pct, snap.mem_mb, snap.avail_mb);
    out.append(hdr);

    size_t limit = std::min(list.size(), (size_t)14);
    for (size_t i = 0; i < limit; ++i) {
        const auto& t = list[i];
        char row[160];
        std::snprintf(row, sizeof(row),
                      "  tid=0x%llx %-5s cpu=%5.1f%% tot=%.1fs %s\n",
                      (unsigned long long)t.tid,
                      mach_run_state_str(t.run_state),
                      t.cpu_pct,
                      t.cpu_time_s,
                      t.name.empty() ? "(unnamed)" : t.name.c_str());
        out.append(row);
    }
    HUDLog(HUD_LEVEL_INF, "%s", out.c_str());
    [self showToast:[NSString stringWithFormat:@"%u threads logged", snap.thread_count]];
}

- (void)onDiagSnapshot {
    CrashDiag_SnapshotNow("manual_hud");
    [self showToast:@"Snapshot saved"];
}

- (void)onDiagMarker {
    double nowElapsed = 0.0;
    {
        struct timespec now_ts = {};
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        LogEngine& eng = engine();
        std::lock_guard<std::mutex> lk(eng.mtx);
        nowElapsed = (now_ts.tv_sec - eng.t0.tv_sec) + (now_ts.tv_nsec - eng.t0.tv_nsec) / 1e9;
    }
    double curMem = current_memory_mb();
    double dt = nowElapsed - _lastMarkerElapsed;
    double dMem = curMem - _lastMarkerMemMB;
    _lastMarkerElapsed = nowElapsed;
    _lastMarkerMemMB = curMem;
    _markerSeq++;

    char buf[160];
    std::snprintf(buf, sizeof(buf),
                  "━━ MARK #%u (+%.2fs | MEM %.1fMB Δ%+.1fMB | %.0ffps) ━━",
                  _markerSeq, dt, curMem, dMem, _lastFPS);
    append_record_internal(HUD_LEVEL_OK, nullptr, 0, nullptr, buf, true);
    [self showToast:[NSString stringWithFormat:@"Marker #%u", _markerSeq]];
}

- (void)onDiagToggleDedup {
    LogEngine& eng = engine();
    bool next = !eng.coalesce_on.load(std::memory_order_relaxed);
    eng.coalesce_on.store(next, std::memory_order_release);
    [self.dedupBtn setTitle:(next ? @"DEDUP:ON" : @"DEDUP:OFF") forState:UIControlStateNormal];
    [self showToast:(next ? @"Coalescing ON" : @"Coalescing OFF")];
}

// --- السحب وتغيير الحجم ---

- (void)onPanContainer:(UIPanGestureRecognizer*)pan {
    CGPoint d = [pan translationInView:self.view];
    [pan setTranslation:CGPointZero inView:self.view];
    CGRect f = self.container.frame;
    f.origin.x += d.x;
    f.origin.y += d.y;
    self.container.frame = f;
    [self clampFramesToBounds];
}

- (void)onResizePan:(UIPanGestureRecognizer*)pan {
    CGPoint d = [pan translationInView:self.view];
    [pan setTranslation:CGPointZero inView:self.view];
    CGRect f = self.container.frame;
    f.size.width  += d.x;
    f.size.height += d.y;
    self.container.frame = f;
    [self clampFramesToBounds];
}

- (void)onPanBubble:(UIPanGestureRecognizer*)pan {
    CGPoint d = [pan translationInView:self.view];
    [pan setTranslation:CGPointZero inView:self.view];
    CGRect f = self.floatingBtn.frame;
    f.origin.x += d.x;
    f.origin.y += d.y;
    self.floatingBtn.frame = f;
    [self clampFramesToBounds];
}

@end

// ============================================================================
//  تثبيت النافذة وإدارة دورة الحياة
// ============================================================================

static HUDPassthroughWindow*  g_hud_window  = nil;
static HUDRootViewController* g_hud_vc      = nil;
static dispatch_source_t      g_retry_timer = nil;

static void hud_flush_ui_on_main(BOOL force) {
    if (!g_hud_vc) return;
    [g_hud_vc refreshFromEngineForce:force];
}

static void schedule_ui_flush(void) {
    LogEngine& eng = engine();
    if (!eng.ui_installed.load(std::memory_order_acquire)) return;

    bool expected = false;
    if (!eng.flush_pending.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) {
        return;
    }

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)kFlushIntervalNs),
                   dispatch_get_main_queue(), ^{
        engine().flush_pending.store(false, std::memory_order_release);
        hud_flush_ui_on_main(NO);
    });
}

static UIWindowScene* find_best_window_scene(void) API_AVAILABLE(ios(13.0)) {
    UIApplication* app = UIApplication.sharedApplication;
    if (!app) return nil;
    UIWindowScene* fallback = nil;
    for (UIScene* s in app.connectedScenes) {
        if (![s isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene* ws = (UIWindowScene*)s;
        if (ws.activationState == UISceneActivationStateForegroundActive) return ws;
        if (ws.activationState == UISceneActivationStateForegroundInactive && !fallback) fallback = ws;
        if (!fallback) fallback = ws;
    }
    return fallback;
}

static void try_build_overlay_on_main(void) {
    if (g_hud_window) return;
    UIApplication* app = UIApplication.sharedApplication;
    if (!app) return;

    HUDPassthroughWindow* win = nil;
    if (@available(iOS 13.0, *)) {
        UIWindowScene* scene = find_best_window_scene();
        if (scene) {
            win = [[HUDPassthroughWindow alloc] initWithWindowScene:scene];
            win.frame = scene.coordinateSpace.bounds;
        }
    }

    if (!win) {
        if (app.windows.count == 0 && !app.delegate) return;
        win = [[HUDPassthroughWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    }

    HUDRootViewController* vc = [[HUDRootViewController alloc] init];
    win.rootViewController = vc;
    win.windowLevel = UIWindowLevelStatusBar + 500.0;
    win.backgroundColor = [UIColor clearColor];
    win.hidden = NO;

    g_hud_window = win;
    g_hud_vc = vc;
    engine().ui_installed.store(true, std::memory_order_release);

    if (g_retry_timer) {
        dispatch_source_cancel(g_retry_timer);
        g_retry_timer = nil;
    }

    // Layer 3: تسليم تقرير المحاولة الأولى + أحدث مكتبات Mach-O + SDK + منافذ Mach
    CrashDiag_OnHUDReady();
    hud_flush_ui_on_main(YES);
}

void HUDLogClear(void) {
    LogEngine& eng = engine();
    {
        std::lock_guard<std::mutex> lk(eng.mtx);
        eng.ring.clear();
        eng.cnt_ok = eng.cnt_wrn = eng.cnt_err = eng.cnt_hok = eng.cnt_dropped_dup = 0;
        eng.generation++;
    }
    dispatch_async(dispatch_get_main_queue(), ^{
        hud_flush_ui_on_main(YES);
    });
}

void HUDLogSetVisible(bool visible) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (g_hud_vc) {
            [g_hud_vc setOverlayVisible:(visible ? YES : NO)];
        }
    });
}

void install_log_overlay(void) {
    bool expected = false;
    if (!engine().bootstrap_started.compare_exchange_strong(expected, true)) {
        return;
    }

    dispatch_async(dispatch_get_main_queue(), ^{
        NSNotificationCenter* nc = NSNotificationCenter.defaultCenter;
        void (^onLifecycle)(NSNotification*) = ^(NSNotification* note) {
            (void)note;
            try_build_overlay_on_main();
        };

        [nc addObserverForName:UIApplicationDidFinishLaunchingNotification
                        object:nil queue:NSOperationQueue.mainQueue usingBlock:onLifecycle];
        [nc addObserverForName:UIApplicationDidBecomeActiveNotification
                        object:nil queue:NSOperationQueue.mainQueue usingBlock:onLifecycle];
        if (@available(iOS 13.0, *)) {
            [nc addObserverForName:UISceneDidActivateNotification
                            object:nil queue:NSOperationQueue.mainQueue usingBlock:onLifecycle];
        }

        try_build_overlay_on_main();

        if (!g_hud_window) {
            __block int attempts = 0;
            g_retry_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
            dispatch_source_set_timer(g_retry_timer,
                                      dispatch_time(DISPATCH_TIME_NOW, (int64_t)(300 * NSEC_PER_MSEC)),
                                      (uint64_t)(400 * NSEC_PER_MSEC),
                                      (uint64_t)(50 * NSEC_PER_MSEC));
            dispatch_source_set_event_handler(g_retry_timer, ^{
                try_build_overlay_on_main();
                if (g_hud_window || ++attempts >= 75) {
                    if (g_retry_timer) {
                        dispatch_source_cancel(g_retry_timer);
                        g_retry_timer = nil;
                    }
                }
            });
            dispatch_resume(g_retry_timer);
        }
    });
}

__attribute__((constructor))
static void log_overlay_ctor(void) {
    CrashDiag_Bootstrap();
    (void)engine();
    install_log_overlay();
}
