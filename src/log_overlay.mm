// log_overlay.mm — Quantum Glass Futuristic Telemetry & Forensics HUD [v27.0]
// Linked with: log_overlay.h / crash_diagnostics.h / crash_diagnostics.mm [v25/v26]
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
#import <dlfcn.h>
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
#include <cmath>
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>

// ============================================================================
//  Linker Shim for @available() on ld64.lld without libclang_rt.ios.a
//  يحل خطأ __isPlatformVersionAtLeast في log_overlay.mm و crash_diagnostics.mm معاً
// ============================================================================

extern "C" __attribute__((weak, visibility("hidden")))
int32_t __isPlatformVersionAtLeast(uint32_t platform,
                                   uint32_t major,
                                   uint32_t minor,
                                   uint32_t subminor) {
    (void)platform;
    NSOperatingSystemVersion cur = NSProcessInfo.processInfo.operatingSystemVersion;
    if (cur.majorVersion != (NSInteger)major) return (cur.majorVersion > (NSInteger)major) ? 1 : 0;
    if (cur.minorVersion != (NSInteger)minor) return (cur.minorVersion > (NSInteger)minor) ? 1 : 0;
    return (cur.patchVersion >= (NSInteger)subminor) ? 1 : 0;
}

namespace {

static constexpr size_t   kMaxEntries        = 3000;
static constexpr size_t   kMaxMessageBytes   = 8192;
static constexpr size_t   kMaxHexBytes       = 4096;
static constexpr size_t   kSparkSamples      = 56;
static constexpr double   kCoalesceWindowSec = 2.0;

static constexpr CGFloat  kDefaultWidth      = 388.0;
static constexpr CGFloat  kDefaultHeight     = 480.0;
static constexpr CGFloat  kMinOverlayWidth   = 292.0;
static constexpr CGFloat  kMinOverlayHeight  = 250.0;
static constexpr CGFloat  kHeaderHeight      = 34.0;
static constexpr CGFloat  kTelemetryHeight   = 44.0;
static constexpr CGFloat  kChipBarHeight     = 28.0;
static constexpr CGFloat  kToolbarHeight     = 32.0;
static constexpr CGFloat  kDiagDrawerHeight  = 30.0;
static constexpr CGFloat  kOrbSize           = 54.0;
static constexpr uint64_t kFlushIntervalNs   = 200ULL * 1000000ULL;
static constexpr NSUInteger kMaxCellChars    = 600;   // حد العرض داخل الخلية فقط
static constexpr NSUInteger kMaxRegexChars   = 2048;  // حد البحث بـ regex لكل سجل

// ============================================================================
//  Futuristic Theme Engine (Cyber Cyan / Matrix / Solar / Crimson)
// ============================================================================

enum HUDThemeId : int {
    HUDThemeCyber = 0,
    HUDThemeMatrix,
    HUDThemeSolar,
    HUDThemeCrimson,
    HUDThemeCount
};

struct HUDThemeSpec {
    const char* name;
    CGFloat     ar, ag, ab; // Primary neon accent
    CGFloat     sr, sg, sb; // Secondary neon accent
    CGFloat     br, bg, bb; // Deep obsidian tint
};

static const HUDThemeSpec kThemes[HUDThemeCount] = {
    { "CYBER",   0.18, 0.90, 1.00,   0.72, 0.42, 1.00,   0.02, 0.04, 0.09 },
    { "MATRIX",  0.22, 0.98, 0.56,   0.18, 0.85, 0.78,   0.02, 0.07, 0.04 },
    { "SOLAR",   1.00, 0.74, 0.22,   1.00, 0.44, 0.24,   0.08, 0.05, 0.02 },
    { "CRIMSON", 1.00, 0.28, 0.42,   0.35, 0.85, 1.00,   0.09, 0.02, 0.04 },
};

static UIColor* theme_accent(HUDThemeId tid, CGFloat alpha) {
    const auto& t = kThemes[tid % HUDThemeCount];
    return [UIColor colorWithRed:t.ar green:t.ag blue:t.ab alpha:alpha];
}

static UIColor* theme_secondary(HUDThemeId tid, CGFloat alpha) {
    const auto& t = kThemes[tid % HUDThemeCount];
    return [UIColor colorWithRed:t.sr green:t.sg blue:t.sb alpha:alpha];
}

static UIColor* theme_base(HUDThemeId tid, CGFloat alpha) {
    const auto& t = kThemes[tid % HUDThemeCount];
    return [UIColor colorWithRed:t.br green:t.bg blue:t.bb alpha:alpha];
}

// Runtime-safe Liquid Glass (UIGlassEffect on iOS 26+) with zero @available overhead
static UIVisualEffect* hud_make_glass_effect(UIColor* tintColor, BOOL interactive) {
    Class glassCls = NSClassFromString(@"UIGlassEffect");
    if (glassCls) {
        id eff = [[glassCls alloc] init];
        if (eff) {
            SEL selTint = NSSelectorFromString(@"setTintColor:");
            if (tintColor && [eff respondsToSelector:selTint]) {
                typedef void (*SetColFn)(id, SEL, UIColor*);
                ((SetColFn)[eff methodForSelector:selTint])(eff, selTint, tintColor);
            }
            SEL selInt = NSSelectorFromString(@"setInteractive:");
            if ([eff respondsToSelector:selInt]) {
                typedef void (*SetBoolFn)(id, SEL, BOOL);
                ((SetBoolFn)[eff methodForSelector:selInt])(eff, selInt, interactive);
            }
            return (UIVisualEffect*)eff;
        }
    }
    if (@available(iOS 13.0, *)) {
        return [UIBlurEffect effectWithStyle:UIBlurEffectStyleSystemUltraThinMaterialDark];
    }
    return [UIBlurEffect effectWithStyle:UIBlurEffectStyleDark];
}

static void hud_set_btn_insets(UIButton* btn, UIEdgeInsets insets) {
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    btn.contentEdgeInsets = insets;
#pragma clang diagnostic pop
}

static UIImage* hud_symbol(NSString* name, CGFloat ptSize) {
    if (@available(iOS 13.0, *)) {
        UIImageSymbolConfiguration* cfg =
            [UIImageSymbolConfiguration configurationWithPointSize:ptSize
                                                            weight:UIImageSymbolWeightSemibold];
        return [UIImage systemImageNamed:name withConfiguration:cfg];
    }
    return nil;
}

static void hud_haptic(UIImpactFeedbackStyle style) {
    UIImpactFeedbackGenerator* g = [[UIImpactFeedbackGenerator alloc] initWithStyle:style];
    [g impactOccurred];
}

static void hud_smooth(CALayer* layer) {
    if (@available(iOS 13.0, *)) layer.cornerCurve = kCACornerCurveContinuous;
}

// ============================================================================
//  Channels, Query DSL & Log Record
// ============================================================================

enum HUDChannelMode : int {
    HUDChanAll = 0,
    HUDChanCrash,
    HUDChanRej,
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
    Any = 0, Thread, File, Func, Level, Body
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
        std::snprintf(buf, sizeof(buf), "#%04llu %02d:%02d:%02d.%03d +%5.2fs Δ%4.1fms [%s]",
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

using RecordPtr = std::shared_ptr<const LogRecord>;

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
        case HUDChanRej:     return "REJ/CS";
        case HUDChanMachO:   return "MACHO";
        case HUDChanSDK:     return "SDK";
        case HUDChanCS:      return "CSIGHT";
        case HUDChanMem:     return "MEM";
        case HUDChanErr:     return "ERR";
        case HUDChanWarnErr: return "W+E";
        case HUDChanHook:    return "HOOK";
        case HUDChanOk:      return "OK";
        case HUDChanDbg:     return "DBG";
        case HUDChanMark:    return "MARK";
        default:             return "ALL";
    }
}

static bool icontains(const std::string& haystack, const std::string& needle_lower) {
    if (needle_lower.empty()) return true;
    auto it = std::search(
        haystack.begin(), haystack.end(),
        needle_lower.begin(), needle_lower.end(),
        [](unsigned char a, unsigned char b) { return std::tolower(a) == b; });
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
                   (rec.body.find("[MX-")        != std::string::npos) ||
                   (rec.body.find("VERDICT=")    != std::string::npos) ||
                   (rec.body.find("[THREADS]")   != std::string::npos);
        case HUDChanRej:
            return (rec.body.find("[REJECT")     != std::string::npos) ||
                   (rec.body.find("[CSOPS")      != std::string::npos) ||
                   (rec.body.find("[EXC-GUARD")  != std::string::npos) ||
                   (rec.body.find("[OS-REASON")  != std::string::npos) ||
                   (rec.body.find("[MX-")        != std::string::npos);
        case HUDChanMachO:
            return (rec.body.find("[MACHO-")     != std::string::npos) ||
                   (rec.body.find("[DYLD-LIVE")  != std::string::npos) ||
                   (rec.body.find("Mach-O")      != std::string::npos);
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

static TelemetrySnapshot sample_telemetry(bool include_cpu_threads, std::vector<ThreadEntry>* out_threads) {
    TelemetrySnapshot snap;
    snap.mem_mb   = current_memory_mb();
    snap.avail_mb = current_avail_mb();
    if (!include_cpu_threads && !out_threads) return snap;

    thread_act_array_t threads = nullptr;
    mach_msg_type_number_t tcount = 0;
    if (task_threads(mach_task_self(), &threads, &tcount) != KERN_SUCCESS || !threads) return snap;

    snap.thread_count = tcount;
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
                    if (pthread_getname_np(pt, tname, sizeof(tname)) == 0 && tname[0] != '\0') te.name = tname;
                    if (pthread_main_np() != 0 && pt == pthread_self()) te.is_main = true;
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
    return (uname(&u) == 0) ? std::string(u.machine) : "iOS";
}

static NSString* safe_nsstring(const std::string& s) {
    if (s.empty()) return @"";
    NSString* str = [[NSString alloc] initWithBytes:s.data() length:s.size() encoding:NSUTF8StringEncoding];
    if (!str) str = [[NSString alloc] initWithBytes:s.data() length:s.size() encoding:NSISOLatin1StringEncoding];
    return str ?: @"";
}

struct LogEngine {
    std::mutex            mtx;
    std::deque<RecordPtr> ring;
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
        oslog = os_log_create("com.anohook.hud", "quantum.v26");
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

static void schedule_ui_flush(void);
static void hud_flush_ui_on_main(BOOL force);

static void append_record_internal(int level, const char* file, int line,
                                   const char* func, const char* body_cstr, bool is_marker) {
    if (tl_reentrant_guard) return;
    tl_reentrant_guard = true;
    struct GuardReset { ~GuardReset() { tl_reentrant_guard = false; } } reset_guard;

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
    if (pthread_main_np() != 0) std::snprintf(tbuf, sizeof(tbuf), "MAIN");
    else if (tname[0] != '\0')  std::snprintf(tbuf, sizeof(tbuf), "T:%04llx/%.10s", (unsigned long long)(tid & 0xFFFF), tname);
    else                        std::snprintf(tbuf, sizeof(tbuf), "T:%04llx", (unsigned long long)(tid & 0xFFFF));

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
    if (body_len == kMaxMessageBytes) body_str.append(" …[truncated]");
    while (!body_str.empty() && (body_str.back() == '\n' || body_str.back() == '\r')) body_str.pop_back();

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
        double elapsed_s = (now_mono.tv_sec - eng.t0.tv_sec) + (now_mono.tv_nsec - eng.t0.tv_nsec) / 1e9;
        double delta_ms  = ((now_mono.tv_sec - eng.last_ts.tv_sec) * 1000.0) +
                           ((now_mono.tv_nsec - eng.last_ts.tv_nsec) / 1e6);
        eng.last_ts = now_mono;

        bool coalesced = false;
        if (!is_marker && eng.coalesce_on.load(std::memory_order_relaxed) && !eng.ring.empty()) {
            const LogRecord& back = *eng.ring.back();
            double since_prev = (now_mono.tv_sec - back.last_seen_mono.tv_sec) +
                                (now_mono.tv_nsec - back.last_seen_mono.tv_nsec) / 1e9;
            if (!back.is_marker && since_prev >= 0.0 && since_prev <= kCoalesceWindowSec &&
                back.level == level && back.thread_tag == tbuf &&
                back.func_name == func_str && back.body == body_str) {
                // copy-on-write: اللقطة التي تقرأها الواجهة لا تتغير
                auto upd = std::make_shared<LogRecord>(back);
                upd->repeat_count++;
                upd->last_hour = tm_now.tm_hour; upd->last_min = tm_now.tm_min;
                upd->last_sec  = tm_now.tm_sec;  upd->last_ms  = (int)(tv.tv_usec / 1000);
                upd->last_seen_mono = now_mono;
                upd->elapsed_s = elapsed_s; upd->delta_ms = delta_ms;
                repeat_val = upd->repeat_count; emitted_seq = upd->seq;
                eng.ring.back() = std::move(upd);
                eng.cnt_dropped_dup++; eng.generation++;
                coalesced = true;
                forward_bc = should_forward_repeat_breadcrumb(repeat_val);
            }
        }

        if (!coalesced) {
            LogRecord rec;
            rec.seq = ++eng.seq; rec.level = level;
            rec.hour = rec.last_hour = tm_now.tm_hour;
            rec.min  = rec.last_min  = tm_now.tm_min;
            rec.sec  = rec.last_sec  = tm_now.tm_sec;
            rec.ms   = rec.last_ms   = (int)(tv.tv_usec / 1000);
            rec.elapsed_s = elapsed_s; rec.delta_ms = delta_ms;
            rec.line = line; rec.repeat_count = 1; rec.is_marker = is_marker;
            rec.last_seen_mono = now_mono;
            rec.thread_tag = tbuf; rec.file_short = short_file;
            rec.func_name = std::move(func_str); rec.body = body_str;

            emitted_seq = rec.seq;
            if (level == HUD_LEVEL_OK)       eng.cnt_ok++;
            else if (level == HUD_LEVEL_WRN) eng.cnt_wrn++;
            else if (level == HUD_LEVEL_ERR) eng.cnt_err++;
            else if (level == HUD_LEVEL_HOK) eng.cnt_hok++;

            eng.ring.push_back(std::make_shared<const LogRecord>(std::move(rec)));
            while (eng.ring.size() > kMaxEntries) eng.ring.pop_front();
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

static void hud_log_v(int level, const char* file, int line, const char* func, const char* fmt, va_list ap) {
    if (!fmt) { append_record_internal(level, file, line, func, "(null)", false); return; }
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

void HUDLog(int level, const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    hud_log_v(level, nullptr, 0, nullptr, fmt, ap);
    va_end(ap);
}

void HUDLogEx(int level, const char* file, int line, const char* func, const char* fmt, ...) {
    va_list ap; va_start(ap, fmt);
    hud_log_v(level, file, line, func, fmt, ap);
    va_end(ap);
}

void HUDLogHex(int level, const char* label, const void* data, size_t len) {
    const char* safe_label = label ? label : "HEX";
    if (!data || len == 0) { HUDLog(level, "%s: <empty len=%zu>", safe_label, len); return; }

    size_t capped = std::min(len, kMaxHexBytes);
    const uint8_t* bytes = (const uint8_t*)data;
    std::string out;
    out.reserve(capped * 4 + 128);
    char hdr[128];
    std::snprintf(hdr, sizeof(hdr), "%s (%zu bytes%s):\n", safe_label, len, (len > capped ? ", capped" : ""));
    out.append(hdr);

    for (size_t i = 0; i < capped; i += 16) {
        char line_buf[128];
        int pos = std::snprintf(line_buf, sizeof(line_buf), "  %04zx: ", i);
        for (size_t j = 0; j < 16; j++) {
            pos += (i + j < capped)
                ? std::snprintf(line_buf + pos, sizeof(line_buf) - pos, "%02X ", bytes[i + j])
                : std::snprintf(line_buf + pos, sizeof(line_buf) - pos, "   ");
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
        if (syms && syms[i]) { out.append("  "); out.append(syms[i]); }
        else { char a[32]; std::snprintf(a, sizeof(a), "  #%d %p", i, frames[i]); out.append(a); }
        if (i + 1 < captured) out.push_back('\n');
    }
    if (syms) std::free(syms);
    append_record_internal(level, nullptr, 0, nullptr, out.c_str(), false);
}

// ============================================================================
//  Typography, Level Palette & Zero-Regex Syntax Highlighter
// ============================================================================

static UIFont* hud_mono_font(CGFloat size, BOOL bold) {
    if (@available(iOS 13.0, *)) {
        return [UIFont monospacedSystemFontOfSize:size
                                           weight:(bold ? UIFontWeightBold : UIFontWeightRegular)];
    }
    return [UIFont fontWithName:(bold ? @"Menlo-Bold" : @"Menlo") size:size]
           ?: [UIFont systemFontOfSize:size];
}

static UIColor* hud_color_for_level(int level, bool is_marker, HUDThemeId theme) {
    if (is_marker) return theme_accent(theme, 1.0);
    switch (level) {
        case HUD_LEVEL_OK:  return [UIColor colorWithRed:0.24 green:0.98 blue:0.60 alpha:1.0];
        case HUD_LEVEL_WRN: return [UIColor colorWithRed:1.00 green:0.82 blue:0.26 alpha:1.0];
        case HUD_LEVEL_ERR: return [UIColor colorWithRed:1.00 green:0.32 blue:0.42 alpha:1.0];
        case HUD_LEVEL_DBG: return [UIColor colorWithRed:0.74 green:0.62 blue:1.00 alpha:1.0];
        case HUD_LEVEL_HOK: return [UIColor colorWithRed:1.00 green:0.58 blue:0.22 alpha:1.0];
        default:            return [UIColor colorWithRed:0.78 green:0.93 blue:1.00 alpha:1.0];
    }
}

static BOOL is_hex_ch(unichar c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static BOOL is_ident_ch(unichar c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '-';
}

// Fast linear-scan highlighter for [TAGS], 0xHEX, KEY=VAL, and VERDICT=
static NSAttributedString* format_body_highlighted(const LogRecord& rec, HUDThemeId theme, NSUInteger maxChars) {
    static UIFont* s_reg         = nil;
    static UIFont* s_bold        = nil;
    static UIColor* s_hexCol     = nil;
    static UIColor* s_keyCol     = nil;
    static UIColor* s_locCol     = nil;
    static UIColor* s_verdictCol = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        s_reg        = hud_mono_font(9.6, NO);
        s_bold       = hud_mono_font(9.6, YES);
        s_hexCol     = [UIColor colorWithRed:0.42 green:0.96 blue:0.92 alpha:1.0];
        s_keyCol     = [UIColor colorWithRed:0.68 green:0.76 blue:0.94 alpha:0.92];
        s_locCol     = [UIColor colorWithRed:0.52 green:0.74 blue:1.00 alpha:0.92];
        s_verdictCol = [UIColor colorWithRed:1.00 green:0.38 blue:0.46 alpha:1.0];
    });

    UIColor* baseCol = (rec.level == HUD_LEVEL_ERR || rec.is_marker)
        ? hud_color_for_level(rec.level, rec.is_marker, theme)
        : [UIColor colorWithWhite:0.92 alpha:0.96];
    UIColor* tagCol  = theme_accent(theme, 1.0);

    NSMutableAttributedString* out = [[NSMutableAttributedString alloc] init];
    std::string loc = rec.formatLoc();
    if (!loc.empty()) {
        [out appendAttributedString:[[NSAttributedString alloc] initWithString:safe_nsstring(loc) attributes:@{
            NSFontAttributeName: s_reg,
            NSForegroundColorAttributeName: s_locCol
        }]];
    }

    NSString* bodyNS = safe_nsstring(rec.body);
    if (bodyNS.length > maxChars) {
        NSRange keep = [bodyNS rangeOfComposedCharacterSequencesForRange:NSMakeRange(0, maxChars)];
        bodyNS = [[bodyNS substringWithRange:keep] stringByAppendingString:@" … (اضغط للتوسيع)"];
    }
    NSMutableAttributedString* attr = [[NSMutableAttributedString alloc] initWithString:bodyNS attributes:@{
        NSFontAttributeName: rec.is_marker ? s_bold : s_reg,
        NSForegroundColorAttributeName: baseCol
    }];

    NSUInteger len = bodyNS.length;
    NSUInteger i = 0;
    while (i < len) {
        unichar c = [bodyNS characterAtIndex:i];

        // 1) [TAG] highlight
        if (c == '[') {
            NSUInteger j = i + 1;
            while (j < len && j - i < 36 && [bodyNS characterAtIndex:j] != ']' && [bodyNS characterAtIndex:j] != '\n') ++j;
            if (j < len && [bodyNS characterAtIndex:j] == ']') {
                NSRange r = NSMakeRange(i, j - i + 1);
                [attr addAttributes:@{ NSFontAttributeName: s_bold, NSForegroundColorAttributeName: tagCol } range:r];
                i = j + 1;
                continue;
            }
        }

        // 2) 0x... hex address / code highlight
        if (c == '0' && i + 2 < len && ([bodyNS characterAtIndex:i + 1] == 'x' || [bodyNS characterAtIndex:i + 1] == 'X')) {
            NSUInteger j = i + 2;
            while (j < len && is_hex_ch([bodyNS characterAtIndex:j])) ++j;
            if (j > i + 2) {
                [attr addAttribute:NSForegroundColorAttributeName value:s_hexCol range:NSMakeRange(i, j - i)];
                i = j;
                continue;
            }
        }

        // 3) KEY=value highlight
        if (is_ident_ch(c) && (i == 0 || !is_ident_ch([bodyNS characterAtIndex:i - 1]))) {
            NSUInteger j = i;
            while (j < len && j - i < 24 && is_ident_ch([bodyNS characterAtIndex:j])) ++j;
            if (j < len && [bodyNS characterAtIndex:j] == '=' && j > i) {
                NSRange keyR = NSMakeRange(i, j - i);
                BOOL isVerdict = (j - i == 7 && [[bodyNS substringWithRange:keyR] isEqualToString:@"VERDICT"]);
                [attr addAttributes:@{
                    NSFontAttributeName: s_bold,
                    NSForegroundColorAttributeName: isVerdict ? s_verdictCol : s_keyCol
                } range:keyR];
                if (isVerdict && j + 1 < len) {
                    NSUInteger ve = j + 1;
                    while (ve < len && [bodyNS characterAtIndex:ve] != '\n') ++ve;
                    [attr addAttributes:@{
                        NSFontAttributeName: s_bold,
                        NSForegroundColorAttributeName: s_verdictCol
                    } range:NSMakeRange(j + 1, ve - (j + 1))];
                    i = ve;
                    continue;
                }
                i = j + 1;
                continue;
            }
        }
        ++i;
    }

    [out appendAttributedString:attr];
    return out;
}

static NSAttributedString* format_meta_header(const LogRecord& rec, HUDThemeId theme) {
    static UIFont* s_reg  = nil;
    static UIFont* s_bold = nil;
    static UIColor* s_dim = nil;
    static UIColor* s_dup = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        s_reg  = hud_mono_font(8.2, NO);
        s_bold = hud_mono_font(8.2, YES);
        s_dim  = [UIColor colorWithWhite:0.62 alpha:0.92];
        s_dup  = [UIColor colorWithRed:1.0 green:0.92 blue:0.45 alpha:1.0];
    });

    UIColor* lvlCol = hud_color_for_level(rec.level, rec.is_marker, theme);
    NSMutableAttributedString* m = [[NSMutableAttributedString alloc] init];

    NSString* badge = rec.is_marker
        ? @"◆ MARK  "
        : [NSString stringWithFormat:@"● %s  ", tag_trimmed(rec.level)];
    [m appendAttributedString:[[NSAttributedString alloc] initWithString:badge attributes:@{
        NSFontAttributeName: s_bold,
        NSForegroundColorAttributeName: lvlCol
    }]];

    int h  = (rec.repeat_count > 1) ? rec.last_hour : rec.hour;
    int mn = (rec.repeat_count > 1) ? rec.last_min  : rec.min;
    int s  = (rec.repeat_count > 1) ? rec.last_sec  : rec.sec;
    int ms = (rec.repeat_count > 1) ? rec.last_ms   : rec.ms;

    NSString* ts = [NSString stringWithFormat:@"#%04llu · %02d:%02d:%02d.%03d · +%.2fs · Δ%.1fms  ",
                    (unsigned long long)rec.seq, h, mn, s, ms, rec.elapsed_s, rec.delta_ms];
    [m appendAttributedString:[[NSAttributedString alloc] initWithString:ts attributes:@{
        NSFontAttributeName: s_reg,
        NSForegroundColorAttributeName: s_dim
    }]];

    BOOL isMain = (rec.thread_tag == "MAIN");
    UIColor* thrCol = isMain ? theme_accent(theme, 0.95) : theme_secondary(theme, 0.95);
    [m appendAttributedString:[[NSAttributedString alloc] initWithString:
        [NSString stringWithFormat:@"[%s]", rec.thread_tag.c_str()] attributes:@{
            NSFontAttributeName: s_bold,
            NSForegroundColorAttributeName: thrCol
        }]];

    if (rec.repeat_count > 1) {
        [m appendAttributedString:[[NSAttributedString alloc] initWithString:
            [NSString stringWithFormat:@"  ×%u", rec.repeat_count] attributes:@{
                NSFontAttributeName: s_bold,
                NSForegroundColorAttributeName: s_dup
            }]];
    }
    return m;
}

static NSString* format_record_plain(const LogRecord& rec) {
    std::string s = rec.formatMeta();
    s.append(rec.is_marker ? " [MRK] " : (std::string(" [") + tag_for_level(rec.level) + "] "));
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

// ============================================================================
//  Futuristic Custom Visual Components (DisplayLink, Reticles, Gauges, Orb)
// ============================================================================

@interface HUDDisplayLinkProxy : NSObject
@property (nonatomic, weak) id target;
@property (nonatomic, assign) SEL selector;
- (instancetype)initWithTarget:(id)target selector:(SEL)selector;
- (void)onTick:(CADisplayLink*)link;
@end

@implementation HUDDisplayLinkProxy
- (instancetype)initWithTarget:(id)target selector:(SEL)selector {
    if ((self = [super init])) { _target = target; _selector = selector; }
    return self;
}
- (void)onTick:(CADisplayLink*)link {
    id tgt = _target;
    if (tgt && [tgt respondsToSelector:_selector]) {
        typedef void (*TickFn)(id, SEL, CADisplayLink*);
        ((TickFn)[tgt methodForSelector:_selector])(tgt, _selector, link);
    }
}
@end

// Subtle holographic micro-grid + corner targeting brackets + scanline
@interface HUDCyberOverlayView : UIView
@property (nonatomic, strong) UIColor* accentColor;
- (void)triggerAlertPulse;
@end

@implementation HUDCyberOverlayView {
    CAGradientLayer* _scanLine;
    CAShapeLayer*    _bracketsLayer;
    CGFloat          _lastScanHeight;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.userInteractionEnabled = NO;
        self.backgroundColor = [UIColor clearColor];
        self.opaque = NO;
        _accentColor = theme_accent(HUDThemeCyber, 1.0);
        _lastScanHeight = 0.0;

        _bracketsLayer = [CAShapeLayer layer];
        _bracketsLayer.fillColor = UIColor.clearColor.CGColor;
        _bracketsLayer.lineWidth = 1.6;
        _bracketsLayer.lineCap = kCALineCapSquare;
        [self.layer addSublayer:_bracketsLayer];

        _scanLine = [CAGradientLayer layer];
        _scanLine.startPoint = CGPointMake(0.0, 0.5);
        _scanLine.endPoint   = CGPointMake(1.0, 0.5);
        _scanLine.opacity    = 0.35f;
        [self.layer addSublayer:_scanLine];

        [self applyColors];
    }
    return self;
}

- (void)setAccentColor:(UIColor*)accentColor {
    _accentColor = accentColor;
    [self applyColors];
    [self setNeedsDisplay];
}

- (void)applyColors {
    _bracketsLayer.strokeColor = [_accentColor colorWithAlphaComponent:0.88].CGColor;
    _bracketsLayer.shadowColor = _accentColor.CGColor;
    _bracketsLayer.shadowOpacity = 0.7f;
    _bracketsLayer.shadowRadius = 4.0f;
    _bracketsLayer.shadowOffset = CGSizeZero;

    _scanLine.colors = @[
        (id)[UIColor clearColor].CGColor,
        (id)[_accentColor colorWithAlphaComponent:0.55].CGColor,
        (id)[UIColor clearColor].CGColor
    ];
}

- (void)startScanAnimationForHeight:(CGFloat)h {
    _scanLine.hidden = UIAccessibilityIsReduceMotionEnabled();
    if (_scanLine.hidden) return;
    if (std::fabs(h - _lastScanHeight) < 2.0 && [_scanLine animationForKey:@"holoScan"] != nil) {
        return;
    }
    _lastScanHeight = h;
    [_scanLine removeAnimationForKey:@"holoScan"];
    CABasicAnimation* anim = [CABasicAnimation animationWithKeyPath:@"position.y"];
    anim.fromValue = @(0.0);
    anim.toValue   = @(MAX(120.0, h));
    anim.duration  = 5.5;
    anim.repeatCount = HUGE_VALF;
    anim.removedOnCompletion = NO;
    [_scanLine addAnimation:anim forKey:@"holoScan"];
}

- (void)triggerAlertPulse {
    CABasicAnimation* flash = [CABasicAnimation animationWithKeyPath:@"strokeColor"];
    flash.fromValue = (id)[UIColor colorWithRed:1.0 green:0.22 blue:0.34 alpha:1.0].CGColor;
    flash.toValue   = (id)[_accentColor colorWithAlphaComponent:0.88].CGColor;
    flash.duration  = 0.65;
    [_bracketsLayer addAnimation:flash forKey:@"alertPulse"];
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGRect b = self.bounds;
    if (CGRectIsEmpty(b)) return;
    CGFloat w = b.size.width, h = b.size.height;
    CGFloat arm = 12.0, pad = 2.0;

    UIBezierPath* p = [UIBezierPath bezierPath];
    // Top-left
    [p moveToPoint:CGPointMake(pad, pad + arm)];
    [p addLineToPoint:CGPointMake(pad, pad)];
    [p addLineToPoint:CGPointMake(pad + arm, pad)];
    // Top-right
    [p moveToPoint:CGPointMake(w - pad - arm, pad)];
    [p addLineToPoint:CGPointMake(w - pad, pad)];
    [p addLineToPoint:CGPointMake(w - pad, pad + arm)];
    // Bottom-left
    [p moveToPoint:CGPointMake(pad, h - pad - arm)];
    [p addLineToPoint:CGPointMake(pad, h - pad)];
    [p addLineToPoint:CGPointMake(pad + arm, h - pad)];
    // Bottom-right
    [p moveToPoint:CGPointMake(w - pad - arm, h - pad)];
    [p addLineToPoint:CGPointMake(w - pad, h - pad)];
    [p addLineToPoint:CGPointMake(w - pad, h - pad - arm)];

    _bracketsLayer.frame = b;
    _bracketsLayer.path = p.CGPath;
    _scanLine.frame = CGRectMake(0, 0, w, 1.5);
    [self startScanAnimationForHeight:h];
    [self setNeedsDisplay];
}

- (void)drawRect:(CGRect)rect {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx) return;
    CGContextSetFillColorWithColor(ctx, [_accentColor colorWithAlphaComponent:0.065].CGColor);
    for (CGFloat y = 14.0; y < rect.size.height; y += 18.0) {
        for (CGFloat x = 14.0; x < rect.size.width; x += 18.0) {
            CGContextFillRect(ctx, CGRectMake(x, y, 1.0, 1.0));
        }
    }
}
@end

// Radial Arc Telemetry Gauge (FPS / CPU)
@interface HUDRadialGaugeView : UIView
- (void)setProgress:(CGFloat)p valueText:(NSString*)val title:(NSString*)title color:(UIColor*)col;
@end

@implementation HUDRadialGaugeView {
    CAShapeLayer* _track;
    CAShapeLayer* _arc;
    UILabel*      _valLbl;
    UILabel*      _subLbl;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.backgroundColor = [UIColor clearColor];

        _track = [CAShapeLayer layer];
        _track.fillColor = UIColor.clearColor.CGColor;
        _track.strokeColor = [UIColor colorWithWhite:1.0 alpha:0.12].CGColor;
        _track.lineWidth = 2.6;
        _track.lineCap = kCALineCapRound;
        [self.layer addSublayer:_track];

        _arc = [CAShapeLayer layer];
        _arc.fillColor = UIColor.clearColor.CGColor;
        _arc.strokeColor = theme_accent(HUDThemeCyber, 1.0).CGColor;
        _arc.lineWidth = 2.8;
        _arc.lineCap = kCALineCapRound;
        _arc.strokeEnd = 0.0;
        _arc.shadowOpacity = 0.75f;
        _arc.shadowRadius = 3.5f;
        _arc.shadowOffset = CGSizeZero;
        [self.layer addSublayer:_arc];

        _valLbl = [[UILabel alloc] init];
        _valLbl.translatesAutoresizingMaskIntoConstraints = NO;
        _valLbl.font = hud_mono_font(9.2, YES);
        _valLbl.textAlignment = NSTextAlignmentCenter;
        _valLbl.textColor = [UIColor whiteColor];
        _valLbl.text = @"--";
        [self addSubview:_valLbl];

        _subLbl = [[UILabel alloc] init];
        _subLbl.translatesAutoresizingMaskIntoConstraints = NO;
        _subLbl.font = hud_mono_font(6.6, YES);
        _subLbl.textAlignment = NSTextAlignmentCenter;
        _subLbl.textColor = [UIColor colorWithWhite:0.65 alpha:1.0];
        [self addSubview:_subLbl];

        [NSLayoutConstraint activateConstraints:@[
            [_valLbl.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            [_valLbl.centerYAnchor constraintEqualToAnchor:self.centerYAnchor constant:-3.0],
            [_subLbl.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            [_subLbl.topAnchor constraintEqualToAnchor:_valLbl.bottomAnchor constant:-1.5],
        ]];
    }
    return self;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    CGPoint center = CGPointMake(CGRectGetMidX(self.bounds), CGRectGetMidY(self.bounds));
    CGFloat r = MAX(6.0, MIN(self.bounds.size.width, self.bounds.size.height) * 0.5 - 2.5);
    UIBezierPath* p = [UIBezierPath bezierPathWithArcCenter:center
                                                     radius:r
                                                 startAngle:(CGFloat)(M_PI * 0.75)
                                                   endAngle:(CGFloat)(M_PI * 2.25)
                                                  clockwise:YES];
    _track.path = p.CGPath;
    _arc.path   = p.CGPath;
}

- (void)setProgress:(CGFloat)p valueText:(NSString*)val title:(NSString*)title color:(UIColor*)col {
    CGFloat clamped = MAX(0.0, MIN(1.0, p));
    _arc.strokeEnd = clamped;
    _arc.strokeColor = col.CGColor;
    _arc.shadowColor = col.CGColor;
    _valLbl.text = val;
    _valLbl.textColor = col;
    _subLbl.text = title;
}
@end

// Neon Area Sparkline (Memory curve + Gradient fill + Frame Stall spikes)
@interface HUDSparklineView : UIView
@property (nonatomic, strong) UIColor* accentColor;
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
        self.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.04];
        self.layer.cornerRadius = 6.0;
        self.layer.borderWidth = 0.6;
        self.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.10].CGColor;
        self.layer.masksToBounds = YES;
        self.opaque = NO;
        _accentColor = theme_accent(HUDThemeCyber, 1.0);
        std::memset(_mem, 0, sizeof(_mem));
        std::memset(_frameMs, 0, sizeof(_frameMs));
    }
    return self;
}

- (void)setAccentColor:(UIColor*)accentColor {
    _accentColor = accentColor;
    self.layer.borderColor = [accentColor colorWithAlphaComponent:0.28].CGColor;
    [self setNeedsDisplay];
}

- (void)pushMemoryMB:(float)memMB maxFrameMs:(float)frameMs {
    _mem[_head]     = memMB;
    _frameMs[_head] = frameMs;
    _head = (_head + 1) % kSparkSamples;
    if (_count < kSparkSamples) _count++;
    [self setNeedsDisplay];
}

- (void)drawRect:(CGRect)rect {
    CGContextRef ctx = UIGraphicsGetCurrentContext();
    if (!ctx) return;
    CGFloat w = rect.size.width, h = rect.size.height;

    CGContextSetStrokeColorWithColor(ctx, [UIColor colorWithWhite:1.0 alpha:0.06].CGColor);
    CGContextSetLineWidth(ctx, 0.5);
    CGContextMoveToPoint(ctx, 0, h * 0.5);
    CGContextAddLineToPoint(ctx, w, h * 0.5);
    CGContextStrokePath(ctx);

    if (_count < 2) return;

    float minM = _mem[0], maxM = _mem[0];
    size_t start = (_head + kSparkSamples - _count) % kSparkSamples;
    for (size_t i = 0; i < _count; ++i) {
        float v = _mem[(start + i) % kSparkSamples];
        if (i == 0 || v < minM) minM = v;
        if (i == 0 || v > maxM) maxM = v;
    }
    float spanM = MAX(8.0f, (maxM - minM) * 1.18f);
    float baseM = MAX(0.0f, minM - spanM * 0.10f);

    CGFloat stepX = w / (CGFloat)(kSparkSamples - 1);

    for (size_t i = 0; i < _count; ++i) {
        float fm = _frameMs[(start + i) % kSparkSamples];
        if (fm < 22.0f) continue;
        CGFloat x = (CGFloat)(kSparkSamples - _count + i) * stepX;
        CGFloat barH = MIN(h, (CGFloat)(fm / 95.0f) * h);
        UIColor* barCol = (fm >= 50.0f)
            ? [UIColor colorWithRed:1.0 green:0.26 blue:0.38 alpha:0.72]
            : [UIColor colorWithRed:1.0 green:0.80 blue:0.22 alpha:0.52];
        [barCol setFill];
        UIRectFillUsingBlendMode(CGRectMake(x - 1.0, h - barH, 2.0, barH), kCGBlendModeNormal);
    }

    UIBezierPath* linePath = [UIBezierPath bezierPath];
    UIBezierPath* fillPath = [UIBezierPath bezierPath];
    CGPoint lastPt = CGPointZero;
    CGFloat firstX = 0.0;

    for (size_t i = 0; i < _count; ++i) {
        float v = _mem[(start + i) % kSparkSamples];
        CGFloat x = (CGFloat)(kSparkSamples - _count + i) * stepX;
        CGFloat ny = MAX(0.08, MIN(0.92, (CGFloat)((v - baseM) / spanM)));
        CGFloat y = h - (ny * h);
        CGPoint pt = CGPointMake(x, y);
        if (i == 0) {
            firstX = x;
            [linePath moveToPoint:pt];
            [fillPath moveToPoint:CGPointMake(x, h)];
            [fillPath addLineToPoint:pt];
        } else {
            [linePath addLineToPoint:pt];
            [fillPath addLineToPoint:pt];
        }
        lastPt = pt;
    }
    [fillPath addLineToPoint:CGPointMake(lastPt.x, h)];
    [fillPath closePath];

    CGContextSaveGState(ctx);
    [fillPath addClip];
    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    NSArray* cols = @[
        (id)[_accentColor colorWithAlphaComponent:0.36].CGColor,
        (id)[_accentColor colorWithAlphaComponent:0.01].CGColor
    ];
    CGGradientRef grad = CGGradientCreateWithColors(cs, (__bridge CFArrayRef)cols, nullptr);
    CGContextDrawLinearGradient(ctx, grad, CGPointMake(firstX, 0), CGPointMake(firstX, h), 0);
    CGGradientRelease(grad);
    CGColorSpaceRelease(cs);
    CGContextRestoreGState(ctx);

    CGContextSaveGState(ctx);
    CGContextSetShadowWithColor(ctx, CGSizeZero, 4.0, [_accentColor colorWithAlphaComponent:0.85].CGColor);
    linePath.lineWidth = 1.5;
    [_accentColor setStroke];
    [linePath stroke];
    [_accentColor setFill];
    CGContextFillEllipseInRect(ctx, CGRectMake(lastPt.x - 2.0, lastPt.y - 2.0, 4.0, 4.0));
    CGContextRestoreGState(ctx);
}
@end

// Floating Orbital Core Button (Minimized Mode)
@interface HUDOrbButton : UIButton
- (void)applyAccent:(UIColor*)accent alert:(BOOL)alert topText:(NSString*)top subText:(NSString*)sub;
@end

@implementation HUDOrbButton {
    UIVisualEffectView* _glass;
    CAShapeLayer*       _outerRing;
    UILabel*            _topLbl;
    UILabel*            _subLbl;
}

- (instancetype)initWithFrame:(CGRect)frame {
    if ((self = [super initWithFrame:frame])) {
        self.layer.cornerRadius = kOrbSize * 0.5;
        self.layer.shadowRadius = 10.0;
        self.layer.shadowOpacity = 0.65f;
        self.layer.shadowOffset = CGSizeZero;

        _glass = [[UIVisualEffectView alloc] initWithEffect:
            hud_make_glass_effect(theme_base(HUDThemeCyber, 0.72), YES)];
        _glass.frame = self.bounds;
        _glass.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
        _glass.layer.cornerRadius = kOrbSize * 0.5;
        _glass.clipsToBounds = YES;
        _glass.userInteractionEnabled = NO;
        [self addSubview:_glass];

        _outerRing = [CAShapeLayer layer];
        _outerRing.fillColor = UIColor.clearColor.CGColor;
        _outerRing.lineWidth = 2.0;
        _outerRing.lineDashPattern = @[ @14, @5, @6, @5 ];
        [self.layer addSublayer:_outerRing];

        _topLbl = [[UILabel alloc] init];
        _topLbl.translatesAutoresizingMaskIntoConstraints = NO;
        _topLbl.font = hud_mono_font(9.2, YES);
        _topLbl.textAlignment = NSTextAlignmentCenter;
        _topLbl.text = @"HUD";
        [self addSubview:_topLbl];

        _subLbl = [[UILabel alloc] init];
        _subLbl.translatesAutoresizingMaskIntoConstraints = NO;
        _subLbl.font = hud_mono_font(7.2, YES);
        _subLbl.textAlignment = NSTextAlignmentCenter;
        _subLbl.text = @"LIVE";
        [self addSubview:_subLbl];

        [NSLayoutConstraint activateConstraints:@[
            [_topLbl.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            [_topLbl.centerYAnchor constraintEqualToAnchor:self.centerYAnchor constant:-5.0],
            [_subLbl.centerXAnchor constraintEqualToAnchor:self.centerXAnchor],
            [_subLbl.topAnchor constraintEqualToAnchor:_topLbl.bottomAnchor constant:0.5],
        ]];

        CABasicAnimation* spin = [CABasicAnimation animationWithKeyPath:@"transform.rotation.z"];
        spin.fromValue = @(0.0);
        spin.toValue   = @(M_PI * 2.0);
        spin.duration  = 11.0;
        spin.repeatCount = HUGE_VALF;
        spin.removedOnCompletion = NO;
        if (!UIAccessibilityIsReduceMotionEnabled()) [_outerRing addAnimation:spin forKey:@"orbSpin"];
    }
    return self;
}

- (void)layoutSubviews {
    [super layoutSubviews];
    _outerRing.frame = self.bounds;
    UIBezierPath* p = [UIBezierPath bezierPathWithOvalInRect:CGRectInset(self.bounds, 2.0, 2.0)];
    _outerRing.path = p.CGPath;
}

- (void)applyAccent:(UIColor*)accent alert:(BOOL)alert topText:(NSString*)top subText:(NSString*)sub {
    UIColor* c = alert ? [UIColor colorWithRed:1.0 green:0.26 blue:0.38 alpha:1.0] : accent;
    _outerRing.strokeColor = c.CGColor;
    self.layer.shadowColor = c.CGColor;
    _topLbl.textColor = c;
    _subLbl.textColor = [UIColor colorWithWhite:0.86 alpha:0.95];
    _topLbl.text = top;
    _subLbl.text = sub;
}
@end

// Holographic Log Card Cell (True Card Mode + Compact Matrix Mode)
@interface HUDLogCardCell : UITableViewCell
@property (nonatomic, strong) UIView*  cardView;
@property (nonatomic, strong) UIView*  stripeView;
@property (nonatomic, strong) UILabel* metaLabel;
@property (nonatomic, strong) UILabel* bodyLabel;
- (void)setCompactMode:(BOOL)compact;
@end

@implementation HUDLogCardCell {
    NSLayoutConstraint* _cardTop;
    NSLayoutConstraint* _cardBottom;
    NSLayoutConstraint* _bodyToMeta;
    NSLayoutConstraint* _bodyToTop;
    NSLayoutConstraint* _bodyBottom;
    BOOL                _isCompact;
}

- (instancetype)initWithStyle:(UITableViewCellStyle)style reuseIdentifier:(NSString*)reuseIdentifier {
    if ((self = [super initWithStyle:style reuseIdentifier:reuseIdentifier])) {
        self.backgroundColor = [UIColor clearColor];
        self.contentView.backgroundColor = [UIColor clearColor];
        self.selectionStyle = UITableViewCellSelectionStyleNone;

        _cardView = [[UIView alloc] init];
        _cardView.translatesAutoresizingMaskIntoConstraints = NO;
        _cardView.layer.cornerRadius = 7.0;
        _cardView.layer.masksToBounds = YES;
        hud_smooth(_cardView.layer);
        _cardView.layer.borderWidth = 0.6;
        [self.contentView addSubview:_cardView];

        _stripeView = [[UIView alloc] init];
        _stripeView.translatesAutoresizingMaskIntoConstraints = NO;
        [_cardView addSubview:_stripeView];

        _metaLabel = [[UILabel alloc] init];
        _metaLabel.translatesAutoresizingMaskIntoConstraints = NO;
        _metaLabel.numberOfLines = 1;
        _metaLabel.lineBreakMode = NSLineBreakByTruncatingTail;
        [_cardView addSubview:_metaLabel];

        _bodyLabel = [[UILabel alloc] init];
        _bodyLabel.translatesAutoresizingMaskIntoConstraints = NO;
        _bodyLabel.numberOfLines = 0;
        _bodyLabel.lineBreakMode = NSLineBreakByCharWrapping;
        [_cardView addSubview:_bodyLabel];

        _cardTop    = [_cardView.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:2.0];
        _cardBottom = [_cardView.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-2.0];
        _bodyToMeta = [_bodyLabel.topAnchor constraintEqualToAnchor:_metaLabel.bottomAnchor constant:2.0];
        _bodyToTop  = [_bodyLabel.topAnchor constraintEqualToAnchor:_cardView.topAnchor constant:1.5];
        _bodyBottom = [_bodyLabel.bottomAnchor constraintEqualToAnchor:_cardView.bottomAnchor constant:-4.0];

        [NSLayoutConstraint activateConstraints:@[
            _cardTop,
            _cardBottom,
            [_cardView.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:6.0],
            [_cardView.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-6.0],

            [_stripeView.leadingAnchor constraintEqualToAnchor:_cardView.leadingAnchor],
            [_stripeView.topAnchor constraintEqualToAnchor:_cardView.topAnchor],
            [_stripeView.bottomAnchor constraintEqualToAnchor:_cardView.bottomAnchor],
            [_stripeView.widthAnchor constraintEqualToConstant:3.0],

            [_metaLabel.topAnchor constraintEqualToAnchor:_cardView.topAnchor constant:4.0],
            [_metaLabel.leadingAnchor constraintEqualToAnchor:_stripeView.trailingAnchor constant:6.0],
            [_metaLabel.trailingAnchor constraintEqualToAnchor:_cardView.trailingAnchor constant:-6.0],

            _bodyToMeta,
            _bodyBottom,
            [_bodyLabel.leadingAnchor constraintEqualToAnchor:_stripeView.trailingAnchor constant:6.0],
            [_bodyLabel.trailingAnchor constraintEqualToAnchor:_cardView.trailingAnchor constant:-6.0],
        ]];
        _isCompact = NO;
    }
    return self;
}

- (void)setCompactMode:(BOOL)compact {
    if (_isCompact == compact) return;
    _isCompact = compact;
    _metaLabel.hidden = compact;
    if (compact) {
        _bodyToMeta.active = NO;
        _bodyToTop.active  = YES;
        _cardTop.constant    = 0.5;
        _cardBottom.constant = -0.5;
        _bodyBottom.constant = -1.5;
        _cardView.layer.cornerRadius = 3.0;
    } else {
        _bodyToTop.active  = NO;
        _bodyToMeta.active = YES;
        _cardTop.constant    = 2.0;
        _cardBottom.constant = -2.0;
        _bodyBottom.constant = -4.0;
        _cardView.layer.cornerRadius = 7.0;
    }
}
@end

// Passthrough Window
@interface HUDPassthroughWindow : UIWindow
@end

@implementation HUDPassthroughWindow
- (UIView*)hitTest:(CGPoint)point withEvent:(UIEvent*)event {
    UIView* hit = [super hitTest:point withEvent:event];
    if (hit == self || hit == self.rootViewController.view) return nil;
    return hit;
}
@end

// ============================================================================
//  Main Quantum HUD View Controller
// ============================================================================

@interface HUDRootViewController : UIViewController <UITableViewDataSource, UITableViewDelegate, UITextFieldDelegate, UIScrollViewDelegate>
@property (nonatomic, strong) UIView*              container;
@property (nonatomic, strong) UIVisualEffectView*  glassBg;
@property (nonatomic, strong) UIView*              tintVeil;
@property (nonatomic, strong) HUDCyberOverlayView* cyberOverlay;
@property (nonatomic, strong) UIView*              headerView;
@property (nonatomic, strong) UIView*              pulseDot;
@property (nonatomic, strong) UILabel*             titleLabel;
@property (nonatomic, strong) UIView*              telemDeck;
@property (nonatomic, strong) HUDRadialGaugeView*  fpsGauge;
@property (nonatomic, strong) HUDRadialGaugeView*  cpuGauge;
@property (nonatomic, strong) HUDSparklineView*    sparkline;
@property (nonatomic, strong) UILabel*             telemetryLabel;
@property (nonatomic, strong) UILabel*             toastLabel;
@property (nonatomic, strong) UITableView*         tableView;
@property (nonatomic, strong) UITextField*         searchField;
@property (nonatomic, strong) HUDOrbButton*        orbBtn;
@property (nonatomic, strong) UIButton*            jumpBtn;
@property (nonatomic, strong) UIButton*            pauseBtn;
@property (nonatomic, strong) UIButton*            exportBtn;
@property (nonatomic, strong) UIButton*            diagToggleBtn;
@property (nonatomic, strong) UIButton*            dedupBtn;
@property (nonatomic, strong) UIButton*            viewModeBtn;
@property (nonatomic, strong) UIButton*            themeBtn;
@property (nonatomic, strong) UIScrollView*        chipScroll;
@property (nonatomic, strong) UIView*              toolbarView;
@property (nonatomic, strong) UIScrollView*        diagDrawer;
@property (nonatomic, strong) NSLayoutConstraint*  diagHeightConstraint;
@property (nonatomic, strong) NSArray<UIButton*>*  chipButtons;
@property (nonatomic, strong) NSArray<UIButton*>*  themedButtons;
@property (nonatomic, strong) CADisplayLink*       displayLink;
@property (nonatomic, weak)   UIWindow*            previousKeyWindow;

@property (nonatomic, assign) HUDChannelMode       channelMode;
@property (nonatomic, assign) HUDThemeId           themeId;
@property (nonatomic, assign) BOOL                 autoScroll;
@property (nonatomic, assign) BOOL                 diagExpanded;
@property (nonatomic, assign) BOOL                 compactMatrixMode;
@property (nonatomic, assign) BOOL                 stripCollapsed;
@property (nonatomic, assign) CGFloat              expandedHeightSaved;
@property (nonatomic, assign) uint64_t             lastRenderedGen;

- (void)refreshFromEngineForce:(BOOL)force;
- (void)setOverlayVisible:(BOOL)visible;
@end

@implementation HUDRootViewController {
    std::vector<RecordPtr>  _visible;
    std::unordered_set<uint64_t> _expanded;
    std::vector<QueryToken> _queryTokens;
    NSRegularExpression*    _queryRegex;
    BOOL                    _queryRegexInvalid;
    BOOL                    _initializedLayout;
    BOOL                    _programmaticScroll;
    uint32_t                _unreadCount;
    uint64_t                _lastSeenVisibleSeq;
    uint64_t                _lastErrCount;
    uint32_t                _markerSeq;
    double                  _lastMarkerElapsed;
    double                  _lastMarkerMemMB;
    int                     _alphaPresetIdx;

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
        _channelMode         = HUDChanAll;
        _themeId             = HUDThemeCyber;
        _autoScroll          = YES;
        _lastRenderedGen     = UINT64_MAX;
        _alphaPresetIdx      = 0;
        _expandedHeightSaved = kDefaultHeight;
        _lastMarkerMemMB     = current_memory_mb();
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
    [self applyActiveTheme];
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
        _expandedHeightSaved = h;
        self.container.frame = CGRectMake(safe.left + 8.0, safe.top + 8.0, w, h);
        self.orbBtn.frame = CGRectMake(CGRectGetWidth(self.view.bounds) - safe.right - kOrbSize - 10.0,
                                       safe.top + 16.0, kOrbSize, kOrbSize);
    } else {
        [self clampFramesToBounds];
    }
}

- (void)clampFramesToBounds {
    CGRect b = self.view.bounds;
    if (CGRectIsEmpty(b)) return;
    UIEdgeInsets safe = self.view.safeAreaInsets;

    CGRect cf = self.container.frame;
    CGFloat minH = self.stripCollapsed ? (kHeaderHeight + kTelemetryHeight + 4.0) : kMinOverlayHeight;
    CGFloat maxW = MAX(kMinOverlayWidth, b.size.width - safe.left - safe.right - 8.0);
    CGFloat maxH = MAX(minH, b.size.height - safe.top - safe.bottom - 8.0);
    cf.size.width  = MIN(MAX(cf.size.width, kMinOverlayWidth), maxW);
    cf.size.height = self.stripCollapsed ? minH : MIN(MAX(cf.size.height, minH), maxH);
    cf.origin.x = MAX(safe.left + 4.0, MIN(b.size.width - safe.right - cf.size.width - 4.0, cf.origin.x));
    cf.origin.y = MAX(safe.top + 4.0,  MIN(b.size.height - safe.bottom - kHeaderHeight - 4.0, cf.origin.y));
    self.container.frame = cf;

    CGRect bf = self.orbBtn.frame;
    bf.origin.x = MAX(safe.left + 4.0, MIN(b.size.width - safe.right - bf.size.width - 4.0, bf.origin.x));
    bf.origin.y = MAX(safe.top + 4.0,  MIN(b.size.height - safe.bottom - bf.size.height - 4.0, bf.origin.y));
    self.orbBtn.frame = bf;
}

- (UIButton*)makeCyberBtn:(NSString*)title symbol:(NSString*)sym action:(SEL)action width:(CGFloat)w fontSize:(CGFloat)fs {
    UIButton* btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    btn.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.07];
    btn.layer.cornerRadius = 7.0;
    hud_smooth(btn.layer);
    btn.layer.borderWidth = 0.75;
    btn.titleLabel.font = hud_mono_font(fs, YES);

    UIImage* icon = sym ? hud_symbol(sym, fs + 1.5) : nil;
    if (icon) {
        [btn setImage:icon forState:UIControlStateNormal];
    } else if (title) {
        [btn setTitle:title forState:UIControlStateNormal];
    }
    [btn addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    if (w > 0) [btn.widthAnchor constraintEqualToConstant:w].active = YES;
    return btn;
}

- (void)setupViews {
    NSMutableArray<UIButton*>* tbtns = [NSMutableArray array];

    UIView* container = [[UIView alloc] initWithFrame:CGRectMake(8, 48, kDefaultWidth, kDefaultHeight)];
    container.backgroundColor = [UIColor clearColor];
    container.layer.cornerRadius = 22.0;
    hud_smooth(container.layer);
    container.layer.borderWidth = 1.0;
    container.layer.masksToBounds = YES;
    [self.view addSubview:container];
    self.container = container;

    // Layer 0: Liquid Glass / UltraThinMaterial backdrop
    UIVisualEffectView* glass = [[UIVisualEffectView alloc] initWithEffect:
        hud_make_glass_effect(theme_base(self.themeId, 0.55), NO)];
    glass.translatesAutoresizingMaskIntoConstraints = NO;
    glass.userInteractionEnabled = NO;
    [container addSubview:glass];
    self.glassBg = glass;

    // Layer 1: Dark obsidian contrast veil
    UIView* veil = [[UIView alloc] init];
    veil.translatesAutoresizingMaskIntoConstraints = NO;
    veil.userInteractionEnabled = NO;
    [container addSubview:veil];
    self.tintVeil = veil;

    // Layer 2: Holographic dot-matrix + corner brackets + scanline
    HUDCyberOverlayView* cyber = [[HUDCyberOverlayView alloc] initWithFrame:CGRectZero];
    cyber.translatesAutoresizingMaskIntoConstraints = NO;
    [container addSubview:cyber];
    self.cyberOverlay = cyber;

    // 1) Command Header Bar (Pan to move, Double-Tap to fold into telemetry strip)
    UIView* header = [[UIView alloc] init];
    header.translatesAutoresizingMaskIntoConstraints = NO;
    header.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.045];
    [header addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPanContainer:)]];
    UITapGestureRecognizer* dblTap = [[UITapGestureRecognizer alloc] initWithTarget:self action:@selector(onToggleStripCollapse)];
    dblTap.numberOfTapsRequired = 2;
    [header addGestureRecognizer:dblTap];
    [container addSubview:header];
    self.headerView = header;

    UIView* dot = [[UIView alloc] init];
    dot.translatesAutoresizingMaskIntoConstraints = NO;
    dot.layer.cornerRadius = 3.5;
    [header addSubview:dot];
    self.pulseDot = dot;

    CABasicAnimation* pulse = [CABasicAnimation animationWithKeyPath:@"opacity"];
    pulse.fromValue = @(1.0); pulse.toValue = @(0.25);
    pulse.duration = 1.1; pulse.autoreverses = YES;
    pulse.repeatCount = HUGE_VALF; pulse.removedOnCompletion = NO;
    [dot.layer addAnimation:pulse forKey:@"livePulse"];

    UILabel* title = [[UILabel alloc] init];
    title.translatesAutoresizingMaskIntoConstraints = NO;
    title.text = @"QUANTUM HUD v27";
    title.textColor = [UIColor colorWithWhite:0.96 alpha:1.0];
    title.font = hud_mono_font(9.0, YES);
    title.adjustsFontSizeToFitWidth = YES;
    title.minimumScaleFactor = 0.62;
    [header addSubview:title];
    self.titleLabel = title;

    UIButton* themeBtn = [self makeCyberBtn:@"THM"  symbol:nil      action:@selector(onCycleTheme) width:32.0 fontSize:8.2];
    UIButton* alphaBtn = [self makeCyberBtn:@"α"    symbol:nil      action:@selector(onCycleAlpha) width:24.0 fontSize:10.0];
    UIButton* diagBtn  = [self makeCyberBtn:@"DIAG" symbol:nil      action:@selector(onToggleDiag) width:38.0 fontSize:8.2];
    UIButton* minBtn   = [self makeCyberBtn:@"—"    symbol:@"minus" action:@selector(onMinimize)   width:26.0 fontSize:9.5];
    self.themeBtn      = themeBtn;
    self.diagToggleBtn = diagBtn;
    [tbtns addObjectsFromArray:@[themeBtn, alphaBtn, diagBtn, minBtn]];
    [header addSubview:themeBtn];
    [header addSubview:alphaBtn];
    [header addSubview:diagBtn];
    [header addSubview:minBtn];

    // 2) Spacecraft Telemetry Deck
    UIView* deck = [[UIView alloc] init];
    deck.translatesAutoresizingMaskIntoConstraints = NO;
    deck.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.22];
    [container addSubview:deck];
    self.telemDeck = deck;

    HUDRadialGaugeView* fpsG = [[HUDRadialGaugeView alloc] initWithFrame:CGRectZero];
    fpsG.translatesAutoresizingMaskIntoConstraints = NO;
    [deck addSubview:fpsG];
    self.fpsGauge = fpsG;

    HUDRadialGaugeView* cpuG = [[HUDRadialGaugeView alloc] initWithFrame:CGRectZero];
    cpuG.translatesAutoresizingMaskIntoConstraints = NO;
    [deck addSubview:cpuG];
    self.cpuGauge = cpuG;

    HUDSparklineView* spark = [[HUDSparklineView alloc] initWithFrame:CGRectZero];
    spark.translatesAutoresizingMaskIntoConstraints = NO;
    [deck addSubview:spark];
    self.sparkline = spark;

    UILabel* tlbl = [[UILabel alloc] init];
    tlbl.translatesAutoresizingMaskIntoConstraints = NO;
    tlbl.font = hud_mono_font(8.3, YES);
    tlbl.textColor = [UIColor colorWithWhite:0.84 alpha:0.95];
    tlbl.adjustsFontSizeToFitWidth = YES;
    tlbl.minimumScaleFactor = 0.7;
    tlbl.text = @"MEM --MB · AVAIL -- · --TH · 0/s";
    [deck addSubview:tlbl];
    self.telemetryLabel = tlbl;

    // 3) Glowing Pill Channel Bar
    UIScrollView* chipScroll = [[UIScrollView alloc] init];
    chipScroll.translatesAutoresizingMaskIntoConstraints = NO;
    chipScroll.showsHorizontalScrollIndicator = NO;
    [container addSubview:chipScroll];
    self.chipScroll = chipScroll;

    UIStackView* chipStack = [[UIStackView alloc] init];
    chipStack.translatesAutoresizingMaskIntoConstraints = NO;
    chipStack.axis = UILayoutConstraintAxisHorizontal;
    chipStack.spacing = 4.5;
    [chipScroll addSubview:chipStack];

    NSMutableArray<UIButton*>* cbtns = [NSMutableArray arrayWithCapacity:HUDChanCount];
    for (int i = 0; i < HUDChanCount; ++i) {
        UIButton* cb = [self makeCyberBtn:safe_nsstring(chan_title((HUDChannelMode)i))
                                   symbol:nil action:@selector(onChipTapped:) width:0 fontSize:8.2];
        cb.tag = i;
        cb.layer.cornerRadius = 10.0;
        hud_set_btn_insets(cb, UIEdgeInsetsMake(0, 8.5, 0, 8.5));
        [cb.heightAnchor constraintEqualToConstant:20.0].active = YES;
        [chipStack addArrangedSubview:cb];
        [cbtns addObject:cb];
    }
    self.chipButtons = cbtns;

    // 4) Search & Tactical Action Toolbar
    UIView* toolbar = [[UIView alloc] init];
    toolbar.translatesAutoresizingMaskIntoConstraints = NO;
    [container addSubview:toolbar];
    self.toolbarView = toolbar;

    UITextField* search = [[UITextField alloc] init];
    search.translatesAutoresizingMaskIntoConstraints = NO;
    search.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.08];
    search.layer.cornerRadius = 10.0;
    hud_smooth(search.layer);
    search.layer.borderWidth = 0.75;
    search.font = hud_mono_font(9.4, NO);
    search.textColor = [UIColor whiteColor];
    search.autocorrectionType = UITextAutocorrectionTypeNo;
    search.autocapitalizationType = UITextAutocapitalizationTypeNone;
    search.clearButtonMode = UITextFieldViewModeWhileEditing;
    search.returnKeyType = UIReturnKeyDone;
    search.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 8, 1)];
    search.leftViewMode = UITextFieldViewModeAlways;
    search.attributedPlaceholder = [[NSAttributedString alloc] initWithString:@"⌘ t:MAIN -dbg /re/"
        attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:0.54 alpha:1.0]}];
    search.delegate = self;
    [search addTarget:self action:@selector(onSearchChanged:) forControlEvents:UIControlEventEditingChanged];
    [toolbar addSubview:search];
    self.searchField = search;

    UIButton* viewBtn = [self makeCyberBtn:@"CRD" symbol:nil                  action:@selector(onToggleDensity) width:0 fontSize:8.0];
    UIButton* clrBtn  = [self makeCyberBtn:@"CLR" symbol:@"trash"             action:@selector(onClear)         width:0 fontSize:8.2];
    UIButton* cpyBtn  = [self makeCyberBtn:@"CPY" symbol:@"doc.on.doc"        action:@selector(onCopy)          width:0 fontSize:8.2];
    UIButton* expBtn  = [self makeCyberBtn:@"EXP" symbol:@"square.and.arrow.up" action:@selector(onExport)      width:0 fontSize:8.2];
    UIButton* pauBtn  = [self makeCyberBtn:@"⏸"   symbol:@"pause.fill"        action:@selector(onPause)         width:0 fontSize:8.5];
    self.viewModeBtn = viewBtn;
    self.exportBtn   = expBtn;
    self.pauseBtn    = pauBtn;
    [tbtns addObjectsFromArray:@[viewBtn, clrBtn, cpyBtn, expBtn, pauBtn]];

    UIStackView* btnStack = [[UIStackView alloc] initWithArrangedSubviews:@[viewBtn, clrBtn, cpyBtn, expBtn, pauBtn]];
    btnStack.translatesAutoresizingMaskIntoConstraints = NO;
    btnStack.axis = UILayoutConstraintAxisHorizontal;
    btnStack.spacing = 3.5;
    btnStack.distribution = UIStackViewDistributionFillEqually;
    [toolbar addSubview:btnStack];

    // 5) Collapsible Forensics Command Drawer
    UIScrollView* diagDrawer = [[UIScrollView alloc] init];
    diagDrawer.translatesAutoresizingMaskIntoConstraints = NO;
    diagDrawer.backgroundColor = [UIColor colorWithWhite:0.0 alpha:0.28];
    diagDrawer.showsHorizontalScrollIndicator = NO;
    diagDrawer.clipsToBounds = YES;
    [container addSubview:diagDrawer];
    self.diagDrawer = diagDrawer;

    UIStackView* diagStack = [[UIStackView alloc] init];
    diagStack.translatesAutoresizingMaskIntoConstraints = NO;
    diagStack.axis = UILayoutConstraintAxisHorizontal;
    diagStack.spacing = 4.5;
    [diagDrawer addSubview:diagStack];

    auto addDiagBtn = ^UIButton*(NSString* t, SEL sel, UIColor* borderCol) {
        UIButton* b = [self makeCyberBtn:t symbol:nil action:sel width:0 fontSize:8.2];
        b.layer.cornerRadius = 8.0;
        hud_set_btn_insets(b, UIEdgeInsetsMake(0, 8, 0, 8));
        b.layer.borderColor = borderCol.CGColor;
        [b setTitleColor:borderCol forState:UIControlStateNormal];
        [b.heightAnchor constraintEqualToConstant:21.0].active = YES;
        [diagStack addArrangedSubview:b];
        return b;
    };

    UIColor* colOrange = [UIColor colorWithRed:1.00 green:0.62 blue:0.26 alpha:0.95];
    UIColor* colCyan   = [UIColor colorWithRed:0.30 green:0.92 blue:1.00 alpha:0.95];
    UIColor* colGold   = [UIColor colorWithRed:1.00 green:0.84 blue:0.30 alpha:0.95];
    UIColor* colMint   = [UIColor colorWithRed:0.32 green:0.98 blue:0.78 alpha:0.95];
    UIColor* colPink   = [UIColor colorWithRed:1.00 green:0.42 blue:0.65 alpha:0.95];

    addDiagBtn(@"MACHO", @selector(onDiagMachO),        colOrange);
    addDiagBtn(@"INSP",  @selector(onDiagInspectImage), colOrange);
    addDiagBtn(@"CSOPS", @selector(onDiagCodeSign),     colPink);
    addDiagBtn(@"SDK",   @selector(onDiagSDK),          colCyan);
    addDiagBtn(@"PORTS", @selector(onDiagPorts),        colGold);
    addDiagBtn(@"THRD",  @selector(onDiagThreads),      colCyan);
    addDiagBtn(@"SNAP",  @selector(onDiagSnapshot),     colCyan);
    addDiagBtn(@"MARK",  @selector(onDiagMarker),       colMint);
    self.dedupBtn = addDiagBtn(@"DEDUP:ON", @selector(onDiagToggleDedup), colMint);
    addDiagBtn(@"JSONL", @selector(onExportJSONL),      colGold);

    // 6) Log Stream TableView
    UITableView* tv = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.backgroundColor = [UIColor clearColor];
    tv.separatorStyle = UITableViewCellSeparatorStyleNone;
    tv.dataSource = self;
    tv.delegate = self;
    tv.rowHeight = UITableViewAutomaticDimension;
    tv.estimatedRowHeight = 42.0;
    tv.indicatorStyle = UIScrollViewIndicatorStyleWhite;
    tv.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    [tv registerClass:[HUDLogCardCell class] forCellReuseIdentifier:@"HUDLogCardCell"];

    UILongPressGestureRecognizer* lp = [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(onLongPressTable:)];
    lp.minimumPressDuration = 0.35;
    if (@available(iOS 13.0, *)) { /* القائمة السياقية تحل محله */ }
    else [tv addGestureRecognizer:lp];
    [container addSubview:tv];
    self.tableView = tv;

    // 7) Jump-to-Live Capsule
    UIButton* jumpBtn = [self makeCyberBtn:@"↓ LIVE" symbol:nil action:@selector(onJumpBottom) width:0 fontSize:8.8];
    hud_set_btn_insets(jumpBtn, UIEdgeInsetsMake(0, 10, 0, 10));
    jumpBtn.layer.cornerRadius = 12.0;
    jumpBtn.hidden = YES;
    [container addSubview:jumpBtn];
    self.jumpBtn = jumpBtn;
    [tbtns addObject:jumpBtn];

    // 8) Resize Handle
    UILabel* resizeGrip = [[UILabel alloc] init];
    resizeGrip.translatesAutoresizingMaskIntoConstraints = NO;
    resizeGrip.text = @"◿";
    resizeGrip.textAlignment = NSTextAlignmentCenter;
    resizeGrip.font = [UIFont systemFontOfSize:13.0 weight:UIFontWeightBold];
    resizeGrip.textColor = [UIColor colorWithWhite:0.78 alpha:0.85];
    resizeGrip.userInteractionEnabled = YES;
    [resizeGrip addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onResizePan:)]];
    [container addSubview:resizeGrip];

    // 9) Floating Holographic Toast
    UILabel* toast = [[UILabel alloc] init];
    toast.translatesAutoresizingMaskIntoConstraints = NO;
    toast.textColor = [UIColor whiteColor];
    toast.font = hud_mono_font(9.2, YES);
    toast.textAlignment = NSTextAlignmentCenter;
    toast.layer.cornerRadius = 11.0;
    toast.layer.borderWidth = 0.8;
    toast.layer.masksToBounds = YES;
    toast.alpha = 0.0;
    [container addSubview:toast];
    self.toastLabel = toast;

    self.themedButtons = tbtns;
    self.diagHeightConstraint = [diagDrawer.heightAnchor constraintEqualToConstant:0.0];

    [NSLayoutConstraint activateConstraints:@[
        [glass.topAnchor constraintEqualToAnchor:container.topAnchor],
        [glass.bottomAnchor constraintEqualToAnchor:container.bottomAnchor],
        [glass.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [glass.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],

        [veil.topAnchor constraintEqualToAnchor:container.topAnchor],
        [veil.bottomAnchor constraintEqualToAnchor:container.bottomAnchor],
        [veil.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [veil.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],

        [cyber.topAnchor constraintEqualToAnchor:container.topAnchor],
        [cyber.bottomAnchor constraintEqualToAnchor:container.bottomAnchor],
        [cyber.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [cyber.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],

        // Header
        [header.topAnchor constraintEqualToAnchor:container.topAnchor],
        [header.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [header.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [header.heightAnchor constraintEqualToConstant:kHeaderHeight],

        [dot.leadingAnchor constraintEqualToAnchor:header.leadingAnchor constant:10.0],
        [dot.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [dot.widthAnchor constraintEqualToConstant:7.0],
        [dot.heightAnchor constraintEqualToConstant:7.0],

        [minBtn.trailingAnchor constraintEqualToAnchor:header.trailingAnchor constant:-7.0],
        [minBtn.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [minBtn.heightAnchor constraintEqualToConstant:22.0],

        [diagBtn.trailingAnchor constraintEqualToAnchor:minBtn.leadingAnchor constant:-4.0],
        [diagBtn.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [diagBtn.heightAnchor constraintEqualToConstant:22.0],

        [alphaBtn.trailingAnchor constraintEqualToAnchor:diagBtn.leadingAnchor constant:-4.0],
        [alphaBtn.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [alphaBtn.heightAnchor constraintEqualToConstant:22.0],

        [themeBtn.trailingAnchor constraintEqualToAnchor:alphaBtn.leadingAnchor constant:-4.0],
        [themeBtn.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [themeBtn.heightAnchor constraintEqualToConstant:22.0],

        [title.leadingAnchor constraintEqualToAnchor:dot.trailingAnchor constant:6.0],
        [title.trailingAnchor constraintEqualToAnchor:themeBtn.leadingAnchor constant:-5.0],
        [title.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],

        // Telemetry Deck
        [deck.topAnchor constraintEqualToAnchor:header.bottomAnchor],
        [deck.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [deck.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [deck.heightAnchor constraintEqualToConstant:kTelemetryHeight],

        [fpsG.leadingAnchor constraintEqualToAnchor:deck.leadingAnchor constant:8.0],
        [fpsG.centerYAnchor constraintEqualToAnchor:deck.centerYAnchor],
        [fpsG.widthAnchor constraintEqualToConstant:36.0],
        [fpsG.heightAnchor constraintEqualToConstant:36.0],

        [cpuG.leadingAnchor constraintEqualToAnchor:fpsG.trailingAnchor constant:5.0],
        [cpuG.centerYAnchor constraintEqualToAnchor:deck.centerYAnchor],
        [cpuG.widthAnchor constraintEqualToConstant:36.0],
        [cpuG.heightAnchor constraintEqualToConstant:36.0],

        [spark.leadingAnchor constraintEqualToAnchor:cpuG.trailingAnchor constant:7.0],
        [spark.trailingAnchor constraintEqualToAnchor:deck.trailingAnchor constant:-8.0],
        [spark.topAnchor constraintEqualToAnchor:deck.topAnchor constant:4.0],
        [spark.heightAnchor constraintEqualToConstant:22.0],

        [tlbl.leadingAnchor constraintEqualToAnchor:spark.leadingAnchor],
        [tlbl.trailingAnchor constraintEqualToAnchor:spark.trailingAnchor],
        [tlbl.topAnchor constraintEqualToAnchor:spark.bottomAnchor constant:2.0],

        // Channel Chips
        [chipScroll.topAnchor constraintEqualToAnchor:deck.bottomAnchor],
        [chipScroll.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [chipScroll.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [chipScroll.heightAnchor constraintEqualToConstant:kChipBarHeight],

        [chipStack.leadingAnchor constraintEqualToAnchor:chipScroll.contentLayoutGuide.leadingAnchor constant:7.0],
        [chipStack.trailingAnchor constraintEqualToAnchor:chipScroll.contentLayoutGuide.trailingAnchor constant:-7.0],
        [chipStack.centerYAnchor constraintEqualToAnchor:chipScroll.frameLayoutGuide.centerYAnchor],

        // Toolbar
        [toolbar.topAnchor constraintEqualToAnchor:chipScroll.bottomAnchor],
        [toolbar.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [toolbar.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [toolbar.heightAnchor constraintEqualToConstant:kToolbarHeight],

        [btnStack.trailingAnchor constraintEqualToAnchor:toolbar.trailingAnchor constant:-7.0],
        [btnStack.centerYAnchor constraintEqualToAnchor:toolbar.centerYAnchor],
        [btnStack.widthAnchor constraintEqualToConstant:156.0],
        [btnStack.heightAnchor constraintEqualToConstant:24.0],

        [search.leadingAnchor constraintEqualToAnchor:toolbar.leadingAnchor constant:7.0],
        [search.trailingAnchor constraintEqualToAnchor:btnStack.leadingAnchor constant:-6.0],
        [search.centerYAnchor constraintEqualToAnchor:toolbar.centerYAnchor],
        [search.heightAnchor constraintEqualToConstant:24.0],

        // Collapsible DIAG Drawer
        [diagDrawer.topAnchor constraintEqualToAnchor:toolbar.bottomAnchor],
        [diagDrawer.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [diagDrawer.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        self.diagHeightConstraint,

        [diagStack.leadingAnchor constraintEqualToAnchor:diagDrawer.contentLayoutGuide.leadingAnchor constant:7.0],
        [diagStack.trailingAnchor constraintEqualToAnchor:diagDrawer.contentLayoutGuide.trailingAnchor constant:-7.0],
        [diagStack.centerYAnchor constraintEqualToAnchor:diagDrawer.frameLayoutGuide.centerYAnchor],

        // Table
        [tv.topAnchor constraintEqualToAnchor:diagDrawer.bottomAnchor constant:2.0],
        [tv.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [tv.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [tv.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-4.0],

        // Jump-to-Live
        [jumpBtn.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-28.0],
        [jumpBtn.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-10.0],
        [jumpBtn.heightAnchor constraintEqualToConstant:24.0],

        // Resize Grip
        [resizeGrip.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-2.0],
        [resizeGrip.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-2.0],
        [resizeGrip.widthAnchor constraintEqualToConstant:24.0],
        [resizeGrip.heightAnchor constraintEqualToConstant:24.0],

        // Toast
        [toast.centerXAnchor constraintEqualToAnchor:container.centerXAnchor],
        [toast.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-12.0],
        [toast.heightAnchor constraintEqualToConstant:24.0],
        [toast.widthAnchor constraintGreaterThanOrEqualToConstant:120.0],
    ]];

    // Minimized Orbital Core Button
    HUDOrbButton* orb = [[HUDOrbButton alloc] initWithFrame:CGRectMake(12, 60, kOrbSize, kOrbSize)];
    orb.hidden = YES;
    [orb addTarget:self action:@selector(onRestore) forControlEvents:UIControlEventTouchUpInside];
    [orb addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPanOrb:)]];
    [self.view addSubview:orb];
    self.orbBtn = orb;
}

- (void)applyActiveTheme {
    static const CGFloat kVeilAlphas[] = { 0.72, 0.54, 0.34, 0.16 };
    CGFloat veilA = kVeilAlphas[_alphaPresetIdx % 4];

    UIColor* acc  = theme_accent(self.themeId, 1.0);
    UIColor* base = theme_base(self.themeId, veilA);

    self.glassBg.effect = hud_make_glass_effect(theme_base(self.themeId, 0.38), NO);
    self.tintVeil.backgroundColor = base;
    self.container.layer.borderColor = [acc colorWithAlphaComponent:0.48].CGColor;
    self.cyberOverlay.accentColor = acc;
    self.sparkline.accentColor = acc;
    self.pulseDot.backgroundColor = acc;
    self.pulseDot.layer.shadowColor = acc.CGColor;
    self.pulseDot.layer.shadowOpacity = 0.9f;
    self.pulseDot.layer.shadowRadius = 4.0f;
    self.pulseDot.layer.shadowOffset = CGSizeZero;

    self.searchField.tintColor = acc;
    self.searchField.layer.borderColor = _queryRegexInvalid
        ? [UIColor colorWithRed:1.0 green:0.28 blue:0.38 alpha:0.95].CGColor
        : [acc colorWithAlphaComponent:0.28].CGColor;

    self.toastLabel.backgroundColor = theme_base(self.themeId, 0.94);
    self.toastLabel.layer.borderColor = [acc colorWithAlphaComponent:0.75].CGColor;

    for (UIButton* b in self.themedButtons) {
        b.layer.borderColor = [acc colorWithAlphaComponent:0.35].CGColor;
        b.tintColor = [UIColor colorWithWhite:0.92 alpha:1.0];
        [b setTitleColor:[UIColor colorWithWhite:0.92 alpha:1.0] forState:UIControlStateNormal];
    }
    self.diagToggleBtn.backgroundColor = self.diagExpanded
        ? [acc colorWithAlphaComponent:0.28]
        : [UIColor colorWithWhite:1.0 alpha:0.07];
    self.jumpBtn.backgroundColor = [acc colorWithAlphaComponent:0.24];
    self.jumpBtn.layer.borderColor = acc.CGColor;

    [self updateChipStyles];
    [self.tableView reloadData];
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

    if (_windowStartTs <= 0.0) { _windowStartTs = ts; return; }
    CFTimeInterval dt = ts - _windowStartTs;
    if (dt < 0.5) return;

    _lastFPS = (double)_frameCount / dt;
    float peakMs = _maxFrameMs;
    _frameCount = 0; _maxFrameMs = 0.0f;
    _windowStartTs = ts;

    bool fullSample = !self.container.hidden && ((_sampleTickDiv++ & 1U) == 0U);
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
        UIColor* fpsCol = (_lastFPS >= 52.0)
            ? [UIColor colorWithRed:0.24 green:0.98 blue:0.60 alpha:1.0]
            : ((_lastFPS >= 30.0)
                ? [UIColor colorWithRed:1.0 green:0.80 blue:0.24 alpha:1.0]
                : [UIColor colorWithRed:1.0 green:0.28 blue:0.40 alpha:1.0]);
        [self.fpsGauge setProgress:(CGFloat)(_lastFPS / 60.0)
                         valueText:[NSString stringWithFormat:@"%.0f", _lastFPS]
                             title:@"FPS" color:fpsCol];

        UIColor* cpuCol = (snap.cpu_pct < 65.0)
            ? theme_accent(self.themeId, 1.0)
            : ((snap.cpu_pct < 120.0)
                ? [UIColor colorWithRed:1.0 green:0.78 blue:0.24 alpha:1.0]
                : [UIColor colorWithRed:1.0 green:0.28 blue:0.40 alpha:1.0]);
        [self.cpuGauge setProgress:(CGFloat)(snap.cpu_pct / 160.0)
                         valueText:[NSString stringWithFormat:@"%.0f%%", snap.cpu_pct]
                             title:@"CPU" color:cpuCol];

        [self.sparkline pushMemoryMB:(float)snap.mem_mb maxFrameMs:peakMs];
        NSString* avStr = (snap.avail_mb >= 0.0) ? [NSString stringWithFormat:@"%.0fM", snap.avail_mb] : @"?";
        self.telemetryLabel.text = [NSString stringWithFormat:
            @"MEM %.0fMB · AVAIL %@ · %uTH · %.0f/s",
            snap.mem_mb, avStr, snap.thread_count, rate];
    } else if (_lastErrCount == 0) {
        [self.orbBtn applyAccent:theme_accent(self.themeId, 1.0)
                           alert:NO
                         topText:[NSString stringWithFormat:@"%.0fM", snap.mem_mb]
                         subText:[NSString stringWithFormat:@"%.0fFPS", _lastFPS]];
    }
}

- (void)updateChipStyles {
    UIColor* acc = theme_accent(self.themeId, 1.0);
    for (UIButton* btn in self.chipButtons) {
        BOOL active = (btn.tag == (NSInteger)self.channelMode);
        if (active) {
            btn.backgroundColor = [acc colorWithAlphaComponent:0.26];
            btn.layer.borderColor = acc.CGColor;
            btn.layer.shadowColor = acc.CGColor;
            btn.layer.shadowOpacity = 0.55f;
            btn.layer.shadowRadius = 4.0f;
            btn.layer.shadowOffset = CGSizeZero;
            [btn setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
        } else {
            btn.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.05];
            btn.layer.borderColor = [UIColor colorWithWhite:1.0 alpha:0.14].CGColor;
            btn.layer.shadowOpacity = 0.0f;
            [btn setTitleColor:[UIColor colorWithWhite:0.72 alpha:1.0] forState:UIControlStateNormal];
        }
    }
}

- (void)showToast:(NSString*)msg {
    self.toastLabel.text = [NSString stringWithFormat:@"  ✦ %@  ", msg];
    [UIView animateWithDuration:0.14 animations:^{
        self.toastLabel.alpha = 1.0;
    } completion:^(BOOL finished) {
        (void)finished;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(950 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            [UIView animateWithDuration:0.24 animations:^{ self.toastLabel.alpha = 0.0; }];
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
        ? [NSString stringWithFormat:@"↓ +%u LIVE", _unreadCount]
        : @"↓ LIVE";
    [self.jumpBtn setTitle:t forState:UIControlStateNormal];
}

- (BOOL)recordMatchesActiveQuery:(const LogRecord&)rec {
    if (!rec_matches_channel(rec, self.channelMode)) return false;
    if (_queryRegex) {
        NSString* s = safe_nsstring(rec.body);
        NSRange range = NSMakeRange(0, MIN(s.length, kMaxRegexChars));
        return [_queryRegex firstMatchInString:s options:0 range:range] != nil;
    }
    return rec_matches_tokens(rec, _queryTokens);
}

- (void)refreshFromEngineForce:(BOOL)force {
    LogEngine& eng = engine();
    uint64_t total = 0, ok = 0, wrn = 0, err = 0, hok = 0, dup = 0, gen = 0;
    std::vector<RecordPtr> snapshot;
    const bool uiHidden = self.container.hidden || self.stripCollapsed;

    {
        std::lock_guard<std::mutex> lk(eng.mtx);
        gen = eng.generation;
        if (!force && gen == self.lastRenderedGen) return;
        total = eng.seq; ok = eng.cnt_ok; wrn = eng.cnt_wrn;
        err = eng.cnt_err; hok = eng.cnt_hok; dup = eng.cnt_dropped_dup;
        if (!uiHidden) snapshot.assign(eng.ring.begin(), eng.ring.end());
    }

    self.lastRenderedGen = gen;
    if (err > _lastErrCount && !self.container.hidden) {
        [self.cyberOverlay triggerAlertPulse];
    }
    _lastErrCount = err;

    if (!uiHidden) {
        _visible.clear();
        _visible.reserve(snapshot.size());
        uint64_t newestSeq = 0;
        uint32_t newlyAdded = 0;
        for (auto& rec : snapshot) {
            if (![self recordMatchesActiveQuery:*rec]) continue;
            if (rec->seq > newestSeq) newestSeq = rec->seq;
            if (!self.autoScroll && _lastSeenVisibleSeq > 0 && rec->seq > _lastSeenVisibleSeq) newlyAdded++;
            _visible.push_back(std::move(rec));
        }
        if (self.autoScroll) {
            _lastSeenVisibleSeq = newestSeq;
            _unreadCount = 0;
        } else if (newlyAdded > 0) {
            _unreadCount += newlyAdded;
            _lastSeenVisibleSeq = std::max(_lastSeenVisibleSeq, newestSeq);
        }
    }

    self.titleLabel.text = [NSString stringWithFormat:
        @"#%llu(%zu) O:%llu W:%llu E:%llu H:%llu%@",
        (unsigned long long)total, _visible.size(),
        (unsigned long long)ok, (unsigned long long)wrn,
        (unsigned long long)err, (unsigned long long)hok,
        dup > 0 ? [NSString stringWithFormat:@" ~%llu", (unsigned long long)dup] : @""];

    if (err > 0) {
        [self.orbBtn applyAccent:theme_accent(self.themeId, 1.0)
                           alert:YES
                         topText:[NSString stringWithFormat:@"E:%llu", (unsigned long long)err]
                         subText:@"ALERT"];
    } else {
        [self.orbBtn applyAccent:theme_accent(self.themeId, 1.0)
                           alert:NO
                         topText:[NSString stringWithFormat:@"%.0fM", _lastSnap.mem_mb]
                         subText:[NSString stringWithFormat:@"%.0fFPS", _lastFPS]];
    }

    if (uiHidden) return;

    for (UIButton* chip in self.chipButtons) {
        uint64_t n = 0;
        switch ((HUDChannelMode)chip.tag) {
            case HUDChanErr:     n = err;       break;
            case HUDChanWarnErr: n = wrn + err; break;
            case HUDChanHook:    n = hok;       break;
            case HUDChanOk:      n = ok;        break;
            default: continue;
        }
        NSString* name = safe_nsstring(chan_title((HUDChannelMode)chip.tag));
        [chip setTitle:(n ? [NSString stringWithFormat:@"%@ %llu", name, (unsigned long long)n] : name)
              forState:UIControlStateNormal];
    }

    [self.tableView reloadData];
    [self updateJumpBadge];

    if (self.autoScroll && !_visible.empty() &&
        !self.tableView.isDragging && !self.tableView.isDecelerating &&
        self.tableView.window != nil && CGRectGetHeight(self.tableView.bounds) > 0.0) {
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
    if (visible) {
        self.container.hidden = NO;
        self.orbBtn.hidden = YES;
        self.container.transform = CGAffineTransformMakeScale(0.92, 0.92);
        self.container.alpha = 0.0;
        [UIView animateWithDuration:0.26 delay:0 usingSpringWithDamping:0.82 initialSpringVelocity:0.6 options:0 animations:^{
            self.container.transform = CGAffineTransformIdentity;
            self.container.alpha = 1.0;
        } completion:nil];
        [self refreshFromEngineForce:YES];
    } else {
        [self.searchField resignFirstResponder];
        [UIView animateWithDuration:0.18 animations:^{
            self.container.transform = CGAffineTransformMakeScale(0.92, 0.92);
            self.container.alpha = 0.0;
        } completion:^(BOOL finished) {
            (void)finished;
            self.container.hidden = YES;
            self.container.transform = CGAffineTransformIdentity;
            self.container.alpha = 1.0;
            self.orbBtn.hidden = NO;
        }];
    }
}

// --- Scroll Lock ---

- (void)scrollViewDidScroll:(UIScrollView*)scrollView {
    if (scrollView != self.tableView || _programmaticScroll) return;
    if (!scrollView.isDragging && !scrollView.isDecelerating) return;

    CGFloat dist = scrollView.contentSize.height - (scrollView.contentOffset.y + CGRectGetHeight(scrollView.bounds));
    if (dist > 48.0 && self.autoScroll) {
        self.autoScroll = NO;
        [self updatePauseButtonIcon];
        [self updateJumpBadge];
    } else if (dist <= 16.0 && !self.autoScroll && scrollView.contentSize.height > 0) {
        self.autoScroll = YES;
        [self updatePauseButtonIcon];
        [self updateJumpBadge];
    }
}

- (void)updatePauseButtonIcon {
    UIImage* icon = hud_symbol(self.autoScroll ? @"pause.fill" : @"play.fill", 10.0);
    if (icon) {
        [self.pauseBtn setImage:icon forState:UIControlStateNormal];
        [self.pauseBtn setTitle:nil forState:UIControlStateNormal];
    } else {
        [self.pauseBtn setTitle:(self.autoScroll ? @"⏸" : @"▶") forState:UIControlStateNormal];
    }
}

// --- TableView DataSource / Delegate ---

- (NSInteger)tableView:(UITableView*)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView; (void)section;
    return (NSInteger)_visible.size();
}

- (UITableViewCell*)tableView:(UITableView*)tableView cellForRowAtIndexPath:(NSIndexPath*)indexPath {
    HUDLogCardCell* cell = [tableView dequeueReusableCellWithIdentifier:@"HUDLogCardCell" forIndexPath:indexPath];
    [cell setCompactMode:self.compactMatrixMode];

    if (indexPath.row >= 0 && (size_t)indexPath.row < _visible.size()) {
        const LogRecord& rec = *_visible[(size_t)indexPath.row];
        const NSUInteger maxChars = _expanded.count(rec.seq) ? NSUIntegerMax : kMaxCellChars;
        UIColor* lvlCol = hud_color_for_level(rec.level, rec.is_marker, self.themeId);
        cell.stripeView.backgroundColor = lvlCol;

        if (self.compactMatrixMode) {
            cell.cardView.backgroundColor = rec.is_marker
                ? [lvlCol colorWithAlphaComponent:0.14]
                : [UIColor clearColor];
            cell.cardView.layer.borderWidth = 0.0;
            cell.metaLabel.attributedText = nil;

            NSMutableAttributedString* compact = [[NSMutableAttributedString alloc] init];
            int h  = (rec.repeat_count > 1) ? rec.last_hour : rec.hour;
            int mn = (rec.repeat_count > 1) ? rec.last_min  : rec.min;
            int s  = (rec.repeat_count > 1) ? rec.last_sec  : rec.sec;
            NSString* pre = (rec.repeat_count > 1)
                ? [NSString stringWithFormat:@"%02d:%02d:%02d [%s]×%u ", h, mn, s, tag_trimmed(rec.level), rec.repeat_count]
                : [NSString stringWithFormat:@"%02d:%02d:%02d [%s] ", h, mn, s, tag_trimmed(rec.level)];
            [compact appendAttributedString:[[NSAttributedString alloc] initWithString:pre attributes:@{
                NSFontAttributeName: hud_mono_font(8.6, YES),
                NSForegroundColorAttributeName: lvlCol
            }]];
            [compact appendAttributedString:format_body_highlighted(rec, self.themeId, maxChars)];
            cell.bodyLabel.attributedText = compact;
        } else {
            CGFloat bgAlpha = (rec.level == HUD_LEVEL_ERR) ? 0.14 : (rec.is_marker ? 0.18 : 0.055);
            cell.cardView.backgroundColor = (rec.level == HUD_LEVEL_ERR || rec.is_marker)
                ? [lvlCol colorWithAlphaComponent:bgAlpha]
                : [UIColor colorWithWhite:1.0 alpha:bgAlpha];
            cell.cardView.layer.borderWidth = 0.6;
            cell.cardView.layer.borderColor = (rec.level == HUD_LEVEL_ERR || rec.is_marker)
                ? [lvlCol colorWithAlphaComponent:0.45].CGColor
                : [UIColor colorWithWhite:1.0 alpha:0.09].CGColor;

            cell.metaLabel.attributedText = format_meta_header(rec, self.themeId);
            cell.bodyLabel.attributedText = format_body_highlighted(rec, self.themeId, maxChars);
        }
    } else {
        cell.stripeView.backgroundColor = [UIColor clearColor];
        cell.cardView.backgroundColor   = [UIColor clearColor];
        cell.metaLabel.attributedText   = nil;
        cell.bodyLabel.attributedText   = nil;
    }
    return cell;
}

- (void)tableView:(UITableView*)tableView didSelectRowAtIndexPath:(NSIndexPath*)indexPath {
    if (indexPath.row < 0 || (size_t)indexPath.row >= _visible.size()) return;
    const uint64_t seq = _visible[(size_t)indexPath.row]->seq;
    if (!_expanded.erase(seq)) _expanded.insert(seq);
    self.autoScroll = NO; // حتى لا يقفز السجل أثناء القراءة
    [self updatePauseButtonIcon];
    [self updateJumpBadge];
    hud_haptic(UIImpactFeedbackStyleLight);
    [tableView reloadRowsAtIndexPaths:@[indexPath] withRowAnimation:UITableViewRowAnimationFade];
}

- (UIContextMenuConfiguration*)tableView:(UITableView*)tableView
    contextMenuConfigurationForRowAtIndexPath:(NSIndexPath*)indexPath
                                        point:(CGPoint)point API_AVAILABLE(ios(13.0)) {
    if (indexPath.row < 0 || (size_t)indexPath.row >= _visible.size()) return nil;
    RecordPtr rec = _visible[(size_t)indexPath.row];
    __weak HUDRootViewController* weakSelf = self;

    return [UIContextMenuConfiguration configurationWithIdentifier:nil previewProvider:nil
                                                    actionProvider:^UIMenu*(NSArray<UIMenuElement*>* suggested) {
        HUDRootViewController* me = weakSelf;
        if (!me) return nil;
        NSMutableArray<UIMenuElement*>* items = [NSMutableArray array];
        void (^add)(NSString*, NSString*, void (^)(void)) = ^(NSString* title, NSString* icon, void (^run)(void)) {
            [items addObject:[UIAction actionWithTitle:title image:hud_symbol(icon, 13.0) identifier:nil
                                               handler:^(UIAction* a) { run(); }]];
        };
        void (^filter)(NSString*) = ^(NSString* query) {
            me.searchField.text = query;
            [me onSearchChanged:me.searchField];
        };
        add(@"Copy", @"doc.on.doc", ^{
            UIPasteboard.generalPasteboard.string = format_record_plain(*rec);
            [me showToast:@"Copied"];
        });
        add(@"Copy JSON", @"curlybraces", ^{
            UIPasteboard.generalPasteboard.string = safe_nsstring(format_record_jsonl(*rec));
            [me showToast:@"Copied JSON"];
        });
        add(@"Filter Thread", @"line.horizontal.3.decrease.circle", ^{
            filter([NSString stringWithFormat:@"t:%s", rec->thread_tag.c_str()]);
        });
        if (!rec->func_name.empty()) {
            add(@"Filter Function", @"function", ^{
                filter([NSString stringWithFormat:@"fn:%s", rec->func_name.c_str()]);
            });
        }
        add(@"Context ±5", @"list.bullet", ^{ [me showContextWindowForSeq:rec->seq]; });
        return [UIMenu menuWithTitle:[NSString stringWithFormat:@"#%llu", (unsigned long long)rec->seq]
                            children:items];
    }];
}

- (void)onLongPressTable:(UILongPressGestureRecognizer*)gr {
    if (gr.state != UIGestureRecognizerStateBegan) return;
    CGPoint pt = [gr locationInView:self.tableView];
    NSIndexPath* idx = [self.tableView indexPathForRowAtPoint:pt];
    if (!idx || idx.row < 0 || (size_t)idx.row >= _visible.size()) return;

    hud_haptic(UIImpactFeedbackStyleMedium);
    LogRecord rec = *_visible[(size_t)idx.row];
    NSString* plainText = format_record_plain(rec);
    NSString* jsonText  = safe_nsstring(format_record_jsonl(rec));

    UIAlertController* ac = [UIAlertController alertControllerWithTitle:
        [NSString stringWithFormat:@"Forensic #%llu [%s] ×%u",
         (unsigned long long)rec.seq, tag_trimmed(rec.level), rec.repeat_count]
                                                                message:plainText
                                                         preferredStyle:UIAlertControllerStyleAlert];

    [ac addAction:[UIAlertAction actionWithTitle:@"Copy Plain" style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
        (void)a; UIPasteboard.generalPasteboard.string = plainText; [self showToast:@"Copied plain"];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Copy JSON" style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
        (void)a; UIPasteboard.generalPasteboard.string = jsonText; [self showToast:@"Copied JSON"];
    }]];
    NSString* thrQuery = [NSString stringWithFormat:@"t:%s", rec.thread_tag.c_str()];
    [ac addAction:[UIAlertAction actionWithTitle:[NSString stringWithFormat:@"Filter %@", thrQuery]
                                           style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
        (void)a; self.searchField.text = thrQuery; [self onSearchChanged:self.searchField];
    }]];
    if (!rec.func_name.empty()) {
        NSString* fnQuery = [NSString stringWithFormat:@"fn:%s", rec.func_name.c_str()];
        [ac addAction:[UIAlertAction actionWithTitle:@"Filter Function" style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
            (void)a; self.searchField.text = fnQuery; [self onSearchChanged:self.searchField];
        }]];
    }
    [ac addAction:[UIAlertAction actionWithTitle:@"Context ±5" style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
        (void)a; [self showContextWindowForSeq:rec.seq];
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
            if (eng.ring[i]->seq == targetSeq) { found = i; break; }
        }
        if (found == eng.ring.size()) { [self showToast:@"Evicted from ring"]; return; }
        size_t start = (found > 5) ? (found - 5) : 0;
        size_t end   = std::min(eng.ring.size(), found + 6);
        for (size_t i = start; i < end; ++i) {
            if (eng.ring[i]->seq == targetSeq) [ctx appendString:@"▶ "];
            [ctx appendString:format_record_plain(*eng.ring[i])];
        }
    }
    UIAlertController* ac = [UIAlertController alertControllerWithTitle:
        [NSString stringWithFormat:@"Context #%llu (±5)", (unsigned long long)targetSeq]
                                                                message:ctx
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"Copy Context" style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
        (void)a; UIPasteboard.generalPasteboard.string = ctx; [self showToast:@"Context copied"];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Close" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

// --- Search Field ---

- (BOOL)textFieldShouldBeginEditing:(UITextField*)textField {
    (void)textField;
    if (@available(iOS 13.0, *)) {
        for (UIWindow* w in self.view.window.windowScene.windows) {
            if (w.isKeyWindow && w != self.view.window) { self.previousKeyWindow = w; break; }
        }
    }
    [self.view.window makeKeyWindow];
    return YES;
}

- (void)textFieldDidEndEditing:(UITextField*)textField {
    (void)textField;
    if (self.previousKeyWindow) { [self.previousKeyWindow makeKeyWindow]; self.previousKeyWindow = nil; }
}

- (BOOL)textFieldShouldReturn:(UITextField*)textField { [textField resignFirstResponder]; return YES; }

- (void)onSearchChanged:(UITextField*)tf {
    NSString* q = tf.text ?: @"";
    _queryRegex = nil; _queryRegexInvalid = NO; _queryTokens.clear();

    if (q.length >= 2 && [q hasPrefix:@"/"] && [q hasSuffix:@"/"]) {
        NSString* pat = [q substringWithRange:NSMakeRange(1, q.length - 2)];
        NSError* err = nil;
        NSRegularExpression* rx = [NSRegularExpression regularExpressionWithPattern:pat
                                                                            options:NSRegularExpressionCaseInsensitive
                                                                              error:&err];
        if (rx && !err) _queryRegex = rx;
        else _queryRegexInvalid = YES;
    } else if (q.UTF8String) {
        _queryTokens = parse_query_tokens(std::string(q.UTF8String));
    }

    self.searchField.layer.borderColor = _queryRegexInvalid
        ? [UIColor colorWithRed:1.0 green:0.28 blue:0.38 alpha:0.95].CGColor
        : [theme_accent(self.themeId, 0.30) CGColor];
    [self refreshFromEngineForce:YES];
}

// --- Actions ---

- (void)onMinimize { hud_haptic(UIImpactFeedbackStyleLight); [self setOverlayVisible:NO]; }
- (void)onRestore  { hud_haptic(UIImpactFeedbackStyleLight); [self setOverlayVisible:YES]; }

- (void)onToggleStripCollapse {
    hud_haptic(UIImpactFeedbackStyleLight);
    if (!self.stripCollapsed) {
        _expandedHeightSaved = CGRectGetHeight(self.container.frame);
    }
    self.stripCollapsed = !self.stripCollapsed;
    BOOL hideBody = self.stripCollapsed;
    self.chipScroll.hidden = hideBody;
    self.toolbarView.hidden = hideBody;
    self.diagDrawer.hidden = hideBody;
    self.tableView.hidden = hideBody;
    self.jumpBtn.hidden = hideBody || self.autoScroll;

    CGRect f = self.container.frame;
    f.size.height = self.stripCollapsed ? (kHeaderHeight + kTelemetryHeight + 4.0) : _expandedHeightSaved;
    [UIView animateWithDuration:0.26 delay:0 usingSpringWithDamping:0.84 initialSpringVelocity:0.5 options:0 animations:^{
        self.container.frame = f;
        [self clampFramesToBounds];
    } completion:^(BOOL done) {
        (void)done;
        if (!self.stripCollapsed) [self refreshFromEngineForce:YES];
    }];
}

- (void)onChipTapped:(UIButton*)btn {
    hud_haptic(UIImpactFeedbackStyleLight);
    self.channelMode = (HUDChannelMode)btn.tag;
    [self updateChipStyles];
    [self refreshFromEngineForce:YES];
}

- (void)onCycleTheme {
    hud_haptic(UIImpactFeedbackStyleLight);
    self.themeId = (HUDThemeId)((self.themeId + 1) % HUDThemeCount);
    [self applyActiveTheme];
    [self showToast:[NSString stringWithFormat:@"Theme %s", kThemes[self.themeId].name]];
}

- (void)onCycleAlpha {
    hud_haptic(UIImpactFeedbackStyleLight);
    _alphaPresetIdx = (_alphaPresetIdx + 1) % 4;
    [self applyActiveTheme];
    static const int kPct[] = { 90, 72, 50, 30 };
    [self showToast:[NSString stringWithFormat:@"Glass %d%%", kPct[_alphaPresetIdx]]];
}

- (void)onToggleDensity {
    hud_haptic(UIImpactFeedbackStyleLight);
    self.compactMatrixMode = !self.compactMatrixMode;
    [self.viewModeBtn setTitle:(self.compactMatrixMode ? @"MTX" : @"CRD") forState:UIControlStateNormal];
    [self.tableView reloadData];
    [self showToast:(self.compactMatrixMode ? @"Matrix Dense Mode" : @"Holo Card Mode")];
}

- (void)onToggleDiag {
    hud_haptic(UIImpactFeedbackStyleLight);
    self.diagExpanded = !self.diagExpanded;
    self.diagHeightConstraint.constant = self.diagExpanded ? kDiagDrawerHeight : 0.0;
    self.diagToggleBtn.backgroundColor = self.diagExpanded
        ? theme_accent(self.themeId, 0.28)
        : [UIColor colorWithWhite:1.0 alpha:0.07];
    [UIView animateWithDuration:0.24 delay:0 usingSpringWithDamping:0.84 initialSpringVelocity:0.5 options:0 animations:^{
        [self.container layoutIfNeeded];
    } completion:nil];
}

- (void)onJumpBottom {
    self.autoScroll = YES;
    [self updatePauseButtonIcon];
    [self refreshFromEngineForce:YES];
}

- (void)onClear {
    hud_haptic(UIImpactFeedbackStyleMedium);
    HUDLogClear();
    _expanded.clear();
    _lastSeenVisibleSeq = 0; _unreadCount = 0; _lastErrCount = 0;
    [self updateJumpBadge];
    [self showToast:@"Buffer cleared"];
}

- (void)onCopy {
    NSMutableString* dump = [[NSMutableString alloc] init];
    for (const auto& rec : _visible) [dump appendString:format_record_plain(*rec)];
    UIPasteboard.generalPasteboard.string = dump;
    hud_haptic(UIImpactFeedbackStyleLight);
    [self showToast:[NSString stringWithFormat:@"Copied %zu lines", _visible.size()]];
}

- (void)shareText:(NSString*)content filename:(NSString*)filename {
    NSString* path = [NSTemporaryDirectory() stringByAppendingPathComponent:filename];
    NSError* err = nil;
    [content writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&err];
    if (err) { [self showToast:@"Export failed"]; return; }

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
    [dump appendFormat:@"# Quantum HUD v27.0 | model=%s | os=%@ | pid=%d | mem=%.1fMB | avail=%.1fMB | threads=%u\n",
     model.c_str(), osVer, (int)getpid(), _lastSnap.mem_mb, _lastSnap.avail_mb, _lastSnap.thread_count];
    for (const auto& rec : _visible) [dump appendString:format_record_plain(*rec)];
    [self shareText:dump filename:[NSString stringWithFormat:@"anohook_%lld.log", (long long)time(NULL)]];
}

- (void)onExportJSONL {
    std::string out;
    out.reserve(_visible.size() * 192 + 256);
    std::string model = device_model_string();
    NSString* osVer = NSProcessInfo.processInfo.operatingSystemVersionString ?: @"iOS";
    char hdr[320];
    std::snprintf(hdr, sizeof(hdr),
                  "{\"type\":\"session\",\"hud\":\"quantum_v26_1\",\"device\":\"%s\",\"pid\":%d,"
                  "\"mem_mb\":%.1f,\"avail_mb\":%.1f,\"threads\":%u,\"count\":%zu,\"os\":",
                  model.c_str(), (int)getpid(), _lastSnap.mem_mb, _lastSnap.avail_mb, _lastSnap.thread_count, _visible.size());
    out.append(hdr);
    json_append_escaped(out, osVer.UTF8String ?: "iOS");
    out.append("}\n");
    for (const auto& rec : _visible) out.append(format_record_jsonl(*rec));
    [self shareText:safe_nsstring(out) filename:[NSString stringWithFormat:@"anohook_%lld.jsonl", (long long)time(NULL)]];
}

- (void)onPause {
    hud_haptic(UIImpactFeedbackStyleLight);
    self.autoScroll = !self.autoScroll;
    [self updatePauseButtonIcon];
    [self updateJumpBadge];
    if (self.autoScroll) [self refreshFromEngineForce:YES];
}

// --- Diagnostics Drawer Actions ---

- (void)onDiagMachO { CrashDiag_DumpRecentMachOImages(20, true); [self showToast:@"Mach-O dumped"]; }

- (void)onDiagCodeSign {
    typedef void (*CSFn)(const char*);
    CSFn fn = (CSFn)dlsym(RTLD_DEFAULT, "CrashDiag_InspectCodeSigning");
    if (fn) {
        fn("manual_hud");
        [self showToast:@"CodeSign audited"];
    } else {
        [self showToast:@"Requires crash_diag v26"];
    }
}

- (void)onDiagInspectImage {
    UIAlertController* ac = [UIAlertController alertControllerWithTitle:@"Inspect Mach-O Image"
                                                                message:@"Partial dylib/framework name:"
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addTextFieldWithConfigurationHandler:^(UITextField* tf) {
        tf.placeholder = @"e.g. AnoSDK, CrashSight...";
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

- (void)onDiagSDK   { CrashDiag_DumpSDKAnalysis(); CrashDiag_AnalyzeBootCrash(); [self showToast:@"SDK analyzed"]; }
- (void)onDiagPorts { CrashDiag_InspectRuntimeHandlers("manual_hud"); [self showToast:@"Ports audited"]; }

- (void)onDiagThreads {
    std::vector<ThreadEntry> list;
    TelemetrySnapshot snap = sample_telemetry(true, &list);
    std::sort(list.begin(), list.end(), [](const ThreadEntry& a, const ThreadEntry& b) { return a.cpu_pct > b.cpu_pct; });

    std::string out;
    char hdr[160];
    std::snprintf(hdr, sizeof(hdr), "[THREADS] total=%u cpu_sum=%.1f%% mem=%.1fMB avail=%.1fMB (top 14):\n",
                  snap.thread_count, snap.cpu_pct, snap.mem_mb, snap.avail_mb);
    out.append(hdr);
    size_t limit = std::min(list.size(), (size_t)14);
    for (size_t i = 0; i < limit; ++i) {
        const auto& t = list[i];
        char row[160];
        std::snprintf(row, sizeof(row), "  tid=0x%llx %-5s cpu=%5.1f%% tot=%.1fs %s\n",
                      (unsigned long long)t.tid, mach_run_state_str(t.run_state),
                      t.cpu_pct, t.cpu_time_s, t.name.empty() ? "(unnamed)" : t.name.c_str());
        out.append(row);
    }
    HUDLog(HUD_LEVEL_INF, "%s", out.c_str());
    [self showToast:[NSString stringWithFormat:@"%u threads logged", snap.thread_count]];
}

- (void)onDiagSnapshot { CrashDiag_SnapshotNow("manual_hud"); [self showToast:@"Snapshot saved"]; }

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
    _lastMarkerElapsed = nowElapsed; _lastMarkerMemMB = curMem; _markerSeq++;

    char buf[160];
    std::snprintf(buf, sizeof(buf), "━━ MARK #%u (+%.2fs | MEM %.1fMB Δ%+.1fMB | %.0ffps) ━━",
                  _markerSeq, dt, curMem, dMem, _lastFPS);
    append_record_internal(HUD_LEVEL_OK, nullptr, 0, nullptr, buf, true);
    hud_haptic(UIImpactFeedbackStyleLight);
    [self showToast:[NSString stringWithFormat:@"Marker #%u", _markerSeq]];
}

- (void)onDiagToggleDedup {
    LogEngine& eng = engine();
    bool next = !eng.coalesce_on.load(std::memory_order_relaxed);
    eng.coalesce_on.store(next, std::memory_order_release);
    [self.dedupBtn setTitle:(next ? @"DEDUP:ON" : @"DEDUP:OFF") forState:UIControlStateNormal];
    [self showToast:(next ? @"Coalescing ON" : @"Coalescing OFF")];
}

// --- Gestures (Pan, Resize, Magnetic Orb Edge-Snap) ---

- (void)onPanContainer:(UIPanGestureRecognizer*)pan {
    CGPoint d = [pan translationInView:self.view];
    [pan setTranslation:CGPointZero inView:self.view];
    CGRect f = self.container.frame;
    f.origin.x += d.x; f.origin.y += d.y;
    self.container.frame = f;
    [self clampFramesToBounds];
}

- (void)onResizePan:(UIPanGestureRecognizer*)pan {
    if (self.stripCollapsed) return;
    CGPoint d = [pan translationInView:self.view];
    [pan setTranslation:CGPointZero inView:self.view];
    CGRect f = self.container.frame;
    f.size.width += d.x; f.size.height += d.y;
    self.container.frame = f;
    [self clampFramesToBounds];
    _expandedHeightSaved = CGRectGetHeight(self.container.frame);
}

- (void)onPanOrb:(UIPanGestureRecognizer*)pan {
    CGPoint d = [pan translationInView:self.view];
    [pan setTranslation:CGPointZero inView:self.view];
    CGRect f = self.orbBtn.frame;
    f.origin.x += d.x; f.origin.y += d.y;
    self.orbBtn.frame = f;
    [self clampFramesToBounds];

    if (pan.state == UIGestureRecognizerStateEnded || pan.state == UIGestureRecognizerStateCancelled) {
        UIEdgeInsets safe = self.view.safeAreaInsets;
        CGFloat midX = CGRectGetMidX(self.view.bounds);
        CGRect target = self.orbBtn.frame;
        target.origin.x = (CGRectGetMidX(target) < midX)
            ? (safe.left + 8.0)
            : (CGRectGetWidth(self.view.bounds) - safe.right - target.size.width - 8.0);
        hud_haptic(UIImpactFeedbackStyleLight);
        [UIView animateWithDuration:0.32 delay:0 usingSpringWithDamping:0.74 initialSpringVelocity:0.6 options:0 animations:^{
            self.orbBtn.frame = target;
        } completion:nil];
    }
}

@end

// ============================================================================
//  Window Installation & Lifecycle
// ============================================================================

static HUDPassthroughWindow*  g_hud_window  = nil;
static HUDRootViewController* g_hud_vc      = nil;
static dispatch_source_t      g_retry_timer = nil;

static void hud_flush_ui_on_main(BOOL force) {
    if (g_hud_vc) [g_hud_vc refreshFromEngineForce:force];
}

static void schedule_ui_flush(void) {
    LogEngine& eng = engine();
    if (!eng.ui_installed.load(std::memory_order_acquire)) return;
    bool expected = false;
    if (!eng.flush_pending.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) return;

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
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        if (app.windows.count == 0 && !app.delegate) return;
        win = [[HUDPassthroughWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
#pragma clang diagnostic pop
    }

    HUDRootViewController* vc = [[HUDRootViewController alloc] init];
    win.rootViewController = vc;
    win.windowLevel = UIWindowLevelStatusBar + 500.0;
    win.backgroundColor = [UIColor clearColor];
    win.hidden = NO;

    g_hud_window = win;
    g_hud_vc = vc;
    engine().ui_installed.store(true, std::memory_order_release);

    if (g_retry_timer) { dispatch_source_cancel(g_retry_timer); g_retry_timer = nil; }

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
    dispatch_async(dispatch_get_main_queue(), ^{ hud_flush_ui_on_main(YES); });
}

void HUDLogSetVisible(bool visible) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (g_hud_vc) [g_hud_vc setOverlayVisible:(visible ? YES : NO)];
    });
}

void install_log_overlay(void) {
    bool expected = false;
    if (!engine().bootstrap_started.compare_exchange_strong(expected, true)) return;

    dispatch_async(dispatch_get_main_queue(), ^{
        NSNotificationCenter* nc = NSNotificationCenter.defaultCenter;
        void (^onLifecycle)(NSNotification*) = ^(NSNotification* note) { (void)note; try_build_overlay_on_main(); };
        [nc addObserverForName:UIApplicationDidFinishLaunchingNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:onLifecycle];
        [nc addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:onLifecycle];
        if (@available(iOS 13.0, *)) {
            [nc addObserverForName:UISceneDidActivateNotification object:nil queue:NSOperationQueue.mainQueue usingBlock:onLifecycle];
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
                    if (g_retry_timer) { dispatch_source_cancel(g_retry_timer); g_retry_timer = nil; }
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
