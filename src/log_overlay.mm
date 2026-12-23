// log_overlay.mm — AnoHook Pro Telemetry HUD (Zero CoreGraphics external symbols)
// v3 — crash-safe & production-hardened:
//      early suspend-mode bailout (no dyld/malloc/stdio deadlock),
//      HUDRootViewController (keyboard + rotation safe),
//      @autoreleasepool guards for C/C++ pthreads,
//      vsnprintf negative-return safety, recursion guards, UTF-8 fallback.

#import "log_overlay.h"
#import <UIKit/UIKit.h>
#import <os/log.h>
#import <pthread.h>
#import <stdarg.h>
#import <stdio.h>
#import <stdlib.h>
#import <string.h>
#import <unistd.h>
#import <sys/time.h>
#import <sys/stat.h>
#import <dlfcn.h>
#import <execinfo.h>
#import <mach/mach.h>
#include <atomic>

static const NSUInteger kMaxEntries       = 1200;
static const size_t     kMaxHexBytes      = 1024;
static const size_t     kMaxLogFileBytes  = 2 * 1024 * 1024;  // 2 MB لكل ملف
static const size_t     kMaxFormatExpand  = 8192;             // سقف توسيع التنسيق
static const NSUInteger kMaxCopyDumpBytes = 1024 * 1024;      // 1 MB نسخ إلى الحافظة
static const CGFloat    kDefaultWidth     = 520.0;
static const CGFloat    kDefaultHeight    = 430.0;
static const CGFloat    kMinWidth         = 270.0;
static const CGFloat    kMinHeight        = 190.0;
static const CGFloat    kHeaderH          = 28.0;
static const CGFloat    kToolbarH         = 26.0;
static const CGFloat    kSearchH          = 26.0;
static const CGFloat    kStatusH          = 20.0;
static const CGFloat    kToggleSize       = 36.0;
static const CGFloat    kResizeSize       = 24.0;

typedef NS_ENUM(NSInteger, HUDFilterMode) {
    HUDFilterAll = 0,
    HUDFilterWarnErr,
    HUDFilterErrOnly,
    HUDFilterHookOnly,
    HUDFilterDbgOnly,
    HUDFilterCount
};

static inline CGFloat hud_clamp(CGFloat v, CGFloat lo, CGFloat hi) {
    return (v < lo) ? lo : ((v > hi) ? hi : v);
}

@interface AnoLogEntry : NSObject
@property (nonatomic, assign) uint64_t seq;
@property (nonatomic, assign) int level;
@property (nonatomic, assign) uint32_t repeatCount;
@property (nonatomic, assign) double monoSec;
@property (nonatomic, copy)   NSString* dedupKey;
@property (nonatomic, copy)   NSString* metaPrefix;
@property (nonatomic, copy)   NSString* tagPrefix;
@property (nonatomic, copy)   NSString* locPrefix;
@property (nonatomic, copy)   NSString* bodyText;
@property (nonatomic, copy)   NSString* plainText;
@property (nonatomic, copy)   NSAttributedString* attrText;
@end
@implementation AnoLogEntry @end

// --- الحالة المشتركة ---
static NSMutableArray<AnoLogEntry*>* g_entries = nil;
static pthread_mutex_t               g_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t                      g_seq = 0;
static uint64_t                      g_cnt_ok = 0;
static uint64_t                      g_cnt_wrn = 0;
static uint64_t                      g_cnt_err = 0;
static uint64_t                      g_cnt_hok = 0;
static uint64_t                      g_cnt_dbg = 0;
static struct timespec               g_t0 = {0, 0};
static struct timespec               g_last_ts = {0, 0};

static BOOL                          g_flush_scheduled = NO;
static HUDFilterMode                 g_filter = HUDFilterAll;
static NSString*                     g_search_query = @"";
static BOOL                          g_auto_scroll = YES;
static BOOL                          g_selectable = NO;
static NSInteger                     g_alpha_idx = 0;
static const CGFloat                 kAlphaLevels[3] = {0.86, 0.55, 0.96};

static std::atomic<bool>             g_window_ready{false};

// وضع التعليق — يُضبط من ano_hook.mm أثناء thread_suspend.
// أثناءه: خروج فوري قبل أي قفل (dyld / malloc / ObjC / stdio / os_log).
static std::atomic<bool>             g_suspend_mode{false};
static std::atomic<uint64_t>         g_suppressed_during_suspend{0};

// حارس التكرار لكل خيط — يمنع HUDLog -> NSLog -> hook -> HUDLog اللانهائي.
static __thread int                  tl_hud_depth = 0;

// تسجيل الملفات
static FILE*                         g_log_fp = NULL;
static size_t                        g_log_file_bytes = 0;
static int                           g_log_part = 1;
static char                          g_log_path[512] = {0};

// عناصر الواجهة
static UIWindow*                     g_window = nil;
static UIView*                       g_container = nil;
static UIView*                       g_header = nil;
static UIView*                       g_toolbar = nil;
static UIView*                       g_search_bar = nil;
static UIView*                       g_status_bar = nil;
static UILabel*                      g_title_label = nil;
static UILabel*                      g_status_label = nil;
static UITextField*                  g_search_field = nil;
static UITextView*                   g_text_view = nil;
static UIView*                       g_resize_handle = nil;
static UIButton*                     g_toggle_btn = nil;
static UIButton*                     g_filter_btn = nil;
static UIButton*                     g_pause_btn = nil;
static UIButton*                     g_copy_btn = nil;
static UIButton*                     g_sel_btn = nil;
static UIButton*                     g_alpha_btn = nil;
static UIButton*                     g_path_btn = nil;
static UIButton*                     g_clr_btn = nil;
static dispatch_source_t             g_telemetry_timer = nil;

static void layout_hud_subviews(void);
static void clamp_container_to_bounds(CGRect bounds);

// --- نافذة و RootViewController آمنان للوحة المفاتيح وتدوير الشاشة ---

@interface HUDRootViewController : UIViewController
@end
@implementation HUDRootViewController
- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    if (g_container && g_window) {
        clamp_container_to_bounds(self.view.bounds);
        layout_hud_subviews();
    }
}
- (BOOL)prefersStatusBarHidden {
    return NO;
}
@end

@interface PassthroughWindow : UIWindow
@end
@implementation PassthroughWindow
- (UIView*)hitTest:(CGPoint)point withEvent:(UIEvent*)event {
    UIView* v = [super hitTest:point withEvent:event];
    if (v == self || v == self.rootViewController.view) {
        return nil;
    }
    return v;
}
@end

// --- أدوات التنسيق والألوان ---

static UIFont* hud_mono_font(CGFloat size, BOOL bold) {
    if (bold) {
        return [UIFont fontWithName:@"Menlo-Bold" size:size]
               ?: [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightBold];
    }
    return [UIFont fontWithName:@"Menlo" size:size]
           ?: [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightRegular];
}

static UIColor* color_for_level(int level) {
    switch (level) {
        case 'O': return [UIColor colorWithRed:0.32 green:1.00 blue:0.55 alpha:1.0];
        case 'W': return [UIColor colorWithRed:1.00 green:0.84 blue:0.28 alpha:1.0];
        case 'E': return [UIColor colorWithRed:1.00 green:0.36 blue:0.36 alpha:1.0];
        case 'D': return [UIColor colorWithRed:0.75 green:0.65 blue:1.00 alpha:1.0];
        case 'H': return [UIColor colorWithRed:1.00 green:0.60 blue:0.24 alpha:1.0];
        default:  return [UIColor colorWithRed:0.48 green:0.90 blue:1.00 alpha:1.0];
    }
}

static const char* tag_for_level(int level) {
    switch (level) {
        case 'O': return "OK ";
        case 'W': return "WRN";
        case 'E': return "ERR";
        case 'D': return "DBG";
        case 'H': return "HOK";
        default:  return "INF";
    }
}

static NSString* filter_title(HUDFilterMode mode) {
    switch (mode) {
        case HUDFilterWarnErr:  return @"W+E";
        case HUDFilterErrOnly:  return @"ERR";
        case HUDFilterHookOnly: return @"HOK";
        case HUDFilterDbgOnly:  return @"DBG";
        default:                return @"ALL";
    }
}

static BOOL entry_matches(AnoLogEntry* e, HUDFilterMode mode, NSString* query) {
    BOOL lvlOk = YES;
    switch (mode) {
        case HUDFilterWarnErr:  lvlOk = (e.level == 'W' || e.level == 'E'); break;
        case HUDFilterErrOnly:  lvlOk = (e.level == 'E'); break;
        case HUDFilterHookOnly: lvlOk = (e.level == 'H'); break;
        case HUDFilterDbgOnly:  lvlOk = (e.level == 'D'); break;
        default:                lvlOk = YES; break;
    }
    if (!lvlOk) return NO;
    if (query.length == 0) return YES;
    return ([e.plainText rangeOfString:query options:NSCaseInsensitiveSearch].location != NSNotFound);
}

// --- أدوات النظام والذاكرة و dladdr ---

static double current_memory_mb(void) {
    task_vm_info_data_t info;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
        return (double)info.phys_footprint / (1024.0 * 1024.0);
    }
    return 0.0;
}

static void format_dladdr(const void* addr, char* out, size_t outSize) {
    if (!addr || outSize == 0) {
        if (outSize > 0) out[0] = '\0';
        return;
    }
    Dl_info dli;
    memset(&dli, 0, sizeof(dli));
    if (dladdr(addr, &dli) && dli.dli_fname) {
        const char* slash = strrchr(dli.dli_fname, '/');
        const char* img = slash ? (slash + 1) : dli.dli_fname;
        uintptr_t rel = (uintptr_t)addr - (uintptr_t)dli.dli_fbase;
        if (dli.dli_sname) {
            uintptr_t symOff = (uintptr_t)addr - (uintptr_t)dli.dli_saddr;
            snprintf(out, outSize, "%s+0x%lx (%s+0x%lx)",
                     img, (unsigned long)rel, dli.dli_sname, (unsigned long)symOff);
        } else {
            snprintf(out, outSize, "%s+0x%lx", img, (unsigned long)rel);
        }
    } else {
        snprintf(out, outSize, "%p", addr);
    }
}

static void format_dladdr_short(const void* addr, char* out, size_t outSize) {
    if (!addr || outSize == 0) {
        if (outSize > 0) out[0] = '\0';
        return;
    }
    Dl_info dli;
    memset(&dli, 0, sizeof(dli));
    if (dladdr(addr, &dli) && dli.dli_fname) {
        const char* slash = strrchr(dli.dli_fname, '/');
        const char* img = slash ? (slash + 1) : dli.dli_fname;
        uintptr_t rel = (uintptr_t)addr - (uintptr_t)dli.dli_fbase;
        snprintf(out, outSize, "%s+0x%lx", img, (unsigned long)rel);
    } else {
        snprintf(out, outSize, "%p", addr);
    }
}

// --- تسجيل الملفات التلقائي مع التدوير (تحت القفل g_lock) ---

static void open_or_rotate_logfile_locked(void) {
    if (g_log_fp && g_log_file_bytes < kMaxLogFileBytes) return;

    if (g_log_fp) {
        fclose(g_log_fp);
        g_log_fp = NULL;
        g_log_part++;
    }

    NSArray<NSString*>* docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory,
                                                                   NSUserDomainMask,
                                                                   YES);
    if (!docs || docs.count == 0) return;

    NSString* baseDoc = docs.firstObject;
    if (!baseDoc) return;

    NSString* dir = [baseDoc stringByAppendingPathComponent:@"AnoHook_Logs"];
    if (!dir || dir.length == 0) return;

    [[NSFileManager defaultManager] createDirectoryAtPath:dir
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:nil];

    const char* dirCStr = dir.UTF8String;
    if (!dirCStr) return;

    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tm_now;
    localtime_r(&tv.tv_sec, &tm_now);

    int n = snprintf(g_log_path, sizeof(g_log_path),
                     "%s/anohook_%d_%04d%02d%02d_%02d%02d%02d_p%d.log",
                     dirCStr,
                     (int)getpid(),
                     tm_now.tm_year + 1900, tm_now.tm_mon + 1, tm_now.tm_mday,
                     tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec,
                     g_log_part);
    if (n < 0 || (size_t)n >= sizeof(g_log_path)) {
        g_log_path[0] = '\0';
        return;
    }

    g_log_fp = fopen(g_log_path, "a");
    g_log_file_bytes = 0;
    if (g_log_fp) {
        char banner[256];
        int bn = snprintf(banner, sizeof(banner),
                          "=== AnoHook Log Session | PID=%d | Part=%d ===\n",
                          (int)getpid(), g_log_part);
        if (bn > 0) {
            if (fwrite(banner, 1, (size_t)bn, g_log_fp) == (size_t)bn) {
                g_log_file_bytes += (size_t)bn;
            }
            fflush(g_log_fp);
        }
    }
}

static void write_to_logfile_locked(const char* utf8Line) {
    if (!utf8Line) return;
    open_or_rotate_logfile_locked();
    if (!g_log_fp) return;
    size_t len = strlen(utf8Line);
    if (fwrite(utf8Line, 1, len, g_log_fp) != len) {
        fclose(g_log_fp);
        g_log_fp = NULL;
        return;
    }
    fflush(g_log_fp);
    g_log_file_bytes += len;
}

const char* HUDLogGetFilePath(void) {
    static __thread char tl_path[512];
    pthread_mutex_lock(&g_lock);
    if (g_log_path[0]) {
        strlcpy(tl_path, g_log_path, sizeof(tl_path));
    } else {
        strlcpy(tl_path, "(not initialized)", sizeof(tl_path));
    }
    pthread_mutex_unlock(&g_lock);
    return tl_path;
}

// --- وضع التعليق (يُنادى من ano_hook.mm) ---

void HUDLogSetSuspendMode(bool suspended) {
    if (suspended) {
        g_suspend_mode.store(true, std::memory_order_release);
    } else {
        g_suspend_mode.store(false, std::memory_order_release);
        uint64_t dropped = g_suppressed_during_suspend.exchange(0, std::memory_order_acq_rel);
        if (dropped > 0) {
            HUDLog('W', "suppressed %llu HUDLog call(s) during suspend window",
                   (unsigned long long)dropped);
        }
    }
}

// --- بناء النص المنسق للسطر ---

static NSAttributedString* build_entry_attr(AnoLogEntry* e) {
    static UIFont* s_reg = nil;
    static UIFont* s_bold = nil;
    static dispatch_once_t onceFont;
    dispatch_once(&onceFont, ^{
        s_reg  = hud_mono_font(10.0, NO);
        s_bold = hud_mono_font(10.0, YES);
    });

    UIColor* metaColor = [UIColor colorWithWhite:0.55 alpha:1.0];
    UIColor* locColor  = [UIColor colorWithRed:0.52 green:0.78 blue:0.98 alpha:0.95];
    UIColor* dupColor  = [UIColor colorWithRed:1.00 green:0.92 blue:0.45 alpha:1.0];
    UIColor* lvlColor  = color_for_level(e.level);

    NSMutableAttributedString* rich = [[NSMutableAttributedString alloc] init];
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:e.metaPrefix attributes:@{
        NSFontAttributeName: s_reg,
        NSForegroundColorAttributeName: metaColor,
    }]];
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:e.tagPrefix attributes:@{
        NSFontAttributeName: s_bold,
        NSForegroundColorAttributeName: lvlColor,
    }]];
    if (e.locPrefix.length > 0) {
        [rich appendAttributedString:[[NSAttributedString alloc] initWithString:e.locPrefix attributes:@{
            NSFontAttributeName: s_reg,
            NSForegroundColorAttributeName: locColor,
        }]];
    }
    if (e.repeatCount > 1) {
        NSString* badge = [NSString stringWithFormat:@"[×%u] ", e.repeatCount];
        [rich appendAttributedString:[[NSAttributedString alloc] initWithString:badge attributes:@{
            NSFontAttributeName: s_bold,
            NSForegroundColorAttributeName: dupColor,
        }]];
    }
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:e.bodyText attributes:@{
        NSFontAttributeName: s_reg,
        NSForegroundColorAttributeName: lvlColor,
    }]];
    return rich;
}

// --- تحديث الواجهة المجمع (Throttled UI Flush) ---

static void update_telemetry_status(NSUInteger visibleCount, NSUInteger bufferedCount) {
    if (!g_status_label) return;
    double memMB = current_memory_mb();

    pthread_mutex_lock(&g_lock);
    uint64_t total = g_seq;
    uint64_t ok = g_cnt_ok, wrn = g_cnt_wrn, err = g_cnt_err, hok = g_cnt_hok, dbg = g_cnt_dbg;
    struct timespec t0 = g_t0;
    pthread_mutex_unlock(&g_lock);

    double up = 0.0;
    if (t0.tv_sec != 0) {
        struct timespec now;
        clock_gettime(CLOCK_MONOTONIC, &now);
        up = (now.tv_sec - t0.tv_sec) + (now.tv_nsec - t0.tv_nsec) / 1e9;
    }

    g_status_label.text = [NSString stringWithFormat:
                           @"PID:%d | RAM:%.1fMB | UP:%.0fs | %lu/%lu (#%llu) | O:%llu W:%llu E:%llu H:%llu D:%llu",
                           (int)getpid(), memMB, up,
                           (unsigned long)visibleCount,
                           (unsigned long)bufferedCount,
                           (unsigned long long)total,
                           (unsigned long long)ok,
                           (unsigned long long)wrn,
                           (unsigned long long)err,
                           (unsigned long long)hok,
                           (unsigned long long)dbg];
}

static void flush_ui_now(void) {
    NSMutableAttributedString* combined = [[NSMutableAttributedString alloc] init];
    NSUInteger shown = 0;
    NSUInteger buffered = 0;

    pthread_mutex_lock(&g_lock);
    g_flush_scheduled = NO;
    HUDFilterMode mode = g_filter;
    NSString* query = g_search_query ?: @"";
    buffered = g_entries.count;

    for (AnoLogEntry* e in g_entries) {
        if (entry_matches(e, mode, query)) {
            if (e.attrText) [combined appendAttributedString:e.attrText];
            shown++;
        }
    }
    pthread_mutex_unlock(&g_lock);

    update_telemetry_status(shown, buffered);

    if (!g_text_view) return;
    g_text_view.attributedText = combined;

    if (g_auto_scroll && combined.length > 0) {
        NSRange bottom = NSMakeRange(combined.length - 1, 1);
        [g_text_view scrollRangeToVisible:bottom];
    }
}

static void schedule_ui_flush_locked(void) {
    if (g_flush_scheduled) return;
    g_flush_scheduled = YES;
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(50 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        flush_ui_now();
    });
}

// --- حارس عمق: يُصفَّر عند الخروج من النطاق ---
static void tl_hud_depth_cleanup(int* p) {
    (void)p;
    tl_hud_depth = 0;
}

// --- إدخال السجل الأساسي ---

static void append_detailed_entry(int level,
                                  const char* file,
                                  int line,
                                  const char* func,
                                  const void* callerAddr,
                                  const char* body) {
    // 1. خروج فوري أثناء وضع التعليق (قبل أي قفل dyld / malloc / ObjC / stdio)
    if (g_suspend_mode.load(std::memory_order_acquire)) {
        g_suppressed_during_suspend.fetch_add(1, std::memory_order_relaxed);
        return;
    }

    // 2. حارس التكرار لكل خيط
    if (tl_hud_depth > 0) return;
    tl_hud_depth = 1;
    __attribute__((cleanup(tl_hud_depth_cleanup))) int _depth_guard = 1;

    // 3. @autoreleasepool لحماية خيوط C/C++ من نفاد الذاكرة (OOM/Jetsam)
    @autoreleasepool {
        struct timeval tv;
        gettimeofday(&tv, NULL);
        struct tm tm_now;
        localtime_r(&tv.tv_sec, &tm_now);
        int ms = (int)(tv.tv_usec / 1000);

        uint64_t tid = 0;
        pthread_threadid_np(NULL, &tid);
        char tname[32] = {0};
        pthread_getname_np(pthread_self(), tname, sizeof(tname));

        char thread_buf[48];
        if ([NSThread isMainThread]) {
            snprintf(thread_buf, sizeof(thread_buf), "MAIN");
        } else if (tname[0] != '\0') {
            snprintf(thread_buf, sizeof(thread_buf), "T:%04llx/%.10s",
                     (unsigned long long)(tid & 0xFFFF), tname);
        } else {
            snprintf(thread_buf, sizeof(thread_buf), "T:%04llx",
                     (unsigned long long)(tid & 0xFFFF));
        }

        const char* short_file = NULL;
        if (file && file[0] != '\0') {
            const char* slash = strrchr(file, '/');
            short_file = slash ? (slash + 1) : file;
        }

        char caller_buf[96] = {0};
        if (callerAddr) {
            format_dladdr_short(callerAddr, caller_buf, sizeof(caller_buf));
        }

        struct timespec now_mono;
        clock_gettime(CLOCK_MONOTONIC, &now_mono);

        pthread_mutex_lock(&g_lock);
        if (g_t0.tv_sec == 0 && g_t0.tv_nsec == 0) {
            g_t0 = now_mono;
            g_last_ts = now_mono;
        }

        double elapsed = (now_mono.tv_sec - g_t0.tv_sec) +
                         (now_mono.tv_nsec - g_t0.tv_nsec) / 1e9;
        double delta_ms = ((now_mono.tv_sec - g_last_ts.tv_sec) * 1000.0) +
                          ((now_mono.tv_nsec - g_last_ts.tv_nsec) / 1e6);
        g_last_ts = now_mono;

        uint64_t seq = ++g_seq;
        if (level == 'O') g_cnt_ok++;
        else if (level == 'W') g_cnt_wrn++;
        else if (level == 'E') g_cnt_err++;
        else if (level == 'H') g_cnt_hok++;
        else if (level == 'D') g_cnt_dbg++;

        NSString* metaStr = [NSString stringWithFormat:
                             @"#%04llu %02d:%02d:%02d.%03d +%6.3fs Δ%5.1fms [%s] ",
                             (unsigned long long)seq,
                             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec, ms,
                             elapsed, delta_ms, thread_buf];

        NSString* tagStr = [NSString stringWithFormat:@"[%s] ", tag_for_level(level)];

        NSMutableString* locStr = [[NSMutableString alloc] init];
        if (short_file && func) {
            [locStr appendFormat:@"<%s:%d %s", short_file, line, func];
            if (caller_buf[0]) [locStr appendFormat:@" @ %s", caller_buf];
            [locStr appendString:@"> "];
        } else if (caller_buf[0]) {
            [locStr appendFormat:@"<@ %s> ", caller_buf];
        }

        const char* safeBody = body ? body : "(null)";
        NSString* bodyText = nil;
        if (safeBody[0] != '\0') {
            bodyText = [NSString stringWithUTF8String:safeBody];
            if (!bodyText) {
                bodyText = [[NSString alloc] initWithBytes:safeBody
                                                    length:strlen(safeBody)
                                                  encoding:NSISOLatin1StringEncoding];
            }
        }
        if (!bodyText) bodyText = @"";
        NSString* bodyStr = [bodyText stringByAppendingString:@"\n"];

        NSString* dedupKey = [NSString stringWithFormat:@"%d|%@|%@", level, locStr, bodyStr];

        if (!g_entries) g_entries = [[NSMutableArray alloc] initWithCapacity:kMaxEntries + 16];

        NSString* fileLine = nil;
        AnoLogEntry* last = g_entries.lastObject;
        if (last && [last.dedupKey isEqualToString:dedupKey] && (elapsed - last.monoSec) <= 2.0) {
            last.repeatCount += 1;
            last.monoSec = elapsed;
            last.metaPrefix = metaStr;
            last.plainText = [NSString stringWithFormat:@"%@%@%@[×%u] %@",
                              last.metaPrefix, last.tagPrefix, last.locPrefix,
                              last.repeatCount, last.bodyText];
            last.attrText = build_entry_attr(last);
            fileLine = last.plainText;
        } else {
            AnoLogEntry* entry = [[AnoLogEntry alloc] init];
            entry.seq = seq;
            entry.level = level;
            entry.repeatCount = 1;
            entry.monoSec = elapsed;
            entry.dedupKey = dedupKey;
            entry.metaPrefix = metaStr;
            entry.tagPrefix = tagStr;
            entry.locPrefix = locStr;
            entry.bodyText = bodyStr;
            entry.plainText = [NSString stringWithFormat:@"%@%@%@%@", metaStr, tagStr, locStr, bodyStr];
            entry.attrText = build_entry_attr(entry);

            [g_entries addObject:entry];
            while (g_entries.count > kMaxEntries) {
                [g_entries removeObjectAtIndex:0];
            }
            fileLine = entry.plainText;
        }

        write_to_logfile_locked(fileLine.UTF8String);
        schedule_ui_flush_locked();
        pthread_mutex_unlock(&g_lock);

        if (!g_suspend_mode.load(std::memory_order_acquire)) {
            NSLog(@"[AnoHook][%s][%s] %@%s", tag_for_level(level), thread_buf, locStr, safeBody);
        }
    }
}

// --- hud_log_v: نقطة الدخول الموحّدة ---

static void hud_log_v(int level,
                      const char* file,
                      int line,
                      const char* func,
                      const void* callerAddr,
                      const char* fmt,
                      va_list ap) {
    if (g_suspend_mode.load(std::memory_order_acquire)) {
        g_suppressed_during_suspend.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (tl_hud_depth > 0) return;

    if (!fmt) {
        append_detailed_entry(level, file, line, func, callerAddr, "(null fmt)");
        return;
    }

    char stack_buf[1024];
    stack_buf[0] = '\0';

    va_list ap_copy;
    va_copy(ap_copy, ap);
    int needed = vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);

    if (needed < 0) {
        append_detailed_entry(level, file, line, func, callerAddr, "(format error)");
    } else if ((size_t)needed < sizeof(stack_buf)) {
        append_detailed_entry(level, file, line, func, callerAddr, stack_buf);
    } else {
        size_t cap = kMaxFormatExpand;
        if ((size_t)needed + 1 < cap) {
            cap = (size_t)needed + 1;
        }
        char* buf = (char*)malloc(cap);
        if (buf) {
            buf[0] = '\0';
            int written = vsnprintf(buf, cap, fmt, ap_copy);
            buf[cap - 1] = '\0';
            if (written < 0) {
                strlcpy(buf, "(format error)", cap);
            } else if ((size_t)needed >= cap) {
                const char* marker = "...[truncated]";
                size_t markerLen = strlen(marker);
                if (cap > markerLen + 1) {
                    size_t cut = cap - markerLen - 1;
                    buf[cut] = '\0';
                    strlcat(buf, marker, cap);
                }
            }
            append_detailed_entry(level, file, line, func, callerAddr, buf);
            free(buf);
        } else {
            append_detailed_entry(level, file, line, func, callerAddr, stack_buf);
        }
    }
    va_end(ap_copy);
}

// --- الدوال العامة (Public API) ---

void HUDLog(int level, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    hud_log_v(level, NULL, 0, NULL, __builtin_return_address(0), fmt, ap);
    va_end(ap);
}

void HUDLogEx(int level,
              const char* file,
              int line,
              const char* func,
              const void* callerAddr,
              const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    hud_log_v(level, file, line, func, callerAddr, fmt, ap);
    va_end(ap);
}

void HUDLogAddr(int level, const char* label, const void* addr) {
    if (g_suspend_mode.load(std::memory_order_acquire)) {
        g_suppressed_during_suspend.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (tl_hud_depth > 0) return;

    char info[256];
    format_dladdr(addr, info, sizeof(info));
    Dl_info dli;
    memset(&dli, 0, sizeof(dli));
    if (addr && dladdr(addr, &dli) && dli.dli_fbase) {
        uintptr_t slideBase = (uintptr_t)dli.dli_fbase;
        uintptr_t rel = (uintptr_t)addr - slideBase;
        HUDLogEx(level, NULL, 0, NULL, NULL,
                 "ADDR [%s] ptr=%p | base=0x%lx | offset=0x%lx | %s",
                 label ? label : "PTR",
                 addr,
                 (unsigned long)slideBase,
                 (unsigned long)rel,
                 info);
    } else {
        HUDLogEx(level, NULL, 0, NULL, NULL,
                 "ADDR [%s] ptr=%p (unmapped/dynamic)",
                 label ? label : "PTR", addr);
    }
}

void HUDLogBacktrace(int level, const char* reason, int maxFrames) {
    if (g_suspend_mode.load(std::memory_order_acquire)) {
        g_suppressed_during_suspend.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (tl_hud_depth > 0) return;

    @autoreleasepool {
        if (maxFrames <= 0) maxFrames = 12;
        if (maxFrames > 48) maxFrames = 48;

        void* frames[48];
        int count = backtrace(frames, maxFrames);
        NSMutableString* out = [NSMutableString stringWithFormat:
                                @"BACKTRACE (%s) [%d frames]:",
                                reason ? reason : "trace", count];

        for (int i = 1; i < count; i++) {
            char sym[256];
            format_dladdr(frames[i], sym, sizeof(sym));
            [out appendFormat:@"\n  #%02d %p  %s", i - 1, frames[i], sym];
        }
        append_detailed_entry(level, NULL, 0, NULL, NULL, out.UTF8String);
    }
}

void HUDLogHex(int level, const char* label, const void* data, size_t len) {
    if (g_suspend_mode.load(std::memory_order_acquire)) {
        g_suppressed_during_suspend.fetch_add(1, std::memory_order_relaxed);
        return;
    }
    if (tl_hud_depth > 0) return;

    @autoreleasepool {
        if (!data || len == 0) {
            HUDLogEx(level, NULL, 0, NULL, NULL, "%s: <empty len=%zu>", label ? label : "HEX", len);
            return;
        }

        size_t capped = (len > kMaxHexBytes) ? kMaxHexBytes : len;
        const uint8_t* bytes = (const uint8_t*)data;
        NSMutableString* out = [NSMutableString stringWithFormat:
                                @"%s @ %p (%zu bytes%s):\n",
                                label ? label : "HEX",
                                data,
                                len,
                                (len > capped) ? ", truncated" : ""];

        for (size_t i = 0; i < capped; i += 16) {
            [out appendFormat:@"  %04zx: ", i];
            for (size_t j = 0; j < 16; j++) {
                if (i + j < capped) [out appendFormat:@"%02X ", bytes[i + j]];
                else                [out appendString:@"   "];
                if (j == 7) [out appendString:@" "];
            }
            [out appendString:@"| "];
            for (size_t j = 0; j < 16 && (i + j) < capped; j++) {
                uint8_t c = bytes[i + j];
                [out appendFormat:@"%c", (c >= 32 && c <= 126) ? c : '.'];
            }
            if (i + 16 < capped) [out appendString:@"\n"];
        }
        append_detailed_entry(level, NULL, 0, NULL, NULL, out.UTF8String);
    }
}

// --- تخطيط الواجهة (بدون أي رمز خارجي من CoreGraphics) ---

static void clamp_container_to_bounds(CGRect bounds) {
    if (!g_container || bounds.size.width < 100 || bounds.size.height < 100) return;
    CGRect f = g_container.frame;

    CGFloat maxW = bounds.size.width - 8.0;
    CGFloat maxH = bounds.size.height - 32.0;
    if (f.size.width > maxW)  f.size.width  = (maxW > kMinWidth)  ? maxW : bounds.size.width - 8.0;
    if (f.size.height > maxH) f.size.height = (maxH > kMinHeight) ? maxH : bounds.size.height - 32.0;

    CGFloat maxX = bounds.size.width - f.size.width - 4.0;
    CGFloat maxY = bounds.size.height - kHeaderH - 8.0;
    if (maxX < 4.0) maxX = 4.0;
    if (maxY < 24.0) maxY = 24.0;

    f.origin.x = hud_clamp(f.origin.x, 4.0, maxX);
    f.origin.y = hud_clamp(f.origin.y, 24.0, maxY);
    g_container.frame = f;
}

static void layout_hud_subviews(void) {
    if (!g_container) return;
    CGRect cf = g_container.frame;
    CGFloat w = cf.size.width;
    CGFloat h = cf.size.height;

    if (w <= 0 || h <= 0) return;

    g_header.frame      = CGRectMake(0, 0, w, kHeaderH);
    g_title_label.frame = CGRectMake(8, 0, w - kToggleSize - 16.0, kHeaderH);

    g_toolbar.frame = CGRectMake(0, kHeaderH, w, kToolbarH);
    NSArray<UIButton*>* btns = @[g_clr_btn, g_copy_btn, g_filter_btn, g_pause_btn,
                                 g_sel_btn, g_alpha_btn, g_path_btn];
    CGFloat pad = 4.0;
    CGFloat usableW = w - pad * (CGFloat)(btns.count + 1);
    CGFloat bw = usableW / (CGFloat)btns.count;
    for (NSUInteger i = 0; i < btns.count; i++) {
        btns[i].frame = CGRectMake(pad + (CGFloat)i * (bw + pad), 3.0, bw, kToolbarH - 6.0);
    }

    CGFloat searchY = kHeaderH + kToolbarH;
    g_search_bar.frame   = CGRectMake(0, searchY, w, kSearchH);
    g_search_field.frame = CGRectMake(6, 3, w - 12, kSearchH - 6);

    CGFloat tvY = searchY + kSearchH;
    CGFloat tvH = h - tvY - kStatusH;
    if (tvH < 20.0) tvH = 20.0;
    g_text_view.frame = CGRectMake(3, tvY, w - 6, tvH);

    g_status_bar.frame    = CGRectMake(0, h - kStatusH, w, kStatusH);
    g_status_label.frame  = CGRectMake(6, 0, w - kResizeSize - 10, kStatusH);
    g_resize_handle.frame = CGRectMake(w - kResizeSize, h - kResizeSize, kResizeSize, kResizeSize);

    if (g_toggle_btn) {
        CGFloat rightX = cf.origin.x + cf.size.width - kToggleSize - 4.0;
        g_toggle_btn.frame = CGRectMake(rightX, cf.origin.y - 4.0, kToggleSize, kToggleSize);
    }
}

// --- التحكم والتفاعل ---

@interface AnoHookControls : NSObject <UITextFieldDelegate>
- (void)onToggle;
- (void)onClear;
- (void)onCopy;
- (void)onFilter;
- (void)onPause;
- (void)onSelectToggle;
- (void)onAlpha;
- (void)onCopyPath;
- (void)onSearchChanged:(UITextField*)tf;
- (void)onDragHeader:(UIPanGestureRecognizer*)pan;
- (void)onResizeCorner:(UIPanGestureRecognizer*)pan;
@end

@implementation AnoHookControls

- (void)onToggle {
    if (!g_container || !g_toggle_btn) return;
    BOOL show = g_container.hidden;
    g_container.hidden = !show;
    if (!show) [g_search_field resignFirstResponder];
    [g_toggle_btn setTitle:(show ? @"×" : @"LOG") forState:UIControlStateNormal];
}

- (void)onClear {
    pthread_mutex_lock(&g_lock);
    [g_entries removeAllObjects];
    g_cnt_ok = g_cnt_wrn = g_cnt_err = g_cnt_hok = g_cnt_dbg = 0;
    pthread_mutex_unlock(&g_lock);
    flush_ui_now();
}

- (void)onCopy {
    NSMutableString* dump = [[NSMutableString alloc] init];
    NSUInteger totalChars = 0;

    pthread_mutex_lock(&g_lock);
    HUDFilterMode mode = g_filter;
    NSString* query = g_search_query ?: @"";
    for (AnoLogEntry* e in g_entries) {
        if (totalChars >= kMaxCopyDumpBytes) {
            [dump appendString:@"\n... (truncated at 1 MB)\n"];
            break;
        }
        if (entry_matches(e, mode, query)) {
            if (e.plainText) {
                [dump appendString:e.plainText];
                totalChars += e.plainText.length;
            }
        }
    }
    pthread_mutex_unlock(&g_lock);

    UIPasteboard.generalPasteboard.string = dump;
    [g_copy_btn setTitle:@"✓" forState:UIControlStateNormal];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(800 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        [g_copy_btn setTitle:@"CPY" forState:UIControlStateNormal];
    });
}

- (void)onCopyPath {
    NSString* path = [NSString stringWithUTF8String:HUDLogGetFilePath()];
    if (!path) path = @"(unknown)";
    UIPasteboard.generalPasteboard.string = path;
    [g_path_btn setTitle:@"✓" forState:UIControlStateNormal];
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(800 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        [g_path_btn setTitle:@"PTH" forState:UIControlStateNormal];
    });
}

- (void)onFilter {
    pthread_mutex_lock(&g_lock);
    g_filter = (HUDFilterMode)((g_filter + 1) % HUDFilterCount);
    HUDFilterMode cur = g_filter;
    pthread_mutex_unlock(&g_lock);

    [g_filter_btn setTitle:filter_title(cur) forState:UIControlStateNormal];
    flush_ui_now();
}

- (void)onPause {
    g_auto_scroll = !g_auto_scroll;
    [g_pause_btn setTitle:(g_auto_scroll ? @"⏸" : @"▶") forState:UIControlStateNormal];
    if (g_auto_scroll) flush_ui_now();
}

- (void)onSelectToggle {
    g_selectable = !g_selectable;
    if (g_text_view) g_text_view.selectable = g_selectable;
    if (g_sel_btn) {
        g_sel_btn.backgroundColor = g_selectable
            ? [UIColor colorWithRed:0.18 green:0.45 blue:0.65 alpha:0.95]
            : [UIColor colorWithRed:0.10 green:0.15 blue:0.22 alpha:0.92];
    }
}

- (void)onAlpha {
    g_alpha_idx = (g_alpha_idx + 1) % 3;
    if (g_container) g_container.alpha = kAlphaLevels[g_alpha_idx];
}

- (void)onSearchChanged:(UITextField*)tf {
    NSString* q = tf.text ?: @"";
    pthread_mutex_lock(&g_lock);
    g_search_query = [q copy];
    pthread_mutex_unlock(&g_lock);
    flush_ui_now();
}

- (BOOL)textFieldShouldReturn:(UITextField*)textField {
    [textField resignFirstResponder];
    return YES;
}

- (void)onDragHeader:(UIPanGestureRecognizer*)pan {
    if (!g_container || !g_window) return;
    UIView* host = g_window.rootViewController.view ?: g_window;
    CGPoint delta = [pan translationInView:host];
    [pan setTranslation:CGPointMake(0, 0) inView:host];

    CGRect bounds = host.bounds;
    CGRect f = g_container.frame;
    CGFloat maxX = bounds.size.width - f.size.width - 4.0;
    CGFloat maxY = bounds.size.height - kHeaderH - 8.0;
    if (maxX < 4.0) maxX = 4.0;
    if (maxY < 24.0) maxY = 24.0;

    f.origin.x = hud_clamp(f.origin.x + delta.x, 4.0, maxX);
    f.origin.y = hud_clamp(f.origin.y + delta.y, 24.0, maxY);
    g_container.frame = f;
    layout_hud_subviews();
}

- (void)onResizeCorner:(UIPanGestureRecognizer*)pan {
    if (!g_container || !g_window) return;
    UIView* host = g_window.rootViewController.view ?: g_window;
    CGPoint delta = [pan translationInView:host];
    [pan setTranslation:CGPointMake(0, 0) inView:host];

    CGRect bounds = host.bounds;
    CGRect f = g_container.frame;
    CGFloat maxW = bounds.size.width - f.origin.x - 4.0;
    CGFloat maxH = bounds.size.height - f.origin.y - 8.0;

    f.size.width  = hud_clamp(f.size.width + delta.x,  kMinWidth,  (maxW > kMinWidth ? maxW : kMinWidth));
    f.size.height = hud_clamp(f.size.height + delta.y, kMinHeight, (maxH > kMinHeight ? maxH : kMinHeight));
    g_container.frame = f;
    layout_hud_subviews();
}
@end

static AnoHookControls* g_controls = nil;

static UIButton* make_tool_btn(NSString* title, SEL action) {
    UIButton* b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.backgroundColor = [UIColor colorWithRed:0.10 green:0.15 blue:0.22 alpha:0.92];
    b.layer.cornerRadius = 4.0;
    b.layer.borderWidth = 0.7;
    b.layer.borderColor = [UIColor colorWithRed:0.30 green:0.78 blue:1.00 alpha:0.45].CGColor;
    b.titleLabel.font = [UIFont boldSystemFontOfSize:9.5];
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:[UIColor colorWithRed:0.82 green:0.95 blue:1.00 alpha:1.0]
            forState:UIControlStateNormal];
    [b addTarget:g_controls action:action forControlEvents:UIControlEventTouchUpInside];
    return b;
}

static UIWindowScene* active_window_scene(void) {
    for (UIScene* s in UIApplication.sharedApplication.connectedScenes) {
        if (![s isKindOfClass:[UIWindowScene class]]) continue;
        if (s.activationState == UISceneActivationStateForegroundActive ||
            s.activationState == UISceneActivationStateForegroundInactive)
            return (UIWindowScene*)s;
    }
    for (UIScene* s in UIApplication.sharedApplication.connectedScenes) {
        if ([s isKindOfClass:[UIWindowScene class]])
            return (UIWindowScene*)s;
    }
    return nil;
}

static void start_telemetry_timer(void) {
    if (g_telemetry_timer) return;
    g_telemetry_timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(g_telemetry_timer,
                              dispatch_time(DISPATCH_TIME_NOW, 1 * NSEC_PER_SEC),
                              1 * NSEC_PER_SEC,
                              200 * NSEC_PER_MSEC);
    dispatch_source_set_event_handler(g_telemetry_timer, ^{
        if (!g_container || g_container.hidden) return;
        pthread_mutex_lock(&g_lock);
        NSUInteger buffered = g_entries.count;
        HUDFilterMode mode = g_filter;
        NSString* q = g_search_query ?: @"";
        NSUInteger shown = 0;
        for (AnoLogEntry* e in g_entries) {
            if (entry_matches(e, mode, q)) shown++;
        }
        pthread_mutex_unlock(&g_lock);
        update_telemetry_status(shown, buffered);
    });
    dispatch_resume(g_telemetry_timer);
}

static void build_overlay_window(void) {
    if (g_window) return;
    UIWindowScene* scene = active_window_scene();
    if (!scene) return;

    if (!g_controls) g_controls = [[AnoHookControls alloc] init];

    CGRect screen = scene.coordinateSpace.bounds;
    CGFloat w = (kDefaultWidth < screen.size.width - 16.0) ? kDefaultWidth : (screen.size.width - 16.0);
    CGFloat h = (kDefaultHeight < screen.size.height - 110.0) ? kDefaultHeight : (screen.size.height - 110.0);
    if (w < kMinWidth) w = screen.size.width - 12.0;
    if (h < kMinHeight) h = screen.size.height - 90.0;
    if (w < 100 || h < 100) return;

    PassthroughWindow* win = [[PassthroughWindow alloc] initWithWindowScene:scene];
    win.frame = screen;
    win.windowLevel = UIWindowLevelAlert + 100;
    win.backgroundColor = [UIColor clearColor];

    HUDRootViewController* rootVC = [[HUDRootViewController alloc] init];
    rootVC.view.backgroundColor = [UIColor clearColor];
    rootVC.view.frame = screen;
    win.rootViewController = rootVC;
    win.hidden = NO;

    UIView* container = [[UIView alloc] initWithFrame:CGRectMake(8.0, 52.0, w, h)];
    container.backgroundColor = [UIColor colorWithRed:0.025 green:0.03 blue:0.055 alpha:0.94];
    container.alpha = kAlphaLevels[g_alpha_idx];
    container.layer.cornerRadius = 9.0;
    container.layer.borderWidth = 1.0;
    container.layer.borderColor = [UIColor colorWithRed:0.28 green:0.80 blue:1.00 alpha:0.60].CGColor;
    container.layer.masksToBounds = YES;

    g_header = [[UIView alloc] initWithFrame:CGRectMake(0, 0, w, kHeaderH)];
    g_header.backgroundColor = [UIColor colorWithRed:0.06 green:0.09 blue:0.15 alpha:1.0];
    UIPanGestureRecognizer* dragPan = [[UIPanGestureRecognizer alloc] initWithTarget:g_controls
                                                                              action:@selector(onDragHeader:)];
    [g_header addGestureRecognizer:dragPan];
    [container addSubview:g_header];

    g_title_label = [[UILabel alloc] initWithFrame:CGRectMake(8, 0, w - 50, kHeaderH)];
    g_title_label.text = @"AnoHook Pro — Telemetry & Injection HUD";
    g_title_label.textColor = [UIColor colorWithRed:0.75 green:0.93 blue:1.0 alpha:1.0];
    g_title_label.font = [UIFont boldSystemFontOfSize:10.5];
    [g_header addSubview:g_title_label];

    g_toolbar = [[UIView alloc] initWithFrame:CGRectMake(0, kHeaderH, w, kToolbarH)];
    g_toolbar.backgroundColor = [UIColor colorWithRed:0.045 green:0.065 blue:0.105 alpha:1.0];
    g_clr_btn    = make_tool_btn(@"CLR", @selector(onClear));
    g_copy_btn   = make_tool_btn(@"CPY", @selector(onCopy));
    g_filter_btn = make_tool_btn(@"ALL", @selector(onFilter));
    g_pause_btn  = make_tool_btn(@"⏸",   @selector(onPause));
    g_sel_btn    = make_tool_btn(@"SEL", @selector(onSelectToggle));
    g_alpha_btn  = make_tool_btn(@"α",   @selector(onAlpha));
    g_path_btn   = make_tool_btn(@"PTH", @selector(onCopyPath));

    [g_toolbar addSubview:g_clr_btn];
    [g_toolbar addSubview:g_copy_btn];
    [g_toolbar addSubview:g_filter_btn];
    [g_toolbar addSubview:g_pause_btn];
    [g_toolbar addSubview:g_sel_btn];
    [g_toolbar addSubview:g_alpha_btn];
    [g_toolbar addSubview:g_path_btn];
    [container addSubview:g_toolbar];

    g_search_bar = [[UIView alloc] initWithFrame:CGRectMake(0, kHeaderH + kToolbarH, w, kSearchH)];
    g_search_bar.backgroundColor = [UIColor colorWithRed:0.035 green:0.05 blue:0.08 alpha:1.0];
    g_search_field = [[UITextField alloc] initWithFrame:CGRectMake(6, 3, w - 12, kSearchH - 6)];
    g_search_field.backgroundColor = [UIColor colorWithRed:0.08 green:0.11 blue:0.16 alpha:1.0];
    g_search_field.textColor = [UIColor whiteColor];
    g_search_field.font = hud_mono_font(10.0, NO);
    g_search_field.layer.cornerRadius = 4.0;
    g_search_field.autocorrectionType = UITextAutocorrectionTypeNo;
    g_search_field.autocapitalizationType = UITextAutocapitalizationTypeNone;
    g_search_field.returnKeyType = UIReturnKeyDone;
    g_search_field.clearButtonMode = UITextFieldViewModeWhileEditing;
    g_search_field.delegate = g_controls;
    g_search_field.attributedPlaceholder = [[NSAttributedString alloc]
        initWithString:@" Filter keyword / symbol / offset..."
            attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:0.48 alpha:1.0]}];
    [g_search_field addTarget:g_controls
                       action:@selector(onSearchChanged:)
             forControlEvents:UIControlEventEditingChanged];
    [g_search_bar addSubview:g_search_field];
    [container addSubview:g_search_bar];

    g_text_view = [[UITextView alloc] initWithFrame:CGRectMake(0, 0, w, 100)];
    g_text_view.backgroundColor = [UIColor clearColor];
    g_text_view.editable = NO;
    g_text_view.selectable = NO;
    g_text_view.scrollEnabled = YES;
    g_text_view.showsVerticalScrollIndicator = YES;
    g_text_view.indicatorStyle = UIScrollViewIndicatorStyleWhite;
    g_text_view.textContainerInset = UIEdgeInsetsMake(4, 4, 4, 4);
    g_text_view.textContainer.lineFragmentPadding = 2.0;
    [container addSubview:g_text_view];

    g_status_bar = [[UIView alloc] initWithFrame:CGRectMake(0, h - kStatusH, w, kStatusH)];
    g_status_bar.backgroundColor = [UIColor colorWithRed:0.05 green:0.08 blue:0.13 alpha:1.0];
    g_status_label = [[UILabel alloc] initWithFrame:CGRectMake(6, 0, w - 30, kStatusH)];
    g_status_label.textColor = [UIColor colorWithRed:0.65 green:0.85 blue:0.95 alpha:1.0];
    g_status_label.font = hud_mono_font(8.8, NO);
    g_status_label.adjustsFontSizeToFitWidth = YES;
    g_status_label.minimumScaleFactor = 0.7;
    [g_status_bar addSubview:g_status_label];
    [container addSubview:g_status_bar];

    g_resize_handle = [[UIView alloc] initWithFrame:CGRectMake(w - kResizeSize, h - kResizeSize, kResizeSize, kResizeSize)];
    g_resize_handle.backgroundColor = [UIColor clearColor];
    UILabel* grip = [[UILabel alloc] initWithFrame:CGRectMake(0, 0, kResizeSize, kResizeSize)];
    grip.text = @"◢";
    grip.textAlignment = NSTextAlignmentCenter;
    grip.font = [UIFont systemFontOfSize:13.0];
    grip.textColor = [UIColor colorWithRed:0.35 green:0.85 blue:1.0 alpha:0.85];
    [g_resize_handle addSubview:grip];
    UIPanGestureRecognizer* resizePan = [[UIPanGestureRecognizer alloc] initWithTarget:g_controls
                                                                                action:@selector(onResizeCorner:)];
    [g_resize_handle addGestureRecognizer:resizePan];
    [container addSubview:g_resize_handle];

    g_toggle_btn = [UIButton buttonWithType:UIButtonTypeCustom];
    g_toggle_btn.backgroundColor = [UIColor colorWithRed:0.05 green:0.10 blue:0.18 alpha:0.95];
    g_toggle_btn.layer.cornerRadius = kToggleSize / 2.0;
    g_toggle_btn.layer.borderWidth = 1.0;
    g_toggle_btn.layer.borderColor = [UIColor colorWithRed:0.30 green:0.82 blue:1.00 alpha:0.85].CGColor;
    g_toggle_btn.titleLabel.font = [UIFont boldSystemFontOfSize:11.0];
    [g_toggle_btn setTitle:@"×" forState:UIControlStateNormal];
    [g_toggle_btn setTitleColor:[UIColor colorWithRed:0.75 green:0.95 blue:1.0 alpha:1.0]
                       forState:UIControlStateNormal];
    g_toggle_btn.exclusiveTouch = YES;
    [g_toggle_btn addTarget:g_controls action:@selector(onToggle) forControlEvents:UIControlEventTouchUpInside];

    [rootVC.view addSubview:container];
    [rootVC.view addSubview:g_toggle_btn];

    g_window = win;
    g_container = container;
    layout_hud_subviews();
    g_window_ready.store(true);

    start_telemetry_timer();
    flush_ui_now();
}

void install_log_overlay(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        build_overlay_window();
    });
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        for (int i = 0; i < 60 && !g_window_ready.load(); i++) {
            usleep(250 * 1000);
            dispatch_async(dispatch_get_main_queue(), ^{
                build_overlay_window();
            });
        }
    });
}

__attribute__((constructor))
static void log_overlay_ctor(void) {
    install_log_overlay();
}
