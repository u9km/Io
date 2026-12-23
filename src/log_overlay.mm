// log_overlay.mm — Ultra-stable, 120fps, non-jailbreak arm64 Mach-O HUD Logger
// Compile with: -std=c++17 -fobjc-arc

#if !__has_feature(objc_arc)
#error "log_overlay.mm requires ARC (-fobjc-arc)"
#endif

#import "log_overlay.h"
#import <UIKit/UIKit.h>
#import <QuartzCore/QuartzCore.h>
#import <os/log.h>
#import <mach/mach.h>
#import <execinfo.h>
#import <pthread.h>
#import <sys/time.h>
#import <sys/ucontext.h>
#import <signal.h>
#import <fcntl.h>
#import <unistd.h>
#import <limits.h>
#import <time.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <exception>
#include <mutex>
#include <string>
#include <vector>

namespace {

static constexpr size_t  kMaxEntries       = 2500;
static constexpr size_t  kMaxMessageBytes  = 8192;
static constexpr size_t  kMaxHexBytes      = 4096;
static constexpr CGFloat kDefaultWidth     = 360.0;
static constexpr CGFloat kDefaultHeight    = 420.0;
static constexpr CGFloat kMinOverlayWidth  = 250.0;
static constexpr CGFloat kMinOverlayHeight = 180.0;
static constexpr CGFloat kHeaderHeight     = 32.0;
static constexpr CGFloat kToolbarHeight    = 32.0;
static constexpr CGFloat kBubbleWidth      = 56.0;
static constexpr CGFloat kBubbleHeight     = 34.0;
static constexpr uint64_t kFlushIntervalNs = 60ULL * 1000000ULL; // ~16 Hz UI coalesce

enum HUDFilterMode : int {
    HUDFilterAll = 0,
    HUDFilterWarnErr,
    HUDFilterErrOnly,
    HUDFilterHookOnly,
    HUDFilterOkOnly,
    HUDFilterDbgOnly,
    HUDFilterCount
};

struct LogRecord {
    uint64_t    seq = 0;
    int         level = HUD_LEVEL_INF;
    int         hour = 0, min = 0, sec = 0, ms = 0;
    double      elapsed_s = 0.0;
    double      delta_ms = 0.0;
    int         line = 0;
    std::string thread_tag;
    std::string file_short;
    std::string func_name;
    std::string body;

    std::string formatMeta() const {
        char buf[128];
        std::snprintf(buf, sizeof(buf), "#%04llu %02d:%02d:%02d.%03d +%6.2fs Δ%5.1fms [%s] ",
                      (unsigned long long)seq, hour, min, sec, ms,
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

static bool entry_matches_filter(int level, HUDFilterMode mode) {
    switch (mode) {
        case HUDFilterWarnErr:  return (level == HUD_LEVEL_WRN || level == HUD_LEVEL_ERR);
        case HUDFilterErrOnly:  return (level == HUD_LEVEL_ERR);
        case HUDFilterHookOnly: return (level == HUD_LEVEL_HOK);
        case HUDFilterOkOnly:   return (level == HUD_LEVEL_OK);
        case HUDFilterDbgOnly:  return (level == HUD_LEVEL_DBG);
        default:                return true;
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

static double current_memory_mb() {
    task_vm_info_data_t info;
    mach_msg_type_number_t count = TASK_VM_INFO_COUNT;
    if (task_info(mach_task_self(), TASK_VM_INFO, (task_info_t)&info, &count) == KERN_SUCCESS) {
        return (double)info.phys_footprint / (1024.0 * 1024.0);
    }
    return 0.0;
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

// Singleton لا يُدمّر أبداً لتجنب Static Initialization/Destruction Order Fiasco
struct LogEngine {
    std::mutex            mtx;
    std::deque<LogRecord> ring;
    uint64_t              seq = 0;
    uint64_t              cnt_ok = 0;
    uint64_t              cnt_wrn = 0;
    uint64_t              cnt_err = 0;
    uint64_t              cnt_hok = 0;
    uint64_t              generation = 0;
    struct timespec       t0 = {0, 0};
    struct timespec       last_ts = {0, 0};
    std::atomic<bool>     flush_pending{false};
    std::atomic<bool>     ui_installed{false};
    std::atomic<bool>     bootstrap_started{false};
    os_log_t              oslog = nullptr;

    LogEngine() {
        oslog = os_log_create("com.anohook.hud", "overlay");
    }
};

static LogEngine& engine() {
    static LogEngine* s_instance = new LogEngine();
    return *s_instance;
}

static thread_local bool tl_reentrant_guard = false;

} // namespace

// إعلان مسبق لـ Flush على الـ Main Thread
static void schedule_ui_flush(void);
static void hud_flush_ui_on_main(BOOL force);

static void append_record_pure_cpp(int level,
                                   const char* file,
                                   int line,
                                   const char* func,
                                   const char* body_cstr) {
    if (tl_reentrant_guard) return;
    tl_reentrant_guard = true;

    struct GuardReset {
        ~GuardReset() { tl_reentrant_guard = false; }
    } reset_guard;

    // 1. الوقت الحقيقي (آمن خيطياً)
    struct timeval tv;
    gettimeofday(&tv, nullptr);
    struct tm tm_now;
    localtime_r(&tv.tv_sec, &tm_now);

    // 2. معلومات الثريد بدون لمس NSThread / ObjC
    uint64_t tid = 0;
    pthread_threadid_np(nullptr, &tid);
    char tname[32] = {0};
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

    // 3. اسم الملف المختصر
    const char* short_file = "";
    if (file && file[0] != '\0') {
        const char* slash = std::strrchr(file, '/');
        short_file = slash ? (slash + 1) : file;
    }

    // 4. الزمن المنقضي والفارق الزمني
    struct timespec now_mono;
    clock_gettime(CLOCK_MONOTONIC, &now_mono);

    LogRecord rec;
    rec.level      = level;
    rec.hour       = tm_now.tm_hour;
    rec.min        = tm_now.tm_min;
    rec.sec        = tm_now.tm_sec;
    rec.ms         = (int)(tv.tv_usec / 1000);
    rec.line       = line;
    rec.thread_tag = tbuf;
    rec.file_short = short_file;
    rec.func_name  = (func && func[0] != '\0') ? func : "";

    const char* safe_body = body_cstr ? body_cstr : "(null)";
    // strnlen (POSIX) — غير مغلَّف في std:: على libc++
    size_t body_len = strnlen(safe_body, kMaxMessageBytes);
    rec.body.assign(safe_body, body_len);
    if (body_len == kMaxMessageBytes) {
        rec.body.append(" …[truncated]");
    }
    while (!rec.body.empty() && (rec.body.back() == '\n' || rec.body.back() == '\r')) {
        rec.body.pop_back();
    }

    LogEngine& eng = engine();
    {
        std::lock_guard<std::mutex> lk(eng.mtx);
        if (eng.t0.tv_sec == 0 && eng.t0.tv_nsec == 0) {
            eng.t0 = now_mono;
            eng.last_ts = now_mono;
        }
        rec.elapsed_s = (now_mono.tv_sec - eng.t0.tv_sec) +
                        (now_mono.tv_nsec - eng.t0.tv_nsec) / 1e9;
        rec.delta_ms  = ((now_mono.tv_sec - eng.last_ts.tv_sec) * 1000.0) +
                        ((now_mono.tv_nsec - eng.last_ts.tv_nsec) / 1e6);
        eng.last_ts = now_mono;

        rec.seq = ++eng.seq;
        if (level == HUD_LEVEL_OK)       eng.cnt_ok++;
        else if (level == HUD_LEVEL_WRN) eng.cnt_wrn++;
        else if (level == HUD_LEVEL_ERR) eng.cnt_err++;
        else if (level == HUD_LEVEL_HOK) eng.cnt_hok++;

        eng.ring.push_back(rec);
        while (eng.ring.size() > kMaxEntries) {
            eng.ring.pop_front();
        }
        eng.generation++;
    }

    if (eng.oslog) {
        os_log_type_t otype = OS_LOG_TYPE_DEFAULT;
        if (level == HUD_LEVEL_ERR)      otype = OS_LOG_TYPE_ERROR;
        else if (level == HUD_LEVEL_DBG) otype = OS_LOG_TYPE_DEBUG;
        os_log_with_type(eng.oslog, otype, "[%{public}s][%{public}s] %{public}s",
                         tag_for_level(level), tbuf, rec.body.c_str());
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
        append_record_pure_cpp(level, file, line, func, "(null)");
        return;
    }

    char stack_buf[1024];
    va_list ap_copy;
    va_copy(ap_copy, ap);
    int needed = std::vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);

    if (needed >= 0 && (size_t)needed < sizeof(stack_buf)) {
        va_end(ap_copy);
        append_record_pure_cpp(level, file, line, func, stack_buf);
        return;
    }

    size_t alloc_size = (needed > 0) ? std::min((size_t)needed + 1, kMaxMessageBytes + 1) : 2048;
    std::string heap_buf(alloc_size, '\0');
    std::vsnprintf(&heap_buf[0], heap_buf.size(), fmt, ap_copy);
    va_end(ap_copy);
    append_record_pure_cpp(level, file, line, func, heap_buf.c_str());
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

    append_record_pure_cpp(level, nullptr, 0, nullptr, out.c_str());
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

    append_record_pure_cpp(level, nullptr, 0, nullptr, out.c_str());
}

// ============================================================================
//  طبقة الواجهة الرسومية (تعمل حصرياً على Main Thread)
// ============================================================================

static UIFont* hud_mono_font(CGFloat size, BOOL bold) {
    if (bold) {
        return [UIFont fontWithName:@"Menlo-Bold" size:size]
               ?: [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightBold];
    }
    return [UIFont fontWithName:@"Menlo" size:size]
           ?: [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightRegular];
}

static UIColor* hud_color_for_level(int level) {
    switch (level) {
        case HUD_LEVEL_OK:  return [UIColor colorWithRed:0.32 green:0.98 blue:0.55 alpha:1.0];
        case HUD_LEVEL_WRN: return [UIColor colorWithRed:1.00 green:0.84 blue:0.28 alpha:1.0];
        case HUD_LEVEL_ERR: return [UIColor colorWithRed:1.00 green:0.38 blue:0.38 alpha:1.0];
        case HUD_LEVEL_DBG: return [UIColor colorWithRed:0.75 green:0.65 blue:1.00 alpha:1.0];
        case HUD_LEVEL_HOK: return [UIColor colorWithRed:1.00 green:0.62 blue:0.26 alpha:1.0];
        default:            return [UIColor colorWithRed:0.48 green:0.90 blue:1.00 alpha:1.0];
    }
}

static NSString* hud_filter_title(HUDFilterMode mode) {
    switch (mode) {
        case HUDFilterWarnErr:  return @"W+E";
        case HUDFilterErrOnly:  return @"ERR";
        case HUDFilterHookOnly: return @"HOK";
        case HUDFilterOkOnly:   return @"OK";
        case HUDFilterDbgOnly:  return @"DBG";
        default:                return @"ALL";
    }
}

static NSAttributedString* format_record_attributed(const LogRecord& rec) {
    static UIFont* s_reg = nil;
    static UIFont* s_bold = nil;
    static UIColor* s_metaColor = nil;
    static UIColor* s_locColor = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        s_reg       = hud_mono_font(10.0, NO);
        s_bold      = hud_mono_font(10.0, YES);
        s_metaColor = [UIColor colorWithWhite:0.58 alpha:1.0];
        s_locColor  = [UIColor colorWithRed:0.55 green:0.76 blue:0.96 alpha:0.95];
    });

    UIColor* lvlColor = hud_color_for_level(rec.level);
    NSMutableAttributedString* rich = [[NSMutableAttributedString alloc] init];

    NSString* meta = safe_nsstring(rec.formatMeta());
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:meta attributes:@{
        NSFontAttributeName: s_reg,
        NSForegroundColorAttributeName: s_metaColor
    }]];

    NSString* tag = [NSString stringWithFormat:@"[%s] ", tag_for_level(rec.level)];
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:tag attributes:@{
        NSFontAttributeName: s_bold,
        NSForegroundColorAttributeName: lvlColor
    }]];

    std::string loc_cpp = rec.formatLoc();
    if (!loc_cpp.empty()) {
        [rich appendAttributedString:[[NSAttributedString alloc] initWithString:safe_nsstring(loc_cpp) attributes:@{
            NSFontAttributeName: s_reg,
            NSForegroundColorAttributeName: s_locColor
        }]];
    }

    NSString* body = safe_nsstring(rec.body);
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:body attributes:@{
        NSFontAttributeName: s_reg,
        NSForegroundColorAttributeName: lvlColor
    }]];

    return rich;
}

static NSString* format_record_plain(const LogRecord& rec) {
    std::string s = rec.formatMeta();
    s.append("[");
    s.append(tag_for_level(rec.level));
    s.append("] ");
    s.append(rec.formatLoc());
    s.append(rec.body);
    s.push_back('\n');
    return safe_nsstring(s);
}

// --- خلية الجدول عالية الأداء ---

@interface HUDLogCell : UITableViewCell
@property (nonatomic, strong) UILabel* logLabel;
@end

@implementation HUDLogCell
- (instancetype)initWithStyle:(UITableViewCellStyle)style reuseIdentifier:(NSString*)reuseIdentifier {
    if ((self = [super initWithStyle:style reuseIdentifier:reuseIdentifier])) {
        self.backgroundColor = [UIColor clearColor];
        self.contentView.backgroundColor = [UIColor clearColor];
        self.selectionStyle = UITableViewCellSelectionStyleNone;

        _logLabel = [[UILabel alloc] init];
        _logLabel.translatesAutoresizingMaskIntoConstraints = NO;
        _logLabel.numberOfLines = 0;
        _logLabel.lineBreakMode = NSLineBreakByCharWrapping;
        [self.contentView addSubview:_logLabel];

        [NSLayoutConstraint activateConstraints:@[
            [_logLabel.topAnchor constraintEqualToAnchor:self.contentView.topAnchor constant:2.0],
            [_logLabel.bottomAnchor constraintEqualToAnchor:self.contentView.bottomAnchor constant:-2.0],
            [_logLabel.leadingAnchor constraintEqualToAnchor:self.contentView.leadingAnchor constant:6.0],
            [_logLabel.trailingAnchor constraintEqualToAnchor:self.contentView.trailingAnchor constant:-6.0],
        ]];
    }
    return self;
}
@end

// --- نافذة تمرر اللمسات للتطبيق بالخلف ---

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

// --- متحكم رئيسي يدعم التدوير و Safe Area بدون كراش ---

@interface HUDRootViewController : UIViewController <UITableViewDataSource, UITableViewDelegate, UITextFieldDelegate>
@property (nonatomic, strong) UIView*      container;
@property (nonatomic, strong) UILabel*     titleLabel;
@property (nonatomic, strong) UILabel*     toastLabel;
@property (nonatomic, strong) UITableView* tableView;
@property (nonatomic, strong) UITextField* searchField;
@property (nonatomic, strong) UIButton*    floatingBtn;
@property (nonatomic, strong) UIButton*    filterBtn;
@property (nonatomic, strong) UIButton*    pauseBtn;
@property (nonatomic, strong) UIButton*    dupBtn;       // كان copyBtn — يبدأ بـ copy → ARC ownership
@property (nonatomic, strong) UIButton*    exportBtn;
@property (nonatomic, weak)   UIWindow*    previousKeyWindow;

@property (nonatomic, assign) HUDFilterMode filterMode;
@property (nonatomic, assign) BOOL          autoScroll;
@property (nonatomic, assign) uint64_t      lastRenderedGen;

- (void)refreshFromEngineForce:(BOOL)force;
- (void)setOverlayVisible:(BOOL)visible;
@end

@implementation HUDRootViewController {
    std::vector<LogRecord> _visible;
    std::string            _searchLower;
    BOOL                   _initializedLayout;
}

- (instancetype)init {
    if ((self = [super init])) {
        _filterMode = HUDFilterAll;
        _autoScroll = YES;
        _lastRenderedGen = UINT64_MAX;
    }
    return self;
}

- (BOOL)shouldAutorotate { return YES; }
- (UIInterfaceOrientationMask)supportedInterfaceOrientations { return UIInterfaceOrientationMaskAll; }
- (UIStatusBarStyle)preferredStatusBarStyle { return UIStatusBarStyleLightContent; }

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = [UIColor clearColor];
    [self setupViews];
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

- (UIButton*)makeButtonWithTitle:(NSString*)title action:(SEL)action {
    UIButton* btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.translatesAutoresizingMaskIntoConstraints = NO;
    btn.backgroundColor = [UIColor colorWithRed:0.10 green:0.16 blue:0.24 alpha:0.92];
    btn.layer.cornerRadius = 5.0;
    btn.layer.borderWidth = 0.8;
    btn.layer.borderColor = [UIColor colorWithRed:0.30 green:0.80 blue:1.00 alpha:0.55].CGColor;
    btn.titleLabel.font = [UIFont boldSystemFontOfSize:9.5];
    [btn setTitle:title forState:UIControlStateNormal];
    [btn setTitleColor:[UIColor colorWithRed:0.85 green:0.96 blue:1.00 alpha:1.0] forState:UIControlStateNormal];
    [btn addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return btn;
}

- (void)setupViews {
    // --- الحاوية الرئيسية ---
    UIView* container = [[UIView alloc] initWithFrame:CGRectMake(8, 48, kDefaultWidth, kDefaultHeight)];
    container.backgroundColor = [UIColor colorWithRed:0.03 green:0.04 blue:0.07 alpha:0.88];
    container.layer.cornerRadius = 10.0;
    container.layer.borderWidth = 1.0;
    container.layer.borderColor = [UIColor colorWithRed:0.28 green:0.78 blue:1.00 alpha:0.55].CGColor;
    container.layer.masksToBounds = YES;
    [self.view addSubview:container];
    self.container = container;

    // --- الشريط العلوي (قابل للسحب) ---
    UIView* header = [[UIView alloc] init];
    header.translatesAutoresizingMaskIntoConstraints = NO;
    header.backgroundColor = [UIColor colorWithRed:0.06 green:0.10 blue:0.16 alpha:0.96];
    [header addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPanContainer:)]];
    [container addSubview:header];

    UILabel* title = [[UILabel alloc] init];
    title.translatesAutoresizingMaskIntoConstraints = NO;
    title.text = @"AnoHook HUD";
    title.textColor = [UIColor colorWithWhite:0.93 alpha:1.0];
    title.font = hud_mono_font(9.5, YES);
    title.adjustsFontSizeToFitWidth = YES;
    title.minimumScaleFactor = 0.7;
    [header addSubview:title];
    self.titleLabel = title;

    UIButton* minBtn = [self makeButtonWithTitle:@"—" action:@selector(onMinimize)];
    [header addSubview:minBtn];

    // --- شريط البحث والأزرار ---
    UIView* toolbar = [[UIView alloc] init];
    toolbar.translatesAutoresizingMaskIntoConstraints = NO;
    toolbar.backgroundColor = [UIColor colorWithRed:0.04 green:0.06 blue:0.10 alpha:0.94];
    [container addSubview:toolbar];

    UITextField* search = [[UITextField alloc] init];
    search.translatesAutoresizingMaskIntoConstraints = NO;
    search.backgroundColor = [UIColor colorWithWhite:1.0 alpha:0.08];
    search.layer.cornerRadius = 5.0;
    search.font = hud_mono_font(10.0, NO);
    search.textColor = [UIColor whiteColor];
    search.tintColor = [UIColor colorWithRed:0.30 green:0.85 blue:1.0 alpha:1.0];
    search.autocorrectionType = UITextAutocorrectionTypeNo;
    search.autocapitalizationType = UITextAutocapitalizationTypeNone;
    search.clearButtonMode = UITextFieldViewModeWhileEditing;
    search.returnKeyType = UIReturnKeyDone;
    search.leftView = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 6, 1)];
    search.leftViewMode = UITextFieldViewModeAlways;
    search.attributedPlaceholder = [[NSAttributedString alloc] initWithString:@"Search..."
        attributes:@{NSForegroundColorAttributeName: [UIColor colorWithWhite:0.55 alpha:1.0]}];
    search.delegate = self;
    [search addTarget:self action:@selector(onSearchChanged:) forControlEvents:UIControlEventEditingChanged];
    [toolbar addSubview:search];
    self.searchField = search;

    UIButton* clrBtn  = [self makeButtonWithTitle:@"CLR" action:@selector(onClear)];
    UIButton* cpyBtn  = [self makeButtonWithTitle:@"CPY" action:@selector(onCopy)];
    UIButton* expBtn  = [self makeButtonWithTitle:@"EXP" action:@selector(onExport)];
    UIButton* fltBtn  = [self makeButtonWithTitle:@"ALL" action:@selector(onFilter)];
    UIButton* pauBtn  = [self makeButtonWithTitle:@"⏸"   action:@selector(onPause)];

    self.dupBtn    = cpyBtn;
    self.exportBtn = expBtn;
    self.filterBtn = fltBtn;
    self.pauseBtn  = pauBtn;

    UIStackView* btnStack = [[UIStackView alloc] initWithArrangedSubviews:@[clrBtn, cpyBtn, expBtn, fltBtn, pauBtn]];
    btnStack.translatesAutoresizingMaskIntoConstraints = NO;
    btnStack.axis = UILayoutConstraintAxisHorizontal;
    btnStack.spacing = 4.0;
    btnStack.distribution = UIStackViewDistributionFillEqually;
    [toolbar addSubview:btnStack];

    // --- جدول السجلات ---
    UITableView* tv = [[UITableView alloc] initWithFrame:CGRectZero style:UITableViewStylePlain];
    tv.translatesAutoresizingMaskIntoConstraints = NO;
    tv.backgroundColor = [UIColor clearColor];
    tv.separatorStyle = UITableViewCellSeparatorStyleNone;
    tv.dataSource = self;
    tv.delegate = self;
    tv.rowHeight = UITableViewAutomaticDimension;
    tv.estimatedRowHeight = 32.0;
    tv.indicatorStyle = UIScrollViewIndicatorStyleWhite;
    tv.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    [tv registerClass:[HUDLogCell class] forCellReuseIdentifier:@"HUDLogCell"];

    UILongPressGestureRecognizer* lp = [[UILongPressGestureRecognizer alloc] initWithTarget:self action:@selector(onLongPressTable:)];
    lp.minimumPressDuration = 0.45;
    [tv addGestureRecognizer:lp];
    [container addSubview:tv];
    self.tableView = tv;

    // --- مقبض تغيير الحجم بالزاوية السفلية اليمنى ---
    UILabel* resizeGrip = [[UILabel alloc] init];
    resizeGrip.translatesAutoresizingMaskIntoConstraints = NO;
    resizeGrip.text = @"◢";
    resizeGrip.textAlignment = NSTextAlignmentCenter;
    resizeGrip.font = [UIFont systemFontOfSize:12.0];
    resizeGrip.textColor = [UIColor colorWithRed:0.35 green:0.85 blue:1.0 alpha:0.8];
    resizeGrip.userInteractionEnabled = YES;
    [resizeGrip addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onResizePan:)]];
    [container addSubview:resizeGrip];

    // --- إشعار Toast مؤقت ---
    UILabel* toast = [[UILabel alloc] init];
    toast.translatesAutoresizingMaskIntoConstraints = NO;
    toast.backgroundColor = [UIColor colorWithRed:0.08 green:0.20 blue:0.30 alpha:0.95];
    toast.textColor = [UIColor whiteColor];
    toast.font = hud_mono_font(10.0, YES);
    toast.textAlignment = NSTextAlignmentCenter;
    toast.layer.cornerRadius = 6.0;
    toast.layer.masksToBounds = YES;
    toast.alpha = 0.0;
    [container addSubview:toast];
    self.toastLabel = toast;

    // --- قيود Auto Layout ---
    [NSLayoutConstraint activateConstraints:@[
        [header.topAnchor constraintEqualToAnchor:container.topAnchor],
        [header.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [header.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [header.heightAnchor constraintEqualToConstant:kHeaderHeight],

        [minBtn.trailingAnchor constraintEqualToAnchor:header.trailingAnchor constant:-6.0],
        [minBtn.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [minBtn.widthAnchor constraintEqualToConstant:28.0],
        [minBtn.heightAnchor constraintEqualToConstant:22.0],

        [title.leadingAnchor constraintEqualToAnchor:header.leadingAnchor constant:8.0],
        [title.trailingAnchor constraintEqualToAnchor:minBtn.leadingAnchor constant:-6.0],
        [title.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],

        [toolbar.topAnchor constraintEqualToAnchor:header.bottomAnchor],
        [toolbar.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [toolbar.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [toolbar.heightAnchor constraintEqualToConstant:kToolbarHeight],

        [btnStack.trailingAnchor constraintEqualToAnchor:toolbar.trailingAnchor constant:-6.0],
        [btnStack.centerYAnchor constraintEqualToAnchor:toolbar.centerYAnchor],
        [btnStack.widthAnchor constraintEqualToConstant:168.0],
        [btnStack.heightAnchor constraintEqualToConstant:22.0],

        [search.leadingAnchor constraintEqualToAnchor:toolbar.leadingAnchor constant:6.0],
        [search.trailingAnchor constraintEqualToAnchor:btnStack.leadingAnchor constant:-6.0],
        [search.centerYAnchor constraintEqualToAnchor:toolbar.centerYAnchor],
        [search.heightAnchor constraintEqualToConstant:22.0],

        [tv.topAnchor constraintEqualToAnchor:toolbar.bottomAnchor constant:2.0],
        [tv.leadingAnchor constraintEqualToAnchor:container.leadingAnchor],
        [tv.trailingAnchor constraintEqualToAnchor:container.trailingAnchor],
        [tv.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-2.0],

        [resizeGrip.trailingAnchor constraintEqualToAnchor:container.trailingAnchor constant:-1.0],
        [resizeGrip.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-1.0],
        [resizeGrip.widthAnchor constraintEqualToConstant:24.0],
        [resizeGrip.heightAnchor constraintEqualToConstant:24.0],

        [toast.centerXAnchor constraintEqualToAnchor:container.centerXAnchor],
        [toast.bottomAnchor constraintEqualToAnchor:container.bottomAnchor constant:-10.0],
        [toast.heightAnchor constraintEqualToConstant:22.0],
        [toast.widthAnchor constraintGreaterThanOrEqualToConstant:110.0],
    ]];

    // --- الزر العائم عند التصغير ---
    UIButton* bubble = [UIButton buttonWithType:UIButtonTypeCustom];
    bubble.frame = CGRectMake(12, 60, kBubbleWidth, kBubbleHeight);
    bubble.backgroundColor = [UIColor colorWithRed:0.05 green:0.10 blue:0.18 alpha:0.94];
    bubble.layer.cornerRadius = kBubbleHeight / 2.0;
    bubble.layer.borderWidth = 1.2;
    bubble.layer.borderColor = [UIColor colorWithRed:0.30 green:0.82 blue:1.00 alpha:0.85].CGColor;
    bubble.titleLabel.font = hud_mono_font(10.0, YES);
    [bubble setTitle:@"LOG" forState:UIControlStateNormal];
    [bubble setTitleColor:[UIColor colorWithRed:0.75 green:0.96 blue:1.00 alpha:1.0] forState:UIControlStateNormal];
    bubble.hidden = YES;
    [bubble addTarget:self action:@selector(onRestore) forControlEvents:UIControlEventTouchUpInside];
    [bubble addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(onPanBubble:)]];
    [self.view addSubview:bubble];
    self.floatingBtn = bubble;
}

- (void)showToast:(NSString*)msg {
    self.toastLabel.text = [NSString stringWithFormat:@"  %@  ", msg];
    [UIView animateWithDuration:0.15 animations:^{
        self.toastLabel.alpha = 1.0;
    } completion:^(BOOL finished) {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(900 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            [UIView animateWithDuration:0.25 animations:^{
                self.toastLabel.alpha = 0.0;
            }];
        });
    }];
}

- (void)refreshFromEngineForce:(BOOL)force {
    LogEngine& eng = engine();

    uint64_t total = 0, ok = 0, wrn = 0, err = 0, hok = 0, gen = 0;
    std::vector<LogRecord> snapshot;

    {
        std::lock_guard<std::mutex> lk(eng.mtx);
        gen = eng.generation;
        if (!force && gen == self.lastRenderedGen) {
            return;
        }
        total = eng.seq;
        ok    = eng.cnt_ok;
        wrn   = eng.cnt_wrn;
        err   = eng.cnt_err;
        hok   = eng.cnt_hok;
        snapshot.assign(eng.ring.begin(), eng.ring.end());
    }

    self.lastRenderedGen = gen;

    _visible.clear();
    _visible.reserve(snapshot.size());
    for (auto& rec : snapshot) {
        if (!entry_matches_filter(rec.level, self.filterMode)) continue;
        if (!_searchLower.empty()) {
            bool match = icontains(rec.body, _searchLower) ||
                         icontains(rec.func_name, _searchLower) ||
                         icontains(rec.file_short, _searchLower) ||
                         icontains(rec.thread_tag, _searchLower);
            if (!match) continue;
        }
        _visible.push_back(std::move(rec));
    }

    double memMB = current_memory_mb();
    self.titleLabel.text = [NSString stringWithFormat:
                            @"#%llu (%zu) | O:%llu W:%llu E:%llu H:%llu | %.0fMB",
                            (unsigned long long)total, _visible.size(),
                            (unsigned long long)ok, (unsigned long long)wrn,
                            (unsigned long long)err, (unsigned long long)hok, memMB];

    if (err > 0) {
        [self.floatingBtn setTitle:[NSString stringWithFormat:@"E:%llu", (unsigned long long)err]
                          forState:UIControlStateNormal];
        self.floatingBtn.layer.borderColor = [UIColor colorWithRed:1.0 green:0.38 blue:0.38 alpha:0.95].CGColor;
    } else {
        [self.floatingBtn setTitle:@"LOG" forState:UIControlStateNormal];
        self.floatingBtn.layer.borderColor = [UIColor colorWithRed:0.30 green:0.82 blue:1.00 alpha:0.85].CGColor;
    }

    if (self.container.hidden) return;

    [self.tableView reloadData];

    if (self.autoScroll &&
        !_visible.empty() &&
        !self.tableView.isDragging &&
        !self.tableView.isDecelerating &&
        self.tableView.window != nil &&
        CGRectGetHeight(self.tableView.bounds) > 0.0) {
        NSInteger rows = [self.tableView numberOfRowsInSection:0];
        if (rows > 0) {
            NSIndexPath* last = [NSIndexPath indexPathForRow:(rows - 1) inSection:0];
            [self.tableView scrollToRowAtIndexPath:last
                                  atScrollPosition:UITableViewScrollPositionBottom
                                          animated:NO];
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

// --- UITableViewDataSource / Delegate ---

- (NSInteger)tableView:(UITableView*)tableView numberOfRowsInSection:(NSInteger)section {
    return (NSInteger)_visible.size();
}

- (UITableViewCell*)tableView:(UITableView*)tableView cellForRowAtIndexPath:(NSIndexPath*)indexPath {
    HUDLogCell* cell = [tableView dequeueReusableCellWithIdentifier:@"HUDLogCell" forIndexPath:indexPath];
    if (indexPath.row >= 0 && (size_t)indexPath.row < _visible.size()) {
        cell.logLabel.attributedText = format_record_attributed(_visible[(size_t)indexPath.row]);
    } else {
        cell.logLabel.attributedText = nil;
    }
    return cell;
}

- (void)tableView:(UITableView*)tableView didSelectRowAtIndexPath:(NSIndexPath*)indexPath {
    if (indexPath.row < 0 || (size_t)indexPath.row >= _visible.size()) return;
    const LogRecord& rec = _visible[(size_t)indexPath.row];
    UIPasteboard.generalPasteboard.string = format_record_plain(rec);
    [self showToast:[NSString stringWithFormat:@"Copied #%llu", (unsigned long long)rec.seq]];
}

- (void)onLongPressTable:(UILongPressGestureRecognizer*)gr {
    if (gr.state != UIGestureRecognizerStateBegan) return;
    CGPoint pt = [gr locationInView:self.tableView];
    NSIndexPath* idx = [self.tableView indexPathForRowAtPoint:pt];
    if (!idx || idx.row < 0 || (size_t)idx.row >= _visible.size()) return;

    const LogRecord& rec = _visible[(size_t)idx.row];
    NSString* fullText = format_record_plain(rec);

    UIAlertController* ac = [UIAlertController alertControllerWithTitle:
                             [NSString stringWithFormat:@"Log #%llu [%s]",
                              (unsigned long long)rec.seq, tag_for_level(rec.level)]
                                                                message:fullText
                                                         preferredStyle:UIAlertControllerStyleAlert];
    [ac addAction:[UIAlertAction actionWithTitle:@"Copy" style:UIAlertActionStyleDefault handler:^(UIAlertAction* a) {
        UIPasteboard.generalPasteboard.string = fullText;
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"Close" style:UIAlertActionStyleCancel handler:nil]];
    [self presentViewController:ac animated:YES completion:nil];
}

// --- UITextFieldDelegate ---

- (BOOL)textFieldShouldBeginEditing:(UITextField*)textField {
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
    const char* utf8 = q.UTF8String;
    _searchLower.clear();
    if (utf8) {
        _searchLower.reserve(std::strlen(utf8));
        for (const unsigned char* p = (const unsigned char*)utf8; *p; ++p) {
            _searchLower.push_back((char)std::tolower(*p));
        }
    }
    [self refreshFromEngineForce:YES];
}

// --- إجراءات الأزرار والإيماءات ---

- (void)onMinimize { [self setOverlayVisible:NO]; }
- (void)onRestore  { [self setOverlayVisible:YES]; }

- (void)onClear {
    HUDLogClear();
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

- (void)onExport {
    NSMutableString* dump = [[NSMutableString alloc] init];
    for (const auto& rec : _visible) {
        [dump appendString:format_record_plain(rec)];
    }
    NSString* filename = [NSString stringWithFormat:@"anohook_%lld.log", (long long)time(NULL)];
    NSString* path = [NSTemporaryDirectory() stringByAppendingPathComponent:filename];
    NSError* err = nil;
    [dump writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:&err];
    if (err) {
        [self showToast:@"Export failed"];
        return;
    }

    NSURL* fileURL = [NSURL fileURLWithPath:path];
    UIActivityViewController* avc = [[UIActivityViewController alloc] initWithActivityItems:@[fileURL]
                                                                      applicationActivities:nil];
    avc.popoverPresentationController.sourceView = self.exportBtn;
    avc.popoverPresentationController.sourceRect = self.exportBtn.bounds;
    [self presentViewController:avc animated:YES completion:nil];
}

- (void)onFilter {
    self.filterMode = (HUDFilterMode)((self.filterMode + 1) % HUDFilterCount);
    [self.filterBtn setTitle:hud_filter_title(self.filterMode) forState:UIControlStateNormal];
    [self refreshFromEngineForce:YES];
}

- (void)onPause {
    self.autoScroll = !self.autoScroll;
    [self.pauseBtn setTitle:(self.autoScroll ? @"⏸" : @"▶") forState:UIControlStateNormal];
    if (self.autoScroll) [self refreshFromEngineForce:YES];
}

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

static HUDPassthroughWindow*  g_hud_window = nil;
static HUDRootViewController* g_hud_vc     = nil;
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

    hud_flush_ui_on_main(YES);
}

void HUDLogClear(void) {
    LogEngine& eng = engine();
    {
        std::lock_guard<std::mutex> lk(eng.mtx);
        eng.ring.clear();
        eng.cnt_ok = eng.cnt_wrn = eng.cnt_err = eng.cnt_hok = 0;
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

// ============================================================================
//  تسجيل سبب الانهيار (Crash Logger) وعرضه تلقائياً في الـ HUD عند التشغيل التالي
// ============================================================================

namespace {

static constexpr int kCrashSignals[] = {
    SIGABRT, SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGTRAP, SIGSYS
};
static constexpr size_t kCrashSignalCount = sizeof(kCrashSignals) / sizeof(kCrashSignals[0]);

static char                         g_crash_path[PATH_MAX] = {0};
static uint8_t                      g_alt_stack[131072];
static struct sigaction             g_prev_sigactions[kCrashSignalCount];
static NSUncaughtExceptionHandler*  g_prev_ns_exception_handler = nullptr;
static std::terminate_handler       g_prev_terminate_handler = nullptr;
static std::atomic<bool>            g_crash_saved{false};

static void crash_write_all(int fd, const char* s, size_t len) {
    while (len > 0) {
        ssize_t n = write(fd, s, len);
        if (n <= 0) break;
        s += n;
        len -= (size_t)n;
    }
}

static void crash_write_str(int fd, const char* s) {
    if (!s) return;
    size_t len = 0;
    while (s[len] != '\0') len++;
    crash_write_all(fd, s, len);
}

static void crash_write_hex(int fd, uint64_t val) {
    static const char hex[] = "0123456789abcdef";
    char buf[18];
    buf[0] = '0';
    buf[1] = 'x';
    for (int i = 15; i >= 0; --i) {
        buf[2 + i] = hex[val & 0xF];
        val >>= 4;
    }
    crash_write_all(fd, buf, 18);
}

static void crash_write_dec(int fd, int64_t val) {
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
    crash_write_all(fd, buf, (size_t)pos);
}

static const char* crash_signal_name(int sig) {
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

static const char* crash_signal_reason(int sig, int code) {
    switch (sig) {
        case SIGSEGV:
            if (code == SEGV_MAPERR) return "Address not mapped (SEGV_MAPERR)";
            if (code == SEGV_ACCERR) return "Invalid permissions (SEGV_ACCERR)";
            return "Segmentation fault";
        case SIGBUS:
            if (code == BUS_ADRALN) return "Invalid alignment (BUS_ADRALN)";
            if (code == BUS_ADRERR) return "Non-existent address (BUS_ADRERR)";
            if (code == BUS_OBJERR) return "Object hardware error (BUS_OBJERR)";
            return "Bus error";
        case SIGILL:
            if (code == ILL_ILLOPC) return "Illegal opcode (ILL_ILLOPC)";
            if (code == ILL_ILLTRP) return "Illegal trap (ILL_ILLTRP)";
            if (code == ILL_PRVOPC) return "Privileged opcode (ILL_PRVOPC)";
            if (code == ILL_ILLADR) return "Illegal addressing mode (ILL_ILLADR)";
            return "Illegal instruction";
        case SIGFPE:
            if (code == FPE_INTDIV) return "Integer divide by zero (FPE_INTDIV)";
            if (code == FPE_FLTDIV) return "Float divide by zero (FPE_FLTDIV)";
            if (code == FPE_INTOVF) return "Integer overflow (FPE_INTOVF)";
            return "Floating point exception";
        case SIGABRT: return "Abort / assert / unhandled exception";
        case SIGTRAP: return "Breakpoint / trap instruction";
        case SIGSYS:  return "Bad system call";
        default:      return "Fatal signal";
    }
}

static void hud_signal_handler(int sig, siginfo_t* info, void* uap) {
    if (!g_crash_saved.exchange(true, std::memory_order_acq_rel) && g_crash_path[0] != '\0') {
        int fd = open(g_crash_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            int code = info ? info->si_code : 0;
            uint64_t addr = info ? (uint64_t)(uintptr_t)info->si_addr : 0;

            crash_write_str(fd, "[CRASH] Signal: ");
            crash_write_str(fd, crash_signal_name(sig));
            crash_write_str(fd, " (");
            crash_write_dec(fd, sig);
            crash_write_str(fd, ") | Reason: ");
            crash_write_str(fd, crash_signal_reason(sig, code));
            crash_write_str(fd, " | FaultAddr=");
            crash_write_hex(fd, addr);
            crash_write_str(fd, "\n");

#if defined(__arm64__) || defined(__aarch64__)
            if (uap) {
                ucontext_t* uc = (ucontext_t*)uap;
                if (uc->uc_mcontext) {
#if defined(arm_thread_state64_get_pc)
                    uint64_t pc = (uint64_t)arm_thread_state64_get_pc(uc->uc_mcontext->__ss);
                    uint64_t lr = (uint64_t)arm_thread_state64_get_lr(uc->uc_mcontext->__ss);
                    uint64_t sp = (uint64_t)arm_thread_state64_get_sp(uc->uc_mcontext->__ss);
                    uint64_t fp = (uint64_t)arm_thread_state64_get_fp(uc->uc_mcontext->__ss);
#else
                    uint64_t pc = uc->uc_mcontext->__ss.__pc;
                    uint64_t lr = uc->uc_mcontext->__ss.__lr;
                    uint64_t sp = uc->uc_mcontext->__ss.__sp;
                    uint64_t fp = uc->uc_mcontext->__ss.__fp;
#endif
                    uint64_t far = uc->uc_mcontext->__es.__far;
                    uint32_t esr = uc->uc_mcontext->__es.__esr;

                    crash_write_str(fd, "Registers: PC=");
                    crash_write_hex(fd, pc);
                    crash_write_str(fd, " LR=");
                    crash_write_hex(fd, lr);
                    crash_write_str(fd, " SP=");
                    crash_write_hex(fd, sp);
                    crash_write_str(fd, " FP=");
                    crash_write_hex(fd, fp);
                    crash_write_str(fd, " FAR=");
                    crash_write_hex(fd, far);
                    crash_write_str(fd, " ESR=");
                    crash_write_hex(fd, esr);
                    crash_write_str(fd, "\n");
                }
            }
#endif

            crash_write_str(fd, "Backtrace:\n");
            void* frames[24];
            int n = backtrace(frames, 24);
            if (n > 0) {
                backtrace_symbols_fd(frames, n, fd);
            }
            fsync(fd);
            close(fd);
        }
    }

    size_t idx = kCrashSignalCount;
    for (size_t i = 0; i < kCrashSignalCount; i++) {
        if (kCrashSignals[i] == sig) {
            idx = i;
            break;
        }
    }
    if (idx < kCrashSignalCount) {
        sigaction(sig, &g_prev_sigactions[idx], nullptr);
    } else {
        signal(sig, SIG_DFL);
    }
    raise(sig);
}

static void hud_ns_exception_handler(NSException* exception) {
    if (!g_crash_saved.exchange(true, std::memory_order_acq_rel) && g_crash_path[0] != '\0') {
        int fd = open(g_crash_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            crash_write_str(fd, "[CRASH] ObjC Exception: ");
            crash_write_str(fd, exception.name ? exception.name.UTF8String : "(null)");
            crash_write_str(fd, "\nReason: ");
            crash_write_str(fd, exception.reason ? exception.reason.UTF8String : "(null)");
            crash_write_str(fd, "\nBacktrace:\n");
            NSArray<NSString*>* syms = exception.callStackSymbols;
            NSUInteger limit = MIN(syms.count, (NSUInteger)24);
            for (NSUInteger i = 0; i < limit; i++) {
                crash_write_str(fd, "  ");
                crash_write_str(fd, syms[i] ? syms[i].UTF8String : "");
                crash_write_str(fd, "\n");
            }
            fsync(fd);
            close(fd);
        }
    }
    if (g_prev_ns_exception_handler) {
        g_prev_ns_exception_handler(exception);
    }
}

static void hud_cpp_terminate_handler(void) {
    if (!g_crash_saved.exchange(true, std::memory_order_acq_rel) && g_crash_path[0] != '\0') {
        const char* what_msg = "std::terminate() called";
#if defined(__cpp_exceptions)
        std::string what_buf;
        try {
            if (auto eptr = std::current_exception()) {
                std::rethrow_exception(eptr);
            }
        } catch (const std::exception& e) {
            what_buf = e.what() ? e.what() : "(empty what)";
            what_msg = what_buf.c_str();
        } catch (...) {
            what_msg = "unknown C++ exception";
        }
#endif

        int fd = open(g_crash_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd >= 0) {
            crash_write_str(fd, "[CRASH] C++ Terminate: ");
            crash_write_str(fd, what_msg);
            crash_write_str(fd, "\nBacktrace:\n");
            void* frames[24];
            int n = backtrace(frames, 24);
            if (n > 0) {
                backtrace_symbols_fd(frames, n, fd);
            }
            fsync(fd);
            close(fd);
        }
    }
    if (g_prev_terminate_handler) {
        g_prev_terminate_handler();
    }
    std::abort();
}

static void init_crash_path(void) {
    const char* home = std::getenv("HOME");
    if (home && home[0] != '\0') {
        char caches_dir[PATH_MAX];
        std::snprintf(caches_dir, sizeof(caches_dir), "%s/Library/Caches", home);
        if (access(caches_dir, W_OK) == 0) {
            std::snprintf(g_crash_path, sizeof(g_crash_path), "%s/anohook_last_crash.log", caches_dir);
            return;
        }
        std::snprintf(g_crash_path, sizeof(g_crash_path), "%s/tmp/anohook_last_crash.log", home);
        return;
    }
    std::snprintf(g_crash_path, sizeof(g_crash_path), "/tmp/anohook_last_crash.log");
}

static void load_previous_crash_log(void) {
    if (g_crash_path[0] == '\0') return;
    int fd = open(g_crash_path, O_RDONLY);
    if (fd < 0) return;

    char buf[kMaxMessageBytes];
    ssize_t total = 0;
    while (total < (ssize_t)(sizeof(buf) - 1)) {
        ssize_t n = read(fd, buf + total, sizeof(buf) - 1 - (size_t)total);
        if (n <= 0) break;
        total += n;
    }
    close(fd);
    unlink(g_crash_path);

    if (total > 0) {
        buf[total] = '\0';
        append_record_pure_cpp(HUD_LEVEL_ERR, nullptr, 0, nullptr, buf);
    }
}

static void install_crash_logger(void) {
    init_crash_path();
    load_previous_crash_log();

    stack_t ss;
    ss.ss_sp = g_alt_stack;
    ss.ss_size = sizeof(g_alt_stack);
    ss.ss_flags = 0;
    sigaltstack(&ss, nullptr);

    for (size_t i = 0; i < kCrashSignalCount; i++) {
        struct sigaction sa;
        std::memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = hud_signal_handler;
        sigemptyset(&sa.sa_mask);
        sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
        sigaction(kCrashSignals[i], &sa, &g_prev_sigactions[i]);
    }

    g_prev_ns_exception_handler = NSGetUncaughtExceptionHandler();
    NSSetUncaughtExceptionHandler(hud_ns_exception_handler);
    g_prev_terminate_handler = std::set_terminate(hud_cpp_terminate_handler);
}

} // namespace

__attribute__((constructor))
static void log_overlay_ctor(void) {
    (void)engine();
    install_crash_logger();
    install_log_overlay();
}
