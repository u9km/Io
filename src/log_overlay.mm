// log_overlay.mm — detailed HUD logger (stable & throttled)
#import "log_overlay.h"
#import <UIKit/UIKit.h>
#import <os/log.h>
#import <pthread.h>
#import <stdarg.h>
#import <stdatomic.h>
#import <sys/time.h>
#import <string.h>
#import <stdlib.h>

static const NSUInteger kMaxLines      = 800;
static const CGFloat    kOverlayWidth  = 540.0;
static const CGFloat    kOverlayHeight = 440.0;
static const CGFloat    kHeaderHeight  = 34.0;
static const CGFloat    kButtonSize    = 36.0;

typedef NS_ENUM(NSInteger, HUDFilterMode) {
    HUDFilterAll = 0,
    HUDFilterWarnErr,
    HUDFilterErrOnly,
    HUDFilterHookOnly,
    HUDFilterCount
};

@interface AnoLogEntry : NSObject
@property (nonatomic, assign) int level;
@property (nonatomic, copy)   NSString* plainText;
@property (nonatomic, copy)   NSAttributedString* attrText;
@end
@implementation AnoLogEntry @end

static NSMutableArray<AnoLogEntry*>* g_entries = nil;
static pthread_mutex_t               g_buffer_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t                      g_seq = 0;
static uint64_t                      g_count_ok = 0;
static uint64_t                      g_count_wrn = 0;
static uint64_t                      g_count_err = 0;
static uint64_t                      g_count_hok = 0;
static struct timespec               g_t0 = {0, 0};
static struct timespec               g_last_ts = {0, 0};
static BOOL                          g_dirty = NO;
static BOOL                          g_flush_scheduled = NO;
static HUDFilterMode                 g_filter = HUDFilterAll;
static BOOL                          g_auto_scroll = YES;
static _Atomic bool                  g_window_ready = false;

static UITextView*                   g_text_view = nil;
static UILabel*                      g_title_label = nil;
static UIWindow*                     g_window = nil;
static UIView*                       g_container = nil;
static UIButton*                     g_toggle_btn = nil;
static UIButton*                     g_filter_btn = nil;
static UIButton*                     g_pause_btn = nil;
static UIButton*                     g_copy_btn = nil;

@interface PassthroughWindow : UIWindow @end
@implementation PassthroughWindow
- (UIView*)hitTest:(CGPoint)point withEvent:(UIEvent*)event {
    UIView* v = [super hitTest:point withEvent:event];
    return (v == self) ? nil : v;
}
@end

static UIFont* mono_font(CGFloat size, BOOL bold) {
    if (bold) {
        return [UIFont fontWithName:@"Menlo-Bold" size:size]
               ?: [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightBold];
    }
    return [UIFont fontWithName:@"Menlo" size:size]
           ?: [UIFont monospacedSystemFontOfSize:size weight:UIFontWeightRegular];
}

static UIColor* color_for_level(int level) {
    switch (level) {
        case 'O': return [UIColor colorWithRed:0.35 green:1.00 blue:0.55 alpha:1.0]; // OK
        case 'W': return [UIColor colorWithRed:1.00 green:0.85 blue:0.30 alpha:1.0]; // WRN
        case 'E': return [UIColor colorWithRed:1.00 green:0.38 blue:0.38 alpha:1.0]; // ERR
        case 'D': return [UIColor colorWithRed:0.74 green:0.65 blue:1.00 alpha:1.0]; // DBG
        case 'H': return [UIColor colorWithRed:1.00 green:0.62 blue:0.28 alpha:1.0]; // HOK
        default:  return [UIColor colorWithRed:0.50 green:0.90 blue:1.00 alpha:1.0]; // INF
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

static BOOL entry_matches_filter(int level, HUDFilterMode mode) {
    switch (mode) {
        case HUDFilterWarnErr:  return (level == 'W' || level == 'E');
        case HUDFilterErrOnly:  return (level == 'E');
        case HUDFilterHookOnly: return (level == 'H');
        default:                return YES;
    }
}

static NSString* filter_title(HUDFilterMode mode) {
    switch (mode) {
        case HUDFilterWarnErr:  return @"W+E";
        case HUDFilterErrOnly:  return @"ERR";
        case HUDFilterHookOnly: return @"HOK";
        default:                return @"ALL";
    }
}

static void flush_ui_now(void) {
    NSMutableAttributedString* combined = [[NSMutableAttributedString alloc] init];
    uint64_t total = 0, ok = 0, wrn = 0, err = 0, hok = 0;
    NSUInteger shown = 0;

    pthread_mutex_lock(&g_buffer_lock);
    g_dirty = NO;
    g_flush_scheduled = NO;
    total = g_seq;
    ok = g_count_ok;
    wrn = g_count_wrn;
    err = g_count_err;
    hok = g_count_hok;
    HUDFilterMode mode = g_filter;

    for (AnoLogEntry* e in g_entries) {
        if (entry_matches_filter(e.level, mode)) {
            [combined appendAttributedString:e.attrText];
            shown++;
        }
    }
    pthread_mutex_unlock(&g_buffer_lock);

    if (g_title_label) {
        g_title_label.text = [NSString stringWithFormat:
                              @"AnoHook #%llu (%lu) | OK:%llu W:%llu E:%llu H:%llu",
                              (unsigned long long)total,
                              (unsigned long)shown,
                              (unsigned long long)ok,
                              (unsigned long long)wrn,
                              (unsigned long long)err,
                              (unsigned long long)hok];
    }

    if (!g_text_view) return;
    g_text_view.attributedText = combined;

    if (g_auto_scroll && combined.length > 0) {
        NSRange bottom = NSMakeRange(combined.length - 1, 1);
        [g_text_view scrollRangeToVisible:bottom];
    }
}

static void schedule_ui_flush_locked(void) {
    g_dirty = YES;
    if (g_flush_scheduled) return;
    g_flush_scheduled = YES;

    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(45 * NSEC_PER_MSEC)),
                   dispatch_get_main_queue(), ^{
        flush_ui_now();
    });
}

static void append_detailed_entry(int level,
                                  const char* file,
                                  int line,
                                  const char* func,
                                  const char* body) {
    // 1. الوقت الفعلي بالملي ثانية
    struct timeval tv;
    gettimeofday(&tv, NULL);
    struct tm tm_now;
    localtime_r(&tv.tv_sec, &tm_now);
    int ms = (int)(tv.tv_usec / 1000);

    // 2. معلومات الثريد
    uint64_t tid = 0;
    pthread_threadid_np(NULL, &tid);
    char tname[32] = {0};
    pthread_getname_np(pthread_self(), tname, sizeof(tname));

    char thread_buf[48];
    if ([NSThread isMainThread]) {
        snprintf(thread_buf, sizeof(thread_buf), "MAIN");
    } else if (tname[0] != '\0') {
        snprintf(thread_buf, sizeof(thread_buf), "T:%llx/%.10s",
                 (unsigned long long)(tid & 0xFFFF), tname);
    } else {
        snprintf(thread_buf, sizeof(thread_buf), "T:%04llx",
                 (unsigned long long)(tid & 0xFFFF));
    }

    // 3. استخراج اسم الملف فقط بدون المسار الكامل
    const char* short_file = NULL;
    if (file && file[0] != '\0') {
        const char* slash = strrchr(file, '/');
        short_file = slash ? (slash + 1) : file;
    }

    // 4. حساب الزمن المنقضي والفارق الزمني بشكل آمن للثريدات
    struct timespec now_mono;
    clock_gettime(CLOCK_MONOTONIC, &now_mono);

    pthread_mutex_lock(&g_buffer_lock);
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
    if (level == 'O') g_count_ok++;
    else if (level == 'W') g_count_wrn++;
    else if (level == 'E') g_count_err++;
    else if (level == 'H') g_count_hok++;

    NSString* metaStr = [NSString stringWithFormat:
                         @"#%04llu %02d:%02d:%02d.%03d +%6.3fs Δ%5.1fms [%s] ",
                         (unsigned long long)seq,
                         tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec, ms,
                         elapsed, delta_ms, thread_buf];

    NSString* tagStr = [NSString stringWithFormat:@"[%s] ", tag_for_level(level)];

    NSString* locStr = @"";
    if (short_file && func) {
        locStr = [NSString stringWithFormat:@"<%s:%d %s> ", short_file, line, func];
    } else if (short_file) {
        locStr = [NSString stringWithFormat:@"<%s:%d> ", short_file, line];
    }

    NSString* bodyStr = [NSString stringWithFormat:@"%s\n", body ? body : "(null)"];

    static UIFont* s_reg = nil;
    static UIFont* s_bold = nil;
    static dispatch_once_t onceFont;
    dispatch_once(&onceFont, ^{
        s_reg  = mono_font(10.5, NO);
        s_bold = mono_font(10.5, YES);
    });

    UIColor* metaColor = [UIColor colorWithWhite:0.58 alpha:1.0];
    UIColor* locColor  = [UIColor colorWithRed:0.55 green:0.75 blue:0.95 alpha:0.95];
    UIColor* lvlColor  = color_for_level(level);

    NSMutableAttributedString* rich = [[NSMutableAttributedString alloc] init];
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:metaStr attributes:@{
        NSFontAttributeName: s_reg,
        NSForegroundColorAttributeName: metaColor,
    }]];
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:tagStr attributes:@{
        NSFontAttributeName: s_bold,
        NSForegroundColorAttributeName: lvlColor,
    }]];
    if (locStr.length > 0) {
        [rich appendAttributedString:[[NSAttributedString alloc] initWithString:locStr attributes:@{
            NSFontAttributeName: s_reg,
            NSForegroundColorAttributeName: locColor,
        }]];
    }
    [rich appendAttributedString:[[NSAttributedString alloc] initWithString:bodyStr attributes:@{
        NSFontAttributeName: s_reg,
        NSForegroundColorAttributeName: lvlColor,
    }]];

    AnoLogEntry* entry = [[AnoLogEntry alloc] init];
    entry.level = level;
    entry.plainText = [NSString stringWithFormat:@"%@%@%@%@", metaStr, tagStr, locStr, bodyStr];
    entry.attrText = rich;

    if (!g_entries) g_entries = [[NSMutableArray alloc] initWithCapacity:kMaxLines + 16];
    [g_entries addObject:entry];
    while (g_entries.count > kMaxLines) {
        [g_entries removeObjectAtIndex:0];
    }

    schedule_ui_flush_locked();
    pthread_mutex_unlock(&g_buffer_lock);

    NSLog(@"[AnoHook][%s][%s] %@%s",
          tag_for_level(level), thread_buf, locStr, body ? body : "(null)");
}

static void hud_log_v(int level,
                      const char* file,
                      int line,
                      const char* func,
                      const char* fmt,
                      va_list ap) {
    char stack_buf[1024];
    va_list ap_copy;
    va_copy(ap_copy, ap);
    int needed = vsnprintf(stack_buf, sizeof(stack_buf), fmt, ap);

    if (needed >= 0 && (size_t)needed < sizeof(stack_buf)) {
        append_detailed_entry(level, file, line, func, stack_buf);
    } else {
        char* heap_buf = NULL;
        if (vasprintf(&heap_buf, fmt, ap_copy) >= 0 && heap_buf) {
            append_detailed_entry(level, file, line, func, heap_buf);
            free(heap_buf);
        } else {
            append_detailed_entry(level, file, line, func, stack_buf);
        }
    }
    va_end(ap_copy);
}

void HUDLog(int level, const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    hud_log_v(level, NULL, 0, NULL, fmt, ap);
    va_end(ap);
}

void HUDLogEx(int level,
              const char* file,
              int line,
              const char* func,
              const char* fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    hud_log_v(level, file, line, func, fmt, ap);
    va_end(ap);
}

void HUDLogHex(int level, const char* label, const void* data, size_t len) {
    if (!data || len == 0) {
        HUDLog(level, "%s: <empty len=%zu>", label ? label : "HEX", len);
        return;
    }

    const uint8_t* bytes = (const uint8_t*)data;
    NSMutableString* out = [NSMutableString stringWithFormat:@"%s (%zu bytes):\n",
                            label ? label : "HEX", len];

    for (size_t i = 0; i < len; i += 16) {
        [out appendFormat:@"  %04zx: ", i];
        for (size_t j = 0; j < 16; j++) {
            if (i + j < len) [out appendFormat:@"%02X ", bytes[i + j]];
            else             [out appendString:@"   "];
        }
        [out appendString:@"| "];
        for (size_t j = 0; j < 16 && (i + j) < len; j++) {
            uint8_t c = bytes[i + j];
            [out appendFormat:@"%c", (c >= 32 && c <= 126) ? c : '.'];
        }
        if (i + 16 < len) [out appendString:@"\n"];
    }
    append_detailed_entry(level, NULL, 0, NULL, out.UTF8String);
}

// --- واجهة التحكم والتفاعل ---

@interface AnoHookControls : NSObject
- (void)onToggle;
- (void)onClear;
- (void)onCopy;
- (void)onFilter;
- (void)onPause;
- (void)onPan:(UIPanGestureRecognizer*)pan;
@end

@implementation AnoHookControls

- (void)onToggle {
    if (!g_container || !g_toggle_btn) return;
    BOOL show = g_container.hidden;
    g_container.hidden = !show;
    [g_toggle_btn setTitle:(show ? @"×" : @"LOG") forState:UIControlStateNormal];
}

- (void)onClear {
    pthread_mutex_lock(&g_buffer_lock);
    [g_entries removeAllObjects];
    g_count_ok = g_count_wrn = g_count_err = g_count_hok = 0;
    pthread_mutex_unlock(&g_buffer_lock);
    flush_ui_now();
}

- (void)onCopy {
    NSMutableString* dump = [[NSMutableString alloc] init];
    pthread_mutex_lock(&g_buffer_lock);
    HUDFilterMode mode = g_filter;
    for (AnoLogEntry* e in g_entries) {
        if (entry_matches_filter(e.level, mode)) {
            [dump appendString:e.plainText];
        }
    }
    pthread_mutex_unlock(&g_buffer_lock);

    UIPasteboard.generalPasteboard.string = dump;
    if (g_copy_btn) {
        [g_copy_btn setTitle:@"✓" forState:UIControlStateNormal];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(900 * NSEC_PER_MSEC)),
                       dispatch_get_main_queue(), ^{
            [g_copy_btn setTitle:@"CPY" forState:UIControlStateNormal];
        });
    }
}

- (void)onFilter {
    pthread_mutex_lock(&g_buffer_lock);
    g_filter = (HUDFilterMode)((g_filter + 1) % HUDFilterCount);
    HUDFilterMode current = g_filter;
    pthread_mutex_unlock(&g_buffer_lock);

    [g_filter_btn setTitle:filter_title(current) forState:UIControlStateNormal];
    flush_ui_now();
}

- (void)onPause {
    g_auto_scroll = !g_auto_scroll;
    [g_pause_btn setTitle:(g_auto_scroll ? @"⏸" : @"▶") forState:UIControlStateNormal];
    if (g_auto_scroll) flush_ui_now();
}

- (void)onPan:(UIPanGestureRecognizer*)pan {
    if (!g_container || !g_window) return;
    CGPoint delta = [pan translationInView:g_window];
    [pan setTranslation:CGPointZero inView:g_window];

    CGRect bounds = g_window.bounds;
    CGRect frame = g_container.frame;
    frame.origin.x = MAX(4.0, MIN(bounds.size.width - frame.size.width - 4.0, frame.origin.x + delta.x));
    frame.origin.y = MAX(24.0, MIN(bounds.size.height - kHeaderHeight - 4.0, frame.origin.y + delta.y));
    g_container.frame = frame;

    if (g_toggle_btn) {
        g_toggle_btn.frame = CGRectMake(CGRectGetMaxX(frame) - kButtonSize - 4.0,
                                        frame.origin.y - 2.0,
                                        kButtonSize,
                                        kButtonSize);
    }
}
@end

static AnoHookControls* g_controls = nil;

static UIButton* make_mini_button(CGRect frame, NSString* title, SEL action) {
    UIButton* b = [UIButton buttonWithType:UIButtonTypeCustom];
    b.frame = frame;
    b.backgroundColor = [UIColor colorWithRed:0.10 green:0.16 blue:0.22 alpha:0.90];
    b.layer.cornerRadius = 5.0;
    b.layer.borderWidth = 0.8;
    b.layer.borderColor = [UIColor colorWithRed:0.30 green:0.80 blue:1.00 alpha:0.55].CGColor;
    b.titleLabel.font = [UIFont boldSystemFontOfSize:9.5];
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:[UIColor colorWithRed:0.80 green:0.95 blue:1.00 alpha:1.0]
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

static void build_overlay_window(void) {
    if (g_window) return;
    UIWindowScene* scene = active_window_scene();
    if (!scene) return;

    if (!g_controls) g_controls = [[AnoHookControls alloc] init];

    CGRect screen = scene.coordinateSpace.bounds;
    CGFloat w = MIN(kOverlayWidth, screen.size.width - 16.0);
    CGFloat h = MIN(kOverlayHeight, screen.size.height - 120.0);

    PassthroughWindow* win = [[PassthroughWindow alloc] initWithWindowScene:scene];
    win.frame = screen;
    win.windowLevel = UIWindowLevelAlert + 100;
    win.backgroundColor = [UIColor clearColor];
    win.hidden = NO;

    CGRect hudRect = CGRectMake(8.0, 56.0, w, h);
    UIView* container = [[UIView alloc] initWithFrame:hudRect];
    container.backgroundColor = [UIColor colorWithRed:0.03 green:0.03 blue:0.06 alpha:0.82];
    container.layer.cornerRadius = 9.0;
    container.layer.borderWidth = 1.0;
    container.layer.borderColor = [UIColor colorWithRed:0.30 green:0.80 blue:1.00 alpha:0.55].CGColor;
    container.layer.masksToBounds = YES;
    container.userInteractionEnabled = YES;

    // الشريط العلوي (قابل للسحب)
    UIView* header = [[UIView alloc] initWithFrame:CGRectMake(0, 0, w, kHeaderHeight)];
    header.backgroundColor = [UIColor colorWithRed:0.06 green:0.09 blue:0.14 alpha:0.92];
    UIPanGestureRecognizer* pan = [[UIPanGestureRecognizer alloc] initWithTarget:g_controls
                                                                          action:@selector(onPan:)];
    [header addGestureRecognizer:pan];
    [container addSubview:header];

    CGFloat btnW = 34.0;
    CGFloat btnH = 22.0;
    CGFloat btnY = (kHeaderHeight - btnH) / 2.0;
    CGFloat rightEdge = w - kButtonSize - 10.0;

    g_pause_btn  = make_mini_button(CGRectMake(rightEdge - btnW * 1 - 4,  btnY, btnW, btnH), @"⏸",   @selector(onPause));
    g_filter_btn = make_mini_button(CGRectMake(rightEdge - btnW * 2 - 8,  btnY, btnW, btnH), @"ALL", @selector(onFilter));
    g_copy_btn   = make_mini_button(CGRectMake(rightEdge - btnW * 3 - 12, btnY, btnW, btnH), @"CPY", @selector(onCopy));
    UIButton* clrBtn = make_mini_button(CGRectMake(rightEdge - btnW * 4 - 16, btnY, btnW, btnH), @"CLR", @selector(onClear));

    [header addSubview:g_pause_btn];
    [header addSubview:g_filter_btn];
    [header addSubview:g_copy_btn];
    [header addSubview:clrBtn];

    CGFloat titleW = MAX(60.0, CGRectGetMinX(clrBtn.frame) - 12.0);
    UILabel* title = [[UILabel alloc] initWithFrame:CGRectMake(8, 0, titleW, kHeaderHeight)];
    title.text = @"AnoHook — log";
    title.textColor = [UIColor colorWithWhite:0.90 alpha:1.0];
    title.font = [UIFont boldSystemFontOfSize:10.0];
    title.adjustsFontSizeToFitWidth = YES;
    title.minimumScaleFactor = 0.75;
    [header addSubview:title];

    UITextView* tv = [[UITextView alloc] initWithFrame:
                      CGRectMake(4, kHeaderHeight + 2, w - 8, h - kHeaderHeight - 6)];
    tv.backgroundColor = [UIColor clearColor];
    tv.editable = NO;
    tv.selectable = NO;
    tv.scrollEnabled = YES;
    tv.showsVerticalScrollIndicator = YES;
    tv.indicatorStyle = UIScrollViewIndicatorStyleWhite;
    tv.textContainerInset = UIEdgeInsetsMake(4, 4, 4, 4);
    tv.textContainer.lineFragmentPadding = 2.0;
    [container addSubview:tv];

    // زر الإظهار / الإخفاء الدائري
    UIButton* btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.frame = CGRectMake(CGRectGetMaxX(hudRect) - kButtonSize - 4.0,
                           hudRect.origin.y - 2.0,
                           kButtonSize,
                           kButtonSize);
    btn.backgroundColor = [UIColor colorWithRed:0.05 green:0.10 blue:0.16 alpha:0.92];
    btn.layer.cornerRadius = kButtonSize / 2.0;
    btn.layer.borderWidth = 1.0;
    btn.layer.borderColor = [UIColor colorWithRed:0.30 green:0.80 blue:1.00 alpha:0.85].CGColor;
    btn.titleLabel.font = [UIFont boldSystemFontOfSize:11.0];
    [btn setTitle:@"×" forState:UIControlStateNormal];
    [btn setTitleColor:[UIColor colorWithRed:0.70 green:0.95 blue:1.00 alpha:1.0]
              forState:UIControlStateNormal];
    btn.exclusiveTouch = YES;
    [btn addTarget:g_controls action:@selector(onToggle) forControlEvents:UIControlEventTouchUpInside];

    [win addSubview:container];
    [win addSubview:btn];

    g_window = win;
    g_container = container;
    g_text_view = tv;
    g_title_label = title;
    g_toggle_btn = btn;
    atomic_store(&g_window_ready, true);

    flush_ui_now();
}

void install_log_overlay(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        build_overlay_window();
    });
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        for (int i = 0; i < 60 && !atomic_load(&g_window_ready); i++) {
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
