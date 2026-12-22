// log_overlay.mm — modern HUD: status bar + filter + categories + thread ID
#import "log_overlay.h"
#import <os/log.h>
#import <pthread.h>
#import <mach/mach.h>
#import <stdarg.h>
#import <time.h>

static const NSUInteger kMaxLines   = 600;
static const CGFloat    kOverlayW   = 540.0;
static const CGFloat    kOverlayH   = 460.0;
static const CGFloat    kHeaderH    = 34.0;
static const CGFloat    kButtonSize = 40.0;

// ============================================================
// State
// ============================================================
static NSMutableAttributedString* g_buffer = nil;
static pthread_mutex_t            g_lock = PTHREAD_MUTEX_INITIALIZER;
static UITextView*                g_text_view = nil;
static UIWindow*                  g_window = nil;
static UIView*                    g_container = nil;
static UILabel*                   g_status = nil;
static UIButton*                  g_filter_btn = nil;
static UIButton*                  g_hide_btn = nil;
static NSInteger                  g_line_count = 0;

static int      g_filter = 0;          // 0=ALL, 1=ACT, 2=ERR
static uint32_t g_stat_hits = 0;
static uint32_t g_stat_images = 0;
static uint32_t g_stat_patches = 0;
static uint32_t g_stat_alerts = 0;
static uint64_t g_stat_start_ms = 0;

// ============================================================
// Helpers
// ============================================================
static uint64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static UIColor* color_for_level(int lvl) {
    switch (lvl) {
        case 'O': return [UIColor colorWithRed:0.35 green:1.00 blue:0.55 alpha:1.0];
        case 'W': return [UIColor colorWithRed:1.00 green:0.85 blue:0.30 alpha:1.0];
        case 'E': return [UIColor colorWithRed:1.00 green:0.35 blue:0.35 alpha:1.0];
        case 'H': return [UIColor colorWithRed:0.95 green:0.45 blue:1.00 alpha:1.0];
        case 'P': return [UIColor colorWithRed:0.55 green:1.00 blue:0.40 alpha:1.0];
        case 'D': return [UIColor colorWithRed:1.00 green:0.75 blue:0.25 alpha:1.0];
        case 'A': return [UIColor colorWithRed:1.00 green:0.20 blue:0.20 alpha:1.0];
        case 'I':
        default:  return [UIColor colorWithRed:0.55 green:0.85 blue:1.00 alpha:1.0];
    }
}

static const char* tag_for_level(int lvl) {
    switch (lvl) {
        case 'O': return "OK  ";
        case 'W': return "WARN";
        case 'E': return "ERR ";
        case 'H': return "HIT ";
        case 'P': return "PTCH";
        case 'D': return "DYL ";
        case 'A': return "ALRT";
        default:  return "INFO";
    }
}

static bool passes_filter(int lvl) {
    if (g_filter == 0) return true;
    if (g_filter == 1) return lvl != 'I';               // ACT: anything notable
    if (g_filter == 2) return lvl == 'E' || lvl == 'A'; // ERR: alerts only
    return true;
}

// ============================================================
// Filtered rebuild (called on filter change)
// ============================================================
static NSAttributedString* build_filtered_view(void) {
    NSMutableAttributedString* out = [[NSMutableAttributedString alloc] init];
    if (!g_buffer) return out;

    NSString* s = g_buffer.string;
    NSUInteger n = s.length;
    NSUInteger start = 0;
    UIFont* font = [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightRegular];

    while (start < n) {
        NSRange nl = [s rangeOfString:@"\n" options:0 range:NSMakeRange(start, n - start)];
        NSUInteger end = (nl.location == NSNotFound) ? n : nl.location + 1;
        NSRange lineRange = NSMakeRange(start, end - start);
        NSAttributedString* line = [g_buffer attributedSubstringFromRange:lineRange];

        // Determine level from tag inside the line (quick look)
        int detected = 'I';
        if (line.length > 24) {
            NSString* tag = [[line.string substringWithRange:NSMakeRange(18, 4)] copy];
            if ([tag isEqualToString:@"HIT "]) detected = 'H';
            else if ([tag isEqualToString:@"PTCH"]) detected = 'P';
            else if ([tag isEqualToString:@"DYL "]) detected = 'D';
            else if ([tag isEqualToString:@"ALRT"]) detected = 'A';
            else if ([tag isEqualToString:@"ERR "]) detected = 'E';
            else if ([tag isEqualToString:@"WARN"]) detected = 'W';
            else if ([tag isEqualToString:@"OK  "]) detected = 'O';
        }
        if (passes_filter(detected)) [out appendAttributedString:line];

        start = end;
    }

    [out addAttribute:NSFontAttributeName value:font range:NSMakeRange(0, out.length)];
    return out;
}

// ============================================================
// Status bar update
// ============================================================
static void update_status(void) {
    if (!g_status) return;
    if (!g_stat_start_ms) g_stat_start_ms = now_ms();
    uint64_t up = (now_ms() - g_stat_start_ms) / 1000ULL;
    uint32_t mm = (uint32_t)(up / 60);
    uint32_t ss = (uint32_t)(up % 60);

    NSString* txt = [NSString stringWithFormat:
        @"%02u:%02u  HIT %u  IMG %u  PTCH %u  ALRT %u",
        mm, ss, g_stat_hits, g_stat_images, g_stat_patches, g_stat_alerts];
    g_status.text = txt;

    // Color shift if alerts present
    if (g_stat_alerts > 0)
        g_status.textColor = [UIColor colorWithRed:1.0 green:0.4 blue:0.4 alpha:1.0];
    else
        g_status.textColor = [UIColor colorWithRed:0.55 green:0.85 blue:1.0 alpha:1.0];
}

void HUDSetStats(uint32_t hits, uint32_t images, uint32_t patches, uint32_t alerts) {
    g_stat_hits = hits;
    g_stat_images = images;
    g_stat_patches = patches;
    g_stat_alerts = alerts;
    dispatch_async(dispatch_get_main_queue(), ^{ update_status(); });
}

// ============================================================
// HUDLog
// ============================================================
void HUDLog(int level, const char* fmt, ...) {
    char body[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);

    if (!g_stat_start_ms) g_stat_start_ms = now_ms();
    uint64_t now = now_ms();
    double elapsed = (double)(now - g_stat_start_ms) / 1000.0;
    uint32_t tid = (uint32_t)pthread_mach_thread_np(pthread_self()) & 0xFFFF;

    const char* tag = tag_for_level(level);

    // Update stats by category
    switch (level) {
        case 'H': g_stat_hits++;    break;
        case 'P': g_stat_patches++; break;
        case 'D': g_stat_images++;  break;
        case 'A': g_stat_alerts++;  break;
    }

    NSString* line = [NSString stringWithFormat:@"%6.2f T%04x %s %s\n",
                      elapsed, tid, tag, body];

    NSDictionary* attrs = @{
        NSFontAttributeName: [UIFont monospacedSystemFontOfSize:10.0 weight:UIFontWeightRegular],
        NSForegroundColorAttributeName: color_for_level(level),
    };
    NSAttributedString* entry = [[NSAttributedString alloc] initWithString:line
                                                                 attributes:attrs];

    pthread_mutex_lock(&g_lock);
    if (!g_buffer) g_buffer = [[NSMutableAttributedString alloc] init];
    [g_buffer appendAttributedString:entry];
    g_line_count++;

    while (g_line_count > (NSInteger)kMaxLines) {
        NSRange nl = [g_buffer.string rangeOfString:@"\n"];
        if (nl.location == NSNotFound) break;
        [g_buffer deleteCharactersInRange:NSMakeRange(0, nl.location + 1)];
        g_line_count--;
    }

    bool show = passes_filter(level);
    pthread_mutex_unlock(&g_lock);

    if (show) {
        dispatch_async(dispatch_get_main_queue(), ^{
            if (!g_text_view) return;
            [g_text_view.textStorage appendAttributedString:entry];

            // Keep text view bounded
            NSUInteger len = g_text_view.textStorage.length;
            if (len > 40000) {
                NSRange cut = NSMakeRange(0, 20000);
                NSRange nl = [g_text_view.textStorage.string rangeOfString:@"\n"
                                                                    options:0
                                                                      range:NSMakeRange(19900, 200)];
                if (nl.location != NSNotFound) cut.length = nl.location + 1;
                [g_text_view.textStorage deleteCharactersInRange:cut];
            }
            // Auto-scroll
            NSUInteger end = g_text_view.textStorage.length;
            if (end > 0)
                [g_text_view scrollRangeToVisible:NSMakeRange(end - 1, 1)];
        });
    }

    dispatch_async(dispatch_get_main_queue(), ^{ update_status(); });

    NSLog(@"[AnoHook] %s", body);
}

// ============================================================
// Passthrough window
// ============================================================
@interface PassthroughWindow : UIWindow @end
@implementation PassthroughWindow
- (UIView*)hitTest:(CGPoint)p withEvent:(UIEvent*)e {
    UIView* v = [super hitTest:p withEvent:e];
    return (v == self) ? nil : v;
}
@end

// ============================================================
// Scene helper
// ============================================================
static UIWindowScene* active_scene(void) {
    for (UIScene* s in UIApplication.sharedApplication.connectedScenes) {
        if (![s isKindOfClass:[UIWindowScene class]]) continue;
        if (s.activationState == UISceneActivationStateForegroundActive ||
            s.activationState == UISceneActivationStateForegroundInactive)
            return (UIWindowScene*)s;
    }
    for (UIScene* s in UIApplication.sharedApplication.connectedScenes)
        if ([s isKindOfClass:[UIWindowScene class]]) return (UIWindowScene*)s;
    return nil;
}

// ============================================================
// Actions
// ============================================================
@interface AnoHookUIActions : NSObject
- (void)on_hide;
- (void)on_filter;
@end
@implementation AnoHookUIActions
- (void)on_hide {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!g_container || !g_hide_btn) return;
        bool vis = !g_container.hidden;
        g_container.hidden = vis;
        [g_hide_btn setTitle:(vis ? @"LOG" : @"×") forState:UIControlStateNormal];
    });
}
- (void)on_filter {
    dispatch_async(dispatch_get_main_queue(), ^{
        g_filter = (g_filter + 1) % 3;
        const char* names[3] = {"ALL", "ACT", "ERR"};
        [g_filter_btn setTitle:[NSString stringWithUTF8String:names[g_filter]]
                      forState:UIControlStateNormal];

        pthread_mutex_lock(&g_lock);
        NSAttributedString* view = build_filtered_view();
        pthread_mutex_unlock(&g_lock);

        if (g_text_view) {
            g_text_view.attributedText = view;
            NSUInteger end = g_text_view.textStorage.length;
            if (end > 0)
                [g_text_view scrollRangeToVisible:NSMakeRange(end - 1, 1)];
        }
    });
}
@end

static AnoHookUIActions* g_actions = nil;

// ============================================================
// Build UI
// ============================================================
static void build_overlay(void) {
    if (g_window) return;
    UIWindowScene* sc = active_scene();
    if (!sc) return;

    CGRect screen = sc.coordinateSpace.bounds;

    PassthroughWindow* w = [[PassthroughWindow alloc] initWithWindowScene:sc];
    w.frame = screen;
    w.windowLevel = UIWindowLevelAlert + 100;
    w.backgroundColor = [UIColor clearColor];
    w.hidden = NO;

    CGRect cont = CGRectMake(8.0, 60.0, kOverlayW, kOverlayH);
    UIView* c = [[UIView alloc] initWithFrame:cont];
    c.backgroundColor = [UIColor colorWithRed:0.02 green:0.02 blue:0.05 alpha:0.78];
    c.layer.cornerRadius = 10.0;
    c.layer.borderWidth = 1.0;
    c.layer.borderColor = [UIColor colorWithRed:0.3 green:0.8 blue:1.0 alpha:0.55].CGColor;
    c.layer.masksToBounds = YES;
    c.userInteractionEnabled = YES;

    // Status bar (top-left)
    UILabel* st = [[UILabel alloc] initWithFrame:CGRectMake(12, 6, kOverlayW - 140, 22)];
    st.text = @"00:00  HIT 0  IMG 0  PTCH 0  ALRT 0";
    st.font = [UIFont monospacedSystemFontOfSize:11.0 weight:UIFontWeightMedium];
    st.textColor = [UIColor colorWithRed:0.55 green:0.85 blue:1.0 alpha:1.0];
    st.textAlignment = NSTextAlignmentLeft;
    [c addSubview:st];
    g_status = st;

    // Filter button (top-right next to status)
    UIButton* fb = [UIButton buttonWithType:UIButtonTypeCustom];
    fb.frame = CGRectMake(kOverlayW - 118, 5, 56, 26);
    fb.backgroundColor = [UIColor colorWithRed:0.15 green:0.25 blue:0.35 alpha:0.9];
    fb.layer.cornerRadius = 6.0;
    fb.layer.borderWidth = 1.0;
    fb.layer.borderColor = [UIColor colorWithRed:0.4 green:0.85 blue:1.0 alpha:0.85].CGColor;
    [fb setTitle:@"ALL" forState:UIControlStateNormal];
    fb.titleLabel.font = [UIFont boldSystemFontOfSize:10.0];
    [fb setTitleColor:[UIColor colorWithRed:0.7 green:0.95 blue:1.0 alpha:1.0]
              forState:UIControlStateNormal];
    fb.exclusiveTouch = YES;
    [c addSubview:fb];
    g_filter_btn = fb;

    // Separator
    UIView* sep = [[UIView alloc] initWithFrame:CGRectMake(0, kHeaderH, kOverlayW, 1)];
    sep.backgroundColor = [UIColor colorWithRed:0.3 green:0.7 blue:1.0 alpha:0.25];
    [c addSubview:sep];

    // Log view
    CGRect tvRect = CGRectMake(4, kHeaderH + 4, kOverlayW - 8, kOverlayH - kHeaderH - 12);
    UITextView* tv = [[UITextView alloc] initWithFrame:tvRect];
    tv.backgroundColor = [UIColor clearColor];
    tv.textColor = [UIColor whiteColor];
    tv.editable = NO;
    tv.selectable = YES;
    tv.scrollEnabled = YES;
    tv.showsVerticalScrollIndicator = YES;
    tv.textContainerInset = UIEdgeInsetsMake(4, 4, 4, 4);
    tv.userInteractionEnabled = YES;
    [c addSubview:tv];
    g_text_view = tv;

    // Hide button (floating, top-right of screen area)
    CGRect btnRect = CGRectMake(cont.origin.x + kOverlayW - kButtonSize - 6,
                                 cont.origin.y - kButtonSize - 6,
                                 kButtonSize, kButtonSize);
    UIButton* hb = [UIButton buttonWithType:UIButtonTypeCustom];
    hb.frame = btnRect;
    hb.backgroundColor = [UIColor colorWithRed:0.05 green:0.10 blue:0.15 alpha:0.9];
    hb.layer.cornerRadius = kButtonSize / 2.0;
    hb.layer.borderWidth = 1.0;
    hb.layer.borderColor = [UIColor colorWithRed:0.3 green:0.8 blue:1.0 alpha:0.85].CGColor;
    [hb setTitle:@"×" forState:UIControlStateNormal];
    hb.titleLabel.font = [UIFont boldSystemFontOfSize:11.0];
    [hb setTitleColor:[UIColor colorWithRed:0.7 green:0.95 blue:1.0 alpha:1.0]
              forState:UIControlStateNormal];
    hb.exclusiveTouch = YES;
    [w addSubview:hb];
    g_hide_btn = hb;

    [w addSubview:c];

    g_window = w;
    g_container = c;

    // Actions
    if (!g_actions) g_actions = [[AnoHookUIActions alloc] init];
    [hb addTarget:g_actions action:@selector(on_hide) forControlEvents:UIControlEventTouchUpInside];
    [fb addTarget:g_actions action:@selector(on_filter) forControlEvents:UIControlEventTouchUpInside];

    // Seed with buffered lines
    pthread_mutex_lock(&g_lock);
    NSAttributedString* seed = build_filtered_view();
    pthread_mutex_unlock(&g_lock);
    if (seed.length > 0) {
        dispatch_async(dispatch_get_main_queue(), ^{
            tv.attributedText = seed;
            [tv scrollRangeToVisible:NSMakeRange(seed.length - 1, 1)];
        });
    }
}

// ============================================================
// Public entry
// ============================================================
void install_log_overlay(void) {
    dispatch_async(dispatch_get_main_queue(), ^{ build_overlay(); });
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        for (int i = 0; i < 80 && !g_window; i++) {
            usleep(250 * 1000);
            dispatch_async(dispatch_get_main_queue(), ^{ build_overlay(); });
        }
    });
}

__attribute__((constructor))
static void log_overlay_ctor(void) { install_log_overlay(); }
