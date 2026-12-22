// language: Objective-C++, file: log_overlay.mm, target: iOS arm64
#import "log_overlay.h"
#import <os/log.h>
#import <pthread.h>
#import <stdarg.h>

static const NSUInteger kMaxLines       = 600;
static const CGFloat    kOverlayWidth   = 520.0;
static const CGFloat    kOverlayHeight  = 420.0;
static const CGFloat    kButtonSize     = 44.0;

// ============================================================
// Buffers
// ============================================================
static NSMutableAttributedString* g_buffer = nil;
static pthread_mutex_t            g_buffer_lock = PTHREAD_MUTEX_INITIALIZER;
static UITextView*                g_text_view = nil;
static UIWindow*                  g_window = nil;
static UIView*                    g_container = nil;
static UIButton*                  g_button = nil;
static NSInteger                  g_line_count = 0;

// ============================================================
// Passthrough window — touches outside our subviews go to the game
// ============================================================
@interface PassthroughWindow : UIWindow
@end

@implementation PassthroughWindow
- (UIView *)hitTest:(CGPoint)point withEvent:(UIEvent *)event {
    UIView* v = [super hitTest:point withEvent:event];
    return (v == self) ? nil : v;
}
@end

// ============================================================
// Colors
// ============================================================
static UIColor* color_for_level(int level) {
    switch (level) {
        case 'O': return [UIColor colorWithRed:0.35 green:1.0 blue:0.55 alpha:1.0];
        case 'W': return [UIColor colorWithRed:1.0 green:0.85 blue:0.3 alpha:1.0];
        case 'E': return [UIColor colorWithRed:1.0 green:0.35 blue:0.35 alpha:1.0];
        case 'I':
        default:  return [UIColor colorWithRed:0.5 green:0.9 blue:1.0 alpha:1.0];
    }
}

// ============================================================
// Append
// ============================================================
static void append_line(NSString* line, int level) {
    pthread_mutex_lock(&g_buffer_lock);

    if (!g_buffer) g_buffer = [[NSMutableAttributedString alloc] init];

    UIFont* font = [UIFont fontWithName:@"Menlo" size:11.0]
                   ?: [UIFont monospacedSystemFontOfSize:11.0
                                                weight:UIFontWeightRegular];
    NSDictionary* attrs = @{
        NSFontAttributeName: font,
        NSForegroundColorAttributeName: color_for_level(level),
    };
    NSAttributedString* entry = [[NSAttributedString alloc] initWithString:line
                                                                 attributes:attrs];
    [g_buffer appendAttributedString:entry];
    g_line_count++;

    while (g_line_count > (NSInteger)kMaxLines) {
        NSRange nl = [g_buffer.string rangeOfString:@"\n"];
        if (nl.location == NSNotFound) break;
        [g_buffer deleteCharactersInRange:NSMakeRange(0, nl.location + 1)];
        g_line_count--;
    }

    NSAttributedString* snapshot = [g_buffer copy];
    pthread_mutex_unlock(&g_buffer_lock);

    dispatch_async(dispatch_get_main_queue(), ^{
        if (!g_text_view) return;
        g_text_view.attributedText = snapshot;
        if (snapshot.length > 0) {
            NSRange bottom = NSMakeRange(snapshot.length - 1, 1);
            [g_text_view scrollRangeToVisible:bottom];
        }
    });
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

    static struct timespec t0 = {0, 0};
    if (t0.tv_sec == 0) clock_gettime(CLOCK_MONOTONIC, &t0);
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    double elapsed = (now.tv_sec - t0.tv_sec) + (now.tv_nsec - t0.tv_nsec) / 1e9;

    const char* tag = (level == 'O') ? "OK " :
                      (level == 'W') ? "WRN" :
                      (level == 'E') ? "ERR" : "INF";

    NSString* line = [NSString stringWithFormat:@"%7.3fs %s %s\n",
                      elapsed, tag, body];
    append_line(line, level);

    NSLog(@"[AnoHook] %s", body);
}

// ============================================================
// Toggle
// ============================================================
static void set_log_visible(bool visible) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!g_container || !g_button) return;
        g_container.hidden = !visible;
        g_button.alpha = 1.0;
        [g_button setTitle:(visible ? @"×" : @"LOG")
                  forState:UIControlStateNormal];
    });
}

static void on_toggle_button(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!g_container) return;
        bool next = g_container.hidden;     // hidden -> show; visible -> hide
        g_container.hidden = !next;
        [g_button setTitle:(next ? @"×" : @"LOG")
                  forState:UIControlStateNormal];
    });
}

// ============================================================
// Scene helpers
// ============================================================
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

// ============================================================
// Build window + container + button
// ============================================================
static void build_overlay_window(void) {
    if (g_window) return;

    UIWindowScene* scene = active_window_scene();
    if (!scene) return;

    CGRect screen = scene.coordinateSpace.bounds;

    PassthroughWindow* w = [[PassthroughWindow alloc] initWithWindowScene:scene];
    w.frame = screen;
    w.windowLevel = UIWindowLevelAlert + 100;
    w.backgroundColor = [UIColor clearColor];
    w.rootViewController = nil;
    w.hidden = NO;                 // do NOT makeKeyAndVisible — game keeps key

    // ── Log container ─────────────────────────────────────────────
    CGRect hudRect = CGRectMake(8.0, 60.0, kOverlayWidth, kOverlayHeight);
    UIView* container = [[UIView alloc] initWithFrame:hudRect];
    container.backgroundColor = [UIColor colorWithRed:0.02 green:0.02 blue:0.04
                                                 alpha:0.72];
    container.layer.cornerRadius = 8.0;
    container.layer.borderWidth = 1.0;
    container.layer.borderColor = [UIColor colorWithRed:0.3 green:0.8 blue:1.0
                                                    alpha:0.55].CGColor;
    container.layer.masksToBounds = YES;
    container.userInteractionEnabled = YES;
    container.autoresizingMask = UIViewAutoresizingFlexibleRightMargin |
                                 UIViewAutoresizingFlexibleBottomMargin;

    UILabel* title = [[UILabel alloc] initWithFrame:
                      CGRectMake(10, 4, kOverlayWidth - 60, 18)];
    title.text = @"AnoHook — injection log";
    title.textColor = [UIColor colorWithWhite:0.85 alpha:1.0];
    title.font = [UIFont boldSystemFontOfSize:11.0];
    title.textAlignment = NSTextAlignmentLeft;
    [container addSubview:title];

    UITextView* tv = [[UITextView alloc] initWithFrame:
                      CGRectMake(6, 24, kOverlayWidth - 12, kOverlayHeight - 30)];
    tv.backgroundColor = [UIColor clearColor];
    tv.textColor = [UIColor whiteColor];
    tv.editable = NO;
    tv.selectable = NO;
    tv.scrollEnabled = YES;
    tv.showsVerticalScrollIndicator = YES;
    tv.textContainerInset = UIEdgeInsetsMake(4, 4, 4, 4);
    tv.autoresizingMask = UIViewAutoresizingFlexibleWidth |
                          UIViewAutoresizingFlexibleHeight;
    tv.userInteractionEnabled = YES;
    [container addSubview:tv];

    // ── Toggle button — sibling of container, stays visible when log hidden ──
    CGFloat bx = 8.0 + kOverlayWidth - kButtonSize - 6.0;  // top-right of HUD
    CGFloat by = 60.0 + 6.0;
    UIButton* btn = [UIButton buttonWithType:UIButtonTypeCustom];
    btn.frame = CGRectMake(bx, by, kButtonSize, kButtonSize);
    btn.backgroundColor = [UIColor colorWithRed:0.05 green:0.1 blue:0.15 alpha:0.85];
    btn.layer.cornerRadius = kButtonSize / 2.0;
    btn.layer.borderWidth = 1.0;
    btn.layer.borderColor = [UIColor colorWithRed:0.3 green:0.8 blue:1.0
                                            alpha:0.85].CGColor;
    btn.layer.masksToBounds = YES;
    btn.titleLabel.font = [UIFont boldSystemFontOfSize:11.0];
    [btn setTitle:@"×" forState:UIControlStateNormal];
    [btn setTitleColor:[UIColor colorWithRed:0.7 green:0.95 blue:1.0 alpha:1.0]
               forState:UIControlStateNormal];
    btn.userInteractionEnabled = YES;
    btn.exclusiveTouch = YES;
    [btn addTarget:nil
              action:@selector(__anohook_toggle)
    forControlEvents:UIControlEventTouchUpInside];

    [w addSubview:container];
    [w addSubview:btn];

    g_window    = w;
    g_container = container;
    g_text_view = tv;
    g_button    = btn;

    // Flush buffered lines
    pthread_mutex_lock(&g_buffer_lock);
    NSAttributedString* seed = [g_buffer copy];
    pthread_mutex_unlock(&g_buffer_lock);
    if (seed) {
        dispatch_async(dispatch_get_main_queue(), ^{
            tv.attributedText = seed;
        });
    }
}

// ============================================================
// Button target — selector shim so we don't need an ObjC class
// ============================================================
@interface AnoHookButtonTarget : NSObject
- (void)__anohook_toggle;
@end
@implementation AnoHookButtonTarget
- (void)__anohook_toggle { on_toggle_button(); }
@end

static AnoHookButtonTarget* g_btn_target = nil;

static void attach_button_target(void) {
    if (!g_button || g_btn_target) return;
    g_btn_target = [[AnoHookButtonTarget alloc] init];
    [g_button removeTarget:nil action:NULL forControlEvents:UIControlEventAllEvents];
    [g_button addTarget:g_btn_target
                 action:@selector(__anohook_toggle)
       forControlEvents:UIControlEventTouchUpInside];
}

// ============================================================
// Public — retries until a scene exists
// ============================================================
void install_log_overlay(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        build_overlay_window();
        attach_button_target();
    });

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        for (int i = 0; i < 60 && !g_window; i++) {
            usleep(250 * 1000);
            dispatch_async(dispatch_get_main_queue(), ^{
                build_overlay_window();
                attach_button_target();
            });
        }
    });
}

__attribute__((constructor))
static void log_overlay_ctor(void) {
    install_log_overlay();
}
