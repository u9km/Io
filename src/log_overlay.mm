// language: Objective-C++, file: log_overlay.mm, target: iOS arm64
#import "log_overlay.h"
#import <os/log.h>
#import <pthread.h>
#import <stdarg.h>

static const NSUInteger kMaxLines = 600;
static const CGFloat    kOverlayWidth  = 520.0;    // left edge, fixed px
static const CGFloat    kOverlayHeight = 420.0;    // top portion of screen

// ============================================================
// Buffers — accessed from any thread, guarded by mutex
// ============================================================
static NSMutableAttributedString* g_buffer = nil;
static pthread_mutex_t            g_buffer_lock = PTHREAD_MUTEX_INITIALIZER;
static UITextView*                g_text_view = nil;
static UIWindow*                  g_window = nil;
static NSInteger                  g_line_count = 0;

// ============================================================
// Colors per level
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
// Append to buffer, prune old lines, refresh view
// ============================================================
static void append_line(NSString* line, int level) {
    pthread_mutex_lock(&g_buffer_lock);

    if (!g_buffer) g_buffer = [[NSMutableAttributedString alloc] init];

    NSDictionary* attrs = @{
        NSFontAttributeName: [UIFont fontWithName:@"Menlo" size:11.0]
                              ?: [UIFont monospacedSystemFontOfSize:11.0
                                                            weight:UIFontWeightRegular],
        NSForegroundColorAttributeName: color_for_level(level),
    };
    NSAttributedString* entry = [[NSAttributedString alloc] initWithString:line
                                                                 attributes:attrs];
    [g_buffer appendAttributedString:entry];
    g_line_count++;

    // Prune: drop front lines past kMaxLines
    while (g_line_count > (NSInteger)kMaxLines) {
        NSRange nl = [g_buffer.string rangeOfString:@"\n"];
        if (nl.location == NSNotFound) break;
        [g_buffer deleteCharactersInRange:NSMakeRange(0, nl.location + 1)];
        g_line_count--;
    }

    NSAttributedString* snapshot = [g_buffer copy];
    pthread_mutex_unlock(&g_buffer_lock);

    // UI update on main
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
// Feed — printf-style, prefixed with [mm:ss], also NSLogs
// ============================================================
void HUDLog(int level, const char* fmt, ...) {
    char body[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(body, sizeof(body), fmt, ap);
    va_end(ap);

    // Timestamp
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

    // Mirror to Console.app / device log
    NSLog(@"[AnoHook] %s", body);
}

// ============================================================
// View + window construction
// ============================================================
static UIWindowScene* active_window_scene(void) {
    for (UIScene* s in UIApplication.sharedApplication.connectedScenes) {
        if (![s isKindOfClass:[UIWindowScene class]]) continue;
        if (s.activationState == UISceneActivationStateForegroundActive ||
            s.activationState == UISceneActivationStateForegroundInactive)
            return (UIWindowScene*)s;
    }
    // Fallback: any scene at all (injection may run before foreground)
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

    CGRect screen = scene.coordinateSpace.bounds;

    UIWindow* w = [[UIWindow alloc] initWithWindowScene:scene];
    w.frame = screen;
    w.windowLevel = UIWindowLevelAlert + 100;
    w.backgroundColor = [UIColor clearColor];
    w.hidden = NO;

    // Container — pinned to left edge, top portion of screen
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

    // Title strip
    UILabel* title = [[UILabel alloc] initWithFrame:CGRectMake(10, 4, kOverlayWidth - 20, 18)];
    title.text = @"AnoHook — injection log";
    title.textColor = [UIColor colorWithWhite:0.85 alpha:1.0];
    title.font = [UIFont boldSystemFontOfSize:11.0];
    title.textAlignment = NSTextAlignmentLeft;
    [container addSubview:title];

    // Log view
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
    tv.userInteractionEnabled = YES;   // lets you scroll manually
    [container addSubview:tv];

    [w addSubview:container];
    [w makeKeyAndVisible];

    // The original key window must stay reachable — send touches through
    // the areas outside the HUD by making only the container interactive.
    w.userInteractionEnabled = YES;

    g_window = w;
    g_text_view = tv;

    // Flush whatever's already buffered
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
// Public — retries on main until a scene exists
// ============================================================
void install_log_overlay(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        build_overlay_window();
    });

    // Retry loop — injection can run before a UIWindowScene exists
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        for (int i = 0; i < 60 && !g_window; i++) {
            usleep(250 * 1000);
            dispatch_async(dispatch_get_main_queue(), ^{
                build_overlay_window();
            });
        }
    });
}

// ============================================================
// Constructor — arm the overlay as soon as the dylib loads
// ============================================================
__attribute__((constructor))
static void log_overlay_ctor(void) {
    install_log_overlay();
}
