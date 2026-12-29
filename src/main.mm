// main.mm — Early-install entry for AnoHook.dylib
// Strategy:
//   1. +load runs FIRST (before constructors and main) — earliest possible slot.
//   2. constructor(101) is a second chance if +load is skipped (rare).
//   3. install_anosdk_hooks() is called directly (no dispatch_async) so the
//      hook installation starts before the app's main() and before any
//      anti-cheat timer (observed scan at ~3s).
//   4. The install itself is synchronous but fast (GOT patching only —
//      no __TEXT writes). If it needs more time, it runs in its own thread
//      but is triggered immediately.

#import <Foundation/Foundation.h>
#import "ano_hook.h"
#include <dispatch/dispatch.h>

// ---------------------------------------------------------------------------
// +load — runs during image loading, BEFORE C/C++ constructors and main().
// This is the earliest point where our dylib code can execute.
// ---------------------------------------------------------------------------
@interface _AnoHookLoader : NSObject @end
@implementation _AnoHookLoader
+ (void)load {
    // Do NOT call install_anosdk_hooks() directly here — the ObjC runtime
    // and dyld are still in a fragile state. Instead, enqueue the install
    // on a high-priority queue so it starts as soon as the main thread
    // reaches a safe point (first runloop turn).
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INTERACTIVE, 0), ^{
        if (!anosdk_hooks_active()) {
            install_anosdk_hooks();
        }
    });
}
@end

// ---------------------------------------------------------------------------
// constructor(101) — fallback if +load did not fire (e.g. category stripping).
// Priority 101 is the lowest valid constructor priority (runs early).
// ---------------------------------------------------------------------------
__attribute__((constructor(101)))
static void ano_ctor(void) {
    @autoreleasepool {
        // If +load already scheduled the install, this is a no-op
        // (install_anosdk_hooks uses an atomic CAS guard).
        if (!anosdk_hooks_active()) {
            install_anosdk_hooks();
        }
    }
}
