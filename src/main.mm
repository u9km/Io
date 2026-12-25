// main.mm — 0s: install must run before anti-cheat's 3s scan
#import <Foundation/Foundation.h>
#import "ano_hook.h"
#include <dispatch/dispatch.h>

__attribute__((constructor))
static void mod_ctor(void) {
    @autoreleasepool {
        // Install immediately — 3s window before AC scan (verified: crash at 3.25s)
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                if (!anosdk_hooks_active()) {
                    install_anosdk_hooks();
                }
            }
        });
    }
}
