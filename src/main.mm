// main.mm — 5s delay; install_anosdk_hooks runs once via this path
#import <Foundation/Foundation.h>
#import "ano_hook.h"
#include <dispatch/dispatch.h>

__attribute__((constructor))
static void mod_ctor(void) {
    @autoreleasepool {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 5 * NSEC_PER_SEC),
                       dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                if (!anosdk_hooks_active()) {
                    install_anosdk_hooks();
                }
            }
        });
    }
}
