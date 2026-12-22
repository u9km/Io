// main.mm — dylib entry, deferred to after dyld finishes loading
// Removed +load: it runs during dyld image loading, before dependent images
// finish — dispatching dobby/Mach-O ops at that point races with dyld and
// triggers an immediate SIGSEGV/SIGBUS.
// Constructor + 1.5s delay gives dyld and early app init time to settle.

#import <Foundation/Foundation.h>
#import "ano_hook.h"
#include <dispatch/dispatch.h>

__attribute__((constructor))
static void mod_ctor(void) {
    @autoreleasepool {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1500 * NSEC_PER_MSEC),
                       dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                install_anosdk_hooks();
            }
        });
    }
}
