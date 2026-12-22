// main.mm — dylib entry, deferred retry after dyld finishes loading
// ano_hook.mm's constructor fires at 0s (dylib load). This 1.5s delayed
// pass is a retry only — skipped if the 0s attempt already reached
// INSTALL_COMPLETE (anosdk_hooks_active() == true).
// For PARTIAL/FAILED, this retries once more after anogs has had time to
// load — installation is idempotent (add_slot dedupes, patches already
// applied are skipped), so the retry is safe.

#import <Foundation/Foundation.h>
#import "ano_hook.h"
#include <dispatch/dispatch.h>

__attribute__((constructor))
static void mod_ctor(void) {
    @autoreleasepool {
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 1500 * NSEC_PER_MSEC),
                       dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
            @autoreleasepool {
                if (!anosdk_hooks_active()) {
                    install_anosdk_hooks();
                }
            }
        });
    }
}
