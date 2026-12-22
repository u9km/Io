// main.mm — dylib entry, runs early via both +load and constructor
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import "ano_hook.h"

// +load runs before constructors; catches SDK if SDK dylib loads after
@interface _AHLoader : NSObject @end
@implementation _AHLoader
+ (void)load {
    install_anosdk_hooks();
}
@end

// Constructor as backup — runs before main()
__attribute__((constructor(101)))
static void mod_ctor(void) {
    @autoreleasepool {
        // +load may have run already; install_anosdk_hooks is idempotent
        install_anosdk_hooks();
    }
}
