#import <Foundation/Foundation.h>
#include <dlfcn.h>

@interface MIPReproBundle : NSObject
@end

@implementation MIPReproBundle

+ (void)load
{
    void (*callback)(void) = (void (*)(void))dlsym(RTLD_MAIN_ONLY, "repro_on_bundle_load");
    if (callback) {
        callback();
    }
}

@end
