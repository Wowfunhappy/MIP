#import <Foundation/Foundation.h>
#include <dlfcn.h>

@interface SIMBL_CLASS : NSObject
@end

@implementation SIMBL_CLASS
+ (void)install
{
    void (*cb)(const char *) = (void (*)(const char *))dlsym(RTLD_MAIN_ONLY, "repro_on_simbl_install");
    if (cb) cb(SIMBL_KIND);
}
@end
