/* Verifies SIMBL plugin compatibility (simbl_compat.m) under both:
   - running-deferred: already-running app (isRunning == YES) injected while
     holding a non-recursive lock on the main thread; both MIPLoadEarly and
     standard SIMBL plugins must run +install on the main thread after the
     lock unwinds.
   - early-launch: injected before -[NSApplication init] (isRunning == NO);
     MIPLoadEarly runs +install at -[NSApplication init], and the standard
     plugin runs +install when NSApplicationDidFinishLaunchingNotification
     is posted. */

#import <Foundation/Foundation.h>
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

__attribute__((visibility("default"))) id NSApp = nil;
static BOOL g_app_is_running = NO;

@interface NSApplication : NSObject
- (BOOL)isRunning;
@end

@implementation NSApplication
- (instancetype)init
{
    self = [super init];
    if (self) NSApp = self;
    return self;
}
- (BOOL)isRunning
{
    return g_app_is_running;
}
@end

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_early_installed = 0;
static volatile int g_late_installed = 0;
static volatile int g_all_on_main = 1;
static const char *g_loader_path = NULL;
static const char *g_mode = NULL;

__attribute__((visibility("default")))
void repro_on_simbl_install(const char *which)
{
    if (!pthread_main_np()) g_all_on_main = 0;
    pthread_mutex_lock(&g_lock);
    pthread_mutex_unlock(&g_lock);
    if (strcmp(which, "early") == 0) g_early_installed = 1;
    else if (strcmp(which, "late") == 0) g_late_installed = 1;
    if (g_early_installed && g_late_installed) {
        CFRunLoopStop(CFRunLoopGetMain());
    }
}

static void *watchdog_thread(void *arg)
{
    (void)arg;
    sleep(3);
    fprintf(stderr, "FAIL [simbl-%s]: timed out (early=%d late=%d)\n",
            g_mode, g_early_installed, g_late_installed);
    _exit(1);
}

static void timer_dlopen_locked(CFRunLoopTimerRef t, void *info)
{
    (void)t; (void)info;
    pthread_mutex_lock(&g_lock);
    void *h = dlopen(g_loader_path, RTLD_NOW);
    pthread_mutex_unlock(&g_lock);
    if (!h) {
        fprintf(stderr, "FAIL [simbl-%s]: dlopen failed: %s\n", g_mode, dlerror());
        _exit(1);
    }
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <loader.dylib> <running-deferred|early-launch>\n", argv[0]);
        return 2;
    }
    g_loader_path = argv[1];
    g_mode = argv[2];

    pthread_t wd;
    pthread_create(&wd, NULL, watchdog_thread, NULL);
    pthread_detach(wd);

    @autoreleasepool {
        if (strcmp(g_mode, "running-deferred") == 0) {
            g_app_is_running = YES;
            (void)[[NSApplication alloc] init];
            CFRunLoopTimerRef t = CFRunLoopTimerCreate(
                NULL, CFAbsoluteTimeGetCurrent() + 0.02, 0, 0, 0, timer_dlopen_locked, NULL);
            CFRunLoopAddTimer(CFRunLoopGetMain(), t, kCFRunLoopCommonModes);
            CFRunLoopRun();
        } else if (strcmp(g_mode, "early-launch") == 0) {
            g_app_is_running = NO;
            void *h = dlopen(g_loader_path, RTLD_NOW);
            if (!h) {
                fprintf(stderr, "FAIL [simbl-%s]: dlopen failed: %s\n", g_mode, dlerror());
                return 1;
            }
            if (g_early_installed || g_late_installed) {
                fprintf(stderr, "FAIL [simbl-%s]: installed before -[NSApplication init]\n", g_mode);
                return 1;
            }
            (void)[[NSApplication alloc] init];
            if (!g_early_installed || g_late_installed) {
                fprintf(stderr, "FAIL [simbl-%s]: expected early=1 late=0 at init, got early=%d late=%d\n",
                        g_mode, g_early_installed, g_late_installed);
                return 1;
            }
            [[NSNotificationCenter defaultCenter]
                postNotificationName:@"NSApplicationDidFinishLaunchingNotification"
                              object:NSApp];
        } else {
            return 2;
        }
    }

    if (!g_early_installed || !g_late_installed || !g_all_on_main) {
        fprintf(stderr, "FAIL [simbl-%s]: early=%d late=%d on_main=%d\n",
                g_mode, g_early_installed, g_late_installed, g_all_on_main);
        return 1;
    }

    printf("PASS [simbl-%s]\n", g_mode);
    return 0;
}
