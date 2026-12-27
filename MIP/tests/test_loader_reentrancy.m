#import <Foundation/Foundation.h>
#include <CoreFoundation/CoreFoundation.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* Stand-in for AppKit's NSApplication / NSApp so the test exercises
   loader.m's NSApplication-init deferral path without checking in with
   launchservicesd or needing a GUI WindowServer session. */
__attribute__((visibility("default"))) id NSApp = nil;

@interface NSApplication : NSObject
@end

@implementation NSApplication
- (instancetype)init
{
    self = [super init];
    if (self) {
        NSApp = self;
    }
    return self;
}
- (BOOL)isRunning
{
    return YES;
}
@end

static pthread_mutex_t g_repro_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_bundle_loaded = 0;
static volatile int g_bundle_loaded_on_main = 0;
static volatile int g_lock_held = 0;
static const char *g_loader_path = NULL;
static const char *g_mode = NULL;

__attribute__((visibility("default")))
void repro_on_bundle_load(void)
{
    g_bundle_loaded_on_main = (pthread_main_np() != 0);
    /* Re-acquire the same non-recursive mutex held by the main thread during
       injection (mirrors SnowLeopardScrollBars -> CGImageCreate -> _CSCheckFix
       re-entering _CSCheckFixWithInfo's non-recursive mutex in DictationIM). */
    pthread_mutex_lock(&g_repro_lock);
    pthread_mutex_unlock(&g_repro_lock);
    g_bundle_loaded = 1;
    CFRunLoopStop(CFRunLoopGetMain());
}

static void *watchdog_thread(void *arg)
{
    (void)arg;
    sleep(2);
    fprintf(stderr, "FAIL [%s]: timed out (deadlocked=%d, bundle_loaded=%d)\n",
            g_mode, g_lock_held, g_bundle_loaded);
    _exit(1);
}

static void timer_dlopen_locked(CFRunLoopTimerRef timer, void *info)
{
    (void)timer;
    (void)info;
    pthread_mutex_lock(&g_repro_lock);
    g_lock_held = 1;
    void *h = dlopen(g_loader_path, RTLD_NOW);
    g_lock_held = 0;
    pthread_mutex_unlock(&g_repro_lock);
    if (!h) {
        fprintf(stderr, "FAIL [%s]: dlopen failed: %s\n", g_mode, dlerror());
        _exit(1);
    }
}

static void timer_dlopen_idle(CFRunLoopTimerRef timer, void *info)
{
    (void)timer;
    (void)info;
    void *h = dlopen(g_loader_path, RTLD_NOW);
    if (!h) {
        fprintf(stderr, "FAIL [%s]: dlopen failed: %s\n", g_mode, dlerror());
        _exit(1);
    }
}

static void *bg_dlopen_thread(void *arg)
{
    (void)arg;
    usleep(50000);
    void *h = dlopen(g_loader_path, RTLD_NOW);
    if (!h) {
        fprintf(stderr, "FAIL [%s]: bg dlopen failed: %s\n", g_mode, dlerror());
        _exit(1);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <loader.dylib> <locked-main|idle-main|before-nsapp|bg-thread>\n", argv[0]);
        return 2;
    }
    g_loader_path = argv[1];
    g_mode = argv[2];

    pthread_t wd;
    pthread_create(&wd, NULL, watchdog_thread, NULL);
    pthread_detach(wd);

    @autoreleasepool {
        if (strcmp(g_mode, "locked-main") == 0) {
            (void)[[NSApplication alloc] init];
            CFRunLoopTimerRef t = CFRunLoopTimerCreate(
                NULL, CFAbsoluteTimeGetCurrent() + 0.02, 0, 0, 0, timer_dlopen_locked, NULL);
            CFRunLoopAddTimer(CFRunLoopGetMain(), t, kCFRunLoopCommonModes);
            CFRunLoopRun();
        } else if (strcmp(g_mode, "idle-main") == 0) {
            (void)[[NSApplication alloc] init];
            CFRunLoopTimerRef t = CFRunLoopTimerCreate(
                NULL, CFAbsoluteTimeGetCurrent() + 0.02, 0, 0, 0, timer_dlopen_idle, NULL);
            CFRunLoopAddTimer(CFRunLoopGetMain(), t, kCFRunLoopCommonModes);
            CFRunLoopRun();
        } else if (strcmp(g_mode, "before-nsapp") == 0) {
            void *h = dlopen(g_loader_path, RTLD_NOW);
            if (!h) {
                fprintf(stderr, "FAIL [%s]: dlopen failed: %s\n", g_mode, dlerror());
                return 1;
            }
            if (g_bundle_loaded) {
                fprintf(stderr, "FAIL [%s]: bundle loaded before -[NSApplication init]\n", g_mode);
                return 1;
            }
            (void)[[NSApplication alloc] init];
        } else if (strcmp(g_mode, "bg-thread") == 0) {
            (void)[[NSApplication alloc] init];
            pthread_t bg;
            pthread_create(&bg, NULL, bg_dlopen_thread, NULL);
            pthread_detach(bg);
            CFRunLoopRun();
        } else {
            fprintf(stderr, "Unknown mode: %s\n", g_mode);
            return 2;
        }
    }

    if (!g_bundle_loaded || !g_bundle_loaded_on_main) {
        fprintf(stderr, "FAIL [%s]: bundle_loaded=%d on_main=%d\n",
                g_mode, g_bundle_loaded, g_bundle_loaded_on_main);
        return 1;
    }

    printf("PASS [%s]\n", g_mode);
    return 0;
}
