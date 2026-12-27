#import <Foundation/Foundation.h>
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "injector/inject/inject.h"

/* Stand-in NSApp so loader.dylib sees an already-running application. */
__attribute__((visibility("default"))) id NSApp = nil;

@interface NSApplication : NSObject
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
    return YES;
}
@end

static pthread_mutex_t g_rpc_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_in_rpc = 0;
static volatile int g_rpc_aborted = 0;
static volatile int g_bundle_loaded = 0;
static volatile int g_bundle_loaded_on_main = 0;
static volatile int g_spin_flag = 0;
static volatile int g_in_spin = 0;
static mach_port_t g_rpc_port = MACH_PORT_NULL;
static mach_port_t g_main_thread = MACH_PORT_NULL;
static const char *g_loader_path = NULL;
static const char *g_mode = NULL;

__attribute__((visibility("default")))
void repro_on_bundle_load(void)
{
    g_bundle_loaded_on_main = (pthread_main_np() != 0);
    pthread_mutex_lock(&g_rpc_lock);
    pthread_mutex_unlock(&g_rpc_lock);
    g_bundle_loaded = 1;
    CFRunLoopStop(CFRunLoopGetMain());
}

static void *watchdog_thread(void *arg)
{
    (void)arg;
    sleep(3);
    fprintf(stderr, "FAIL [%s]: timed out (in_rpc=%d, bundle_loaded=%d)\n",
            g_mode, g_in_rpc, g_bundle_loaded);
    _exit(1);
}

static void wake_rpc_port(void)
{
    mach_msg_header_t msg;
    memset(&msg, 0, sizeof(msg));
    msg.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_MAKE_SEND, 0);
    msg.msgh_size = sizeof(msg);
    msg.msgh_remote_port = g_rpc_port;
    mach_msg(&msg, MACH_SEND_MSG, sizeof(msg), 0, MACH_PORT_NULL,
             MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
}

/* Simulates DictationIM: a CFRunLoop timer callback acquires a non-recursive
   mutex (_CSCheckFix) and blocks in a Mach RPC (_scsclient_CacheableControl). */
static void timer_locked_rpc(CFRunLoopTimerRef timer, void *info)
{
    (void)timer;
    (void)info;
    pthread_mutex_lock(&g_rpc_lock);
    g_in_rpc = 1;

    struct {
        mach_msg_header_t header;
        mach_msg_trailer_t trailer;
    } msg;
    memset(&msg, 0, sizeof(msg));
    kern_return_t kr = mach_msg(&msg.header, MACH_RCV_MSG | MACH_RCV_INTERRUPT,
                                0, sizeof(msg), g_rpc_port,
                                MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    if (kr == MACH_RCV_INTERRUPTED) {
        g_rpc_aborted = 1;
    }

    g_in_rpc = 0;
    pthread_mutex_unlock(&g_rpc_lock);
}

static void timer_busy_spin(CFRunLoopTimerRef timer, void *info)
{
    (void)timer;
    (void)info;
    g_in_spin = 1;
    while (g_spin_flag) {
        __asm__ volatile("" ::: "memory");
    }
    g_in_spin = 0;
}

static bool check_main_idle(void)
{
    run_loop_idle_context_t ctx;
    if (!prepare_run_loop_idle_check(mach_task_self(), &ctx)) {
        fprintf(stderr, "FAIL [%s]: prepare_run_loop_idle_check failed\n", g_mode);
        _exit(1);
    }
    bool idle = false;
    if (thread_suspend(g_main_thread) == KERN_SUCCESS) {
        idle = thread_is_idle_in_run_loop(mach_task_self(), g_main_thread, &ctx);
        thread_resume(g_main_thread);
    }
    return idle;
}

static void *inspector_reject_rpc(void *arg)
{
    (void)arg;
    while (!g_in_rpc) usleep(1000);
    usleep(30000); /* ensure main thread is blocked inside mach_msg_trap */

    bool idle = check_main_idle();
    wake_rpc_port();

    if (idle) {
        fprintf(stderr, "FAIL [%s]: non-runloop mach_msg RPC was misclassified as idle\n", g_mode);
        _exit(1);
    }
    CFRunLoopStop(CFRunLoopGetMain());
    return NULL;
}

static void *inspector_accept_runloop_idle(void *arg)
{
    (void)arg;
    usleep(50000); /* let main thread enter __CFRunLoopServiceMachPort */

    bool idle = check_main_idle();
    if (!idle) {
        fprintf(stderr, "FAIL [%s]: idle CFRunLoop main thread was not recognized as idle\n", g_mode);
        _exit(1);
    }
    CFRunLoopStop(CFRunLoopGetMain());
    return NULL;
}

static void *inspector_reject_busy(void *arg)
{
    (void)arg;
    while (!g_in_spin) usleep(1000);
    usleep(10000);

    bool idle = check_main_idle();
    g_spin_flag = 0;

    if (idle) {
        fprintf(stderr, "FAIL [%s]: busy thread was misclassified as idle\n", g_mode);
        _exit(1);
    }
    CFRunLoopStop(CFRunLoopGetMain());
    return NULL;
}

/* Reproduces catch_up_pid end-to-end: polls the main thread while it is
   blocked in a 200 ms locked Mach RPC, then releases the RPC so the main
   thread returns to idle CFRunLoop. Mirrors DictationIM's exact failure mode. */
static void *inspector_end_to_end(void *arg)
{
    (void)arg;
    while (!g_in_rpc) usleep(1000);
    usleep(30000);

    bool injected = false;
    for (int i = 0; i < 40 && !injected; i++) {
        if (i == 10) {
            /* Complete the simulated coreservicesd RPC after ~100 ms. */
            wake_rpc_port();
        }
        run_loop_idle_context_t ctx;
        if (prepare_run_loop_idle_check(mach_task_self(), &ctx)
            && thread_suspend(g_main_thread) == KERN_SUCCESS) {
            if (thread_is_idle_in_run_loop(mach_task_self(), g_main_thread, &ctx)) {
                kern_return_t ret = inject_to_task_thread(mach_task_self(), g_main_thread, g_loader_path);
                if (ret == KERN_SUCCESS) {
                    thread_abort(g_main_thread);
                    injected = true;
                }
            }
            thread_resume(g_main_thread);
        }
        if (!injected) usleep(10000);
    }

    if (!injected) {
        fprintf(stderr, "FAIL [%s]: never injected once main thread became idle\n", g_mode);
        _exit(1);
    }
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <loader.dylib> <reject-rpc|accept-idle|reject-busy|end-to-end>\n", argv[0]);
        return 2;
    }
    g_loader_path = argv[1];
    g_mode = argv[2];
    g_main_thread = mach_thread_self();

    mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &g_rpc_port);

    pthread_t wd;
    pthread_create(&wd, NULL, watchdog_thread, NULL);
    pthread_detach(wd);

    @autoreleasepool {
        (void)[[NSApplication alloc] init];

        if (strcmp(g_mode, "reject-rpc") == 0) {
            CFRunLoopTimerRef t = CFRunLoopTimerCreate(
                NULL, CFAbsoluteTimeGetCurrent() + 0.01, 0, 0, 0, timer_locked_rpc, NULL);
            CFRunLoopAddTimer(CFRunLoopGetMain(), t, kCFRunLoopCommonModes);
            pthread_t th;
            pthread_create(&th, NULL, inspector_reject_rpc, NULL);
            pthread_detach(th);
            CFRunLoopRun();
        } else if (strcmp(g_mode, "accept-idle") == 0) {
            /* Keep the run loop alive with a distant future timer. */
            CFRunLoopTimerRef t = CFRunLoopTimerCreate(
                NULL, CFAbsoluteTimeGetCurrent() + 60.0, 0, 0, 0, timer_busy_spin, NULL);
            CFRunLoopAddTimer(CFRunLoopGetMain(), t, kCFRunLoopCommonModes);
            pthread_t th;
            pthread_create(&th, NULL, inspector_accept_runloop_idle, NULL);
            pthread_detach(th);
            CFRunLoopRun();
        } else if (strcmp(g_mode, "reject-busy") == 0) {
            g_spin_flag = 1;
            CFRunLoopTimerRef t = CFRunLoopTimerCreate(
                NULL, CFAbsoluteTimeGetCurrent() + 0.01, 0, 0, 0, timer_busy_spin, NULL);
            CFRunLoopAddTimer(CFRunLoopGetMain(), t, kCFRunLoopCommonModes);
            pthread_t th;
            pthread_create(&th, NULL, inspector_reject_busy, NULL);
            pthread_detach(th);
            CFRunLoopRun();
        } else if (strcmp(g_mode, "end-to-end") == 0) {
            CFRunLoopTimerRef t = CFRunLoopTimerCreate(
                NULL, CFAbsoluteTimeGetCurrent() + 0.01, 0, 0, 0, timer_locked_rpc, NULL);
            CFRunLoopAddTimer(CFRunLoopGetMain(), t, kCFRunLoopCommonModes);
            CFRunLoopTimerRef keepalive = CFRunLoopTimerCreate(
                NULL, CFAbsoluteTimeGetCurrent() + 60.0, 0, 0, 0, timer_busy_spin, NULL);
            CFRunLoopAddTimer(CFRunLoopGetMain(), keepalive, kCFRunLoopCommonModes);
            pthread_t th;
            pthread_create(&th, NULL, inspector_end_to_end, NULL);
            pthread_detach(th);
            CFRunLoopRun();
            if (g_rpc_aborted) {
                fprintf(stderr, "FAIL [%s]: in-flight Mach RPC was aborted by premature injection\n", g_mode);
                return 1;
            }
            if (!g_bundle_loaded || !g_bundle_loaded_on_main) {
                fprintf(stderr, "FAIL [%s]: bundle_loaded=%d on_main=%d\n",
                        g_mode, g_bundle_loaded, g_bundle_loaded_on_main);
                return 1;
            }
        } else {
            fprintf(stderr, "Unknown mode: %s\n", g_mode);
            return 2;
        }
    }

    printf("PASS [%s]\n", g_mode);
    return 0;
}
