/* Verifies on i386 that:
   1. injected_i386.c's entry() preserves %ebp so loader.dylib's backtrace()
      reaches _LSApplicationCheckIn and loads bundles synchronously on check-in.
   2. When an i386 main thread is blocked in CFRunLoop (__CFRunLoopServiceMachPort),
      its state matches thread_is_idle_in_run_loop's invariants (TH_STATE_WAITING,
      eax == -31, eip in _mach_msg_trap, *(ebp+4) in ___CFRunLoopServiceMachPort),
      and does NOT match during a direct non-runloop mach_msg RPC. */

#import <Foundation/Foundation.h>
#include <CoreFoundation/CoreFoundation.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach-o/dyld_images.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "injector/payloads/injected.h"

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

static volatile int g_bundle_loaded = 0;
static volatile int g_in_rpc = 0;
static mach_port_t g_rpc_port = MACH_PORT_NULL;
static mach_port_t g_main_thread = MACH_PORT_NULL;
static const char *g_mode = NULL;

__attribute__((visibility("default")))
void repro_on_bundle_load(void)
{
    g_bundle_loaded = 1;
}

/* Simulates the frame below _LSApplicationCheckIn (e.g.
   xpc_connection_send_message_with_reply_sync -> semaphore_wait_trap),
   since naked entry() does not push a frame for its immediate caller. */
__attribute__((noinline))
static void simulate_xpc_wait(void (*payload_entry)(void))
{
    payload_entry();
    __asm__ volatile("" ::: "memory");
}

/* Exported with the exact symbol name loader.m's running_inside_check_in()
   looks for via backtrace() + dladdr(). */
__attribute__((visibility("default"), noinline))
void _LSApplicationCheckIn(void (*payload_entry)(void))
{
    simulate_xpc_wait(payload_entry);
    /* Must have loaded synchronously inside _LSApplicationCheckIn, BEFORE
       returning to any run loop. */
    if (!g_bundle_loaded) {
        fprintf(stderr, "FAIL [i386-checkin-sync]: bundle did not load synchronously inside _LSApplicationCheckIn\n");
        _exit(1);
    }
}

static void *watchdog_thread(void *arg)
{
    (void)arg;
    sleep(3);
    fprintf(stderr, "FAIL [i386-%s]: timed out\n", g_mode);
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

static void timer_rpc(CFRunLoopTimerRef t, void *info)
{
    (void)t; (void)info;
    g_in_rpc = 1;
    struct {
        mach_msg_header_t header;
        mach_msg_trailer_t trailer;
    } msg;
    memset(&msg, 0, sizeof(msg));
    mach_msg(&msg.header, MACH_RCV_MSG, 0, sizeof(msg), g_rpc_port,
             MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
    g_in_rpc = 0;
}

static void timer_noop(CFRunLoopTimerRef t, void *info) { (void)t; (void)info; }

static bool i386_main_is_idle_in_run_loop(void)
{
    bool idle = false;
    if (thread_suspend(g_main_thread) != KERN_SUCCESS) return false;

    thread_basic_info_data_t binfo;
    mach_msg_type_number_t bcount = THREAD_BASIC_INFO_COUNT;
    x86_thread_state_t st;
    mach_msg_type_number_t scount = x86_THREAD_STATE_COUNT;

    if (thread_info(g_main_thread, THREAD_BASIC_INFO, (thread_info_t)&binfo, &bcount) == KERN_SUCCESS
        && binfo.run_state == TH_STATE_WAITING
        && thread_get_state(g_main_thread, x86_THREAD_STATE, (thread_state_t)&st, &scount) == KERN_SUCCESS
        && st.tsh.flavor == x86_THREAD_STATE32
        && st.uts.ts32.__eax == (uint32_t)-31) {
        uint32_t eip = st.uts.ts32.__eip;
        uint32_t ebp = st.uts.ts32.__ebp;
        uint32_t ret0 = *(uint32_t *)(uintptr_t)(ebp + 4);
        Dl_info ip_info = {0}, ret0_info = {0};
        if (dladdr((void *)(uintptr_t)eip, &ip_info)
            && ip_info.dli_sname && strcmp(ip_info.dli_sname, "mach_msg_trap") == 0
            && dladdr((void *)(uintptr_t)ret0, &ret0_info)
            && ret0_info.dli_sname && strcmp(ret0_info.dli_sname, "__CFRunLoopServiceMachPort") == 0) {
            idle = true;
        }
    }

    thread_resume(g_main_thread);
    return idle;
}

static void *inspector_reject_rpc(void *arg)
{
    (void)arg;
    while (!g_in_rpc) usleep(1000);
    usleep(30000);
    bool idle = i386_main_is_idle_in_run_loop();
    wake_rpc_port();
    if (idle) {
        fprintf(stderr, "FAIL [i386-%s]: i386 non-runloop mach_msg RPC misclassified as idle\n", g_mode);
        _exit(1);
    }
    CFRunLoopStop(CFRunLoopGetMain());
    return NULL;
}

static void *inspector_accept_idle(void *arg)
{
    (void)arg;
    usleep(50000);
    bool idle = i386_main_is_idle_in_run_loop();
    if (!idle) {
        fprintf(stderr, "FAIL [i386-%s]: i386 idle CFRunLoop not recognized as idle\n", g_mode);
        _exit(1);
    }
    CFRunLoopStop(CFRunLoopGetMain());
    return NULL;
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <checkin-sync <payload.bin> <loader.dylib> | reject-rpc | accept-idle>\n", argv[0]);
        return 2;
    }
    g_mode = argv[1];
    g_main_thread = mach_thread_self();

    pthread_t wd;
    pthread_create(&wd, NULL, watchdog_thread, NULL);
    pthread_detach(wd);

    @autoreleasepool {
        if (strcmp(g_mode, "checkin-sync") == 0) {
            if (argc != 4) return 2;
            const char *payload_bin = argv[2];
            const char *loader_path = argv[3];
            (void)[[NSApplication alloc] init];

            FILE *f = fopen(payload_bin, "rb");
            if (!f) { perror("fopen payload"); return 1; }
            fseek(f, 0, SEEK_END);
            long sz = ftell(f);
            fseek(f, 0, SEEK_SET);

            mach_vm_address_t addr = 0;
            if (mach_vm_allocate(mach_task_self(), &addr, (mach_vm_size_t)sz, VM_FLAGS_ANYWHERE)) {
                fprintf(stderr, "FAIL: mach_vm_allocate\n");
                return 1;
            }
            uint8_t *buf = (uint8_t *)(uintptr_t)addr;
            if ((long)fread(buf, 1, (size_t)sz, f) != sz) { fclose(f); return 1; }
            fclose(f);

            struct task_dyld_info dyld_info;
            mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
            if (task_info(mach_task_self(), TASK_DYLD_INFO, (task_info_t)&dyld_info, &count)) return 1;

            uint32_t magic = DYLD_MAGIC_32;
            void *mp = memmem(buf, (size_t)sz, &magic, sizeof(magic));
            void *ap = memmem(buf, (size_t)sz, ARGUMENT_MAGIC_STR, sizeof(ARGUMENT_MAGIC_STR));
            if (!mp || !ap) { fprintf(stderr, "FAIL: payload markers not found\n"); return 1; }
            *(uint32_t *)mp = (uint32_t)dyld_info.all_image_info_addr;
            strcpy((char *)ap, loader_path);

            if (vm_protect(mach_task_self(), (vm_address_t)addr, (vm_size_t)sz, FALSE, VM_PROT_READ | VM_PROT_EXECUTE)) {
                fprintf(stderr, "FAIL: vm_protect\n");
                return 1;
            }

            _LSApplicationCheckIn((void (*)(void))(uintptr_t)addr);
        } else if (strcmp(g_mode, "reject-rpc") == 0) {
            mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &g_rpc_port);
            CFRunLoopTimerRef t = CFRunLoopTimerCreate(
                NULL, CFAbsoluteTimeGetCurrent() + 0.01, 0, 0, 0, timer_rpc, NULL);
            CFRunLoopAddTimer(CFRunLoopGetMain(), t, kCFRunLoopCommonModes);
            pthread_t th;
            pthread_create(&th, NULL, inspector_reject_rpc, NULL);
            pthread_detach(th);
            CFRunLoopRun();
        } else if (strcmp(g_mode, "accept-idle") == 0) {
            CFRunLoopTimerRef t = CFRunLoopTimerCreate(
                NULL, CFAbsoluteTimeGetCurrent() + 60.0, 0, 0, 0, timer_noop, NULL);
            CFRunLoopAddTimer(CFRunLoopGetMain(), t, kCFRunLoopCommonModes);
            pthread_t th;
            pthread_create(&th, NULL, inspector_accept_idle, NULL);
            pthread_detach(th);
            CFRunLoopRun();
        } else {
            return 2;
        }
    }

    printf("PASS [i386-%s]\n", g_mode);
    return 0;
}
