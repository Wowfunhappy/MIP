#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/sysctl.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <errno.h>
#include <sys/types.h>
#include <signal.h>
#include <stdbool.h>
#include <unistd.h>
#include <time.h>
#include <syslog.h>
#include <libgen.h>
#include <sys/syslimits.h>
#include <CoreFoundation/CoreFoundation.h>
#include "injectd_client/injectd_client.h"
#include "inject/inject.h"

/* Mavericks port: in -w mode (how local.lsdinjector runs it at boot), the
   injection is verified, and with -c, applications that checked in with
   launchservicesd before it was hooked are caught up.

   launchservicesd starts on demand, when loginwindow first needs it, and is
   only hooked some seconds later (-w4: upstream's delay, as injecting sooner
   can fail on newer systems). An application that checks in meanwhile - with
   automatic login, the session's Finder, Dock and SystemUIServer can - gets
   nothing injected, and stays that way until it is relaunched. So once the
   hook is in place (lsdinjector.dylib is in launchservicesd's image list; any
   check-in from then on is caught by it), the dylib given with -c (MIP's
   loader) is injected into every application LaunchServices already lists
   that doesn't have it.

   Unlike at check-in, such an application is not waiting at a known point, so
   the loader is only injected into one that has finished launching (it has
   told LaunchServices it is ready) and whose main thread is idle, waiting in
   mach_msg_trap directly from __CFRunLoopServiceMachPort (not an arbitrary
   in-flight Mach RPC); one still launching or busy is waited for. The loader
   then defers bundle (and SIMBL plugin) loading to the main queue so the
   stack unwinds before any bundle runs.

   Only on a fresh launchservicesd (at boot): when MIP is installed into a
   running session, the applications already running are left alone, as the
   installer asks for a logout instead. */

/* LaunchServices (private, 10.9) */
typedef int LSSessionID;
#define kLSDefaultSessionID ((LSSessionID)-2)
extern CFArrayRef _LSCopyRunningApplicationArray(LSSessionID sessionID);
extern CFTypeRef _LSCopyApplicationInformationItem(LSSessionID sessionID, CFTypeRef asn, CFStringRef key);
extern const CFStringRef _kLSPIDKey;
extern const CFStringRef _kLSApplicationHasSignalledItIsReadyKey;

#define CATCH_UP_SECONDS 30
#define CATCH_UP_MAX_FAILURES 3
#define IDLE_WAIT_SECONDS 5
#ifndef FRESH_SECONDS
#define FRESH_SECONDS 60
#endif

static time_t process_start_time(pid_t pid)
{
    struct kinfo_proc info;
    size_t size = sizeof(info);
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
    if (sysctl(mib, 4, &info, &size, NULL, 0) != 0 || size == 0) return 0;
    return info.kp_proc.p_starttime.tv_sec;
}

static bool pid_has_image(pid_t pid, const char *path)
{
    mach_port_t task = MACH_PORT_NULL;
    if (task_for_pid(mach_task_self(), pid, &task)) return false;
    bool loaded = task_has_image(task, path);
    mach_port_deallocate(mach_task_self(), task);
    return loaded;
}

/* Injects into pid and waits up to two seconds for the dylib to be loaded,
   retrying a few times (upstream saw injections into a just-started
   launchservicesd silently fail). */
static const char *inject_verified(pid_t pid, const char *dylib)
{
    const char *error = "The library was not loaded.";
    for (int attempt = 0; attempt < 5; attempt++) {
        if (attempt) {
            fprintf(stderr, "%s was not loaded into %d; retrying\n", dylib, pid);
            sleep(1);
        }
        const char *result = inject_to_pid(pid, dylib, true);
        if (result) error = result;
        for (int i = 0; i < 20; i++) {
            if (pid_has_image(pid, dylib)) return NULL;
            usleep(100000);
        }
    }
    return error;
}

typedef enum { CATCH_UP_DONE, CATCH_UP_WAIT, CATCH_UP_RETRY } catch_up_state;

/* Injects dylib into pid if it is ready, idle, and doesn't have it yet. */
static catch_up_state catch_up_pid(pid_t pid, const char *dylib, bool ready)
{
    if (process_is_off_limits(pid)) return CATCH_UP_DONE;
    mach_port_t task = MACH_PORT_NULL;
    if (task_for_pid(mach_task_self(), pid, &task)) return CATCH_UP_DONE;   /* gone */
    catch_up_state state = CATCH_UP_WAIT;
    if (task_has_image(task, dylib)) {
        state = CATCH_UP_DONE;
    }
    else if (ready) {
        run_loop_idle_context_t idle_ctx;
        mach_port_t thread = MACH_PORT_NULL;
        if (prepare_run_loop_idle_check(task, &idle_ctx)
            && get_thread_port_for_task(task, &thread) == KERN_SUCCESS) {
            /* Suspended across the check and the injection, so it can't move on in between. */
            if (thread_suspend(thread) == KERN_SUCCESS) {
                if (thread_is_idle_in_run_loop(task, thread, &idle_ctx)) {
                    kern_return_t ret = inject_to_task_thread(task, thread, dylib);
                    if (ret == KERN_SUCCESS) {
                        thread_abort(thread);   /* wake it from mach_msg into the injected call; mach_msg resumes after */
                        syslog(LOG_NOTICE, "MIP: %d had checked in before launchservicesd was hooked; injected %s", pid, dylib);
                        state = CATCH_UP_DONE;
                    }
                    else {
                        syslog(LOG_ERR, "MIP: injecting %s into %d failed: %d", dylib, pid, ret);
                        state = CATCH_UP_RETRY;
                    }
                }
                thread_resume(thread);
            }
            mach_port_deallocate(mach_task_self(), thread);
        }
    }
    mach_port_deallocate(mach_task_self(), task);
    return state;
}

static uint64_t monotonic_ms(void)
{
    static mach_timebase_info_data_t tb;
    if (!tb.denom) mach_timebase_info(&tb);
    return (mach_absolute_time() * tb.numer) / (tb.denom * 1000000ULL);
}

/* Safe-point manual injection (-i / --idle): wait up to IDLE_WAIT_SECONDS for
   the target's main thread to be idle in __CFRunLoopServiceMachPort before
   hijacking and aborting mach_msg_trap. */
static const char *inject_to_pid_when_idle(pid_t pid, const char *dylib)
{
    mach_port_t task = MACH_PORT_NULL;
    kern_return_t ret = task_for_pid(mach_task_self(), pid, &task);
    if (ret) {
        syslog(LOG_ERR, "MIP: task_for_pid(%d) failed: %d", pid, ret);
        return "Failed to obtain task for PID.";
    }

    run_loop_idle_context_t idle_ctx;
    if (!prepare_run_loop_idle_check(task, &idle_ctx)) {
        mach_port_deallocate(mach_task_self(), task);
        return "Target does not have verifiable CoreFoundation/libsystem_kernel images for --idle.";
    }

    const char *error = "Target main thread did not become idle in its run loop.";
    uint64_t deadline_ms = monotonic_ms() + (uint64_t)IDLE_WAIT_SECONDS * 1000ULL;
    for (;;) {
        mach_port_t thread = MACH_PORT_NULL;
        if (get_thread_port_for_task(task, &thread) != KERN_SUCCESS) {
            error = "Target process exited before becoming idle.";
            break;
        }
        bool done = false;
        if (thread_suspend(thread) == KERN_SUCCESS) {
            if (thread_is_idle_in_run_loop(task, thread, &idle_ctx)) {
                ret = inject_to_task_thread(task, thread, dylib);
                if (ret == KERN_SUCCESS) {
                    kern_return_t abort_ret = thread_abort(thread);
                    error = abort_ret ? "Injection succeeded, but the injected library will only run after the main thread wakes up."
                                      : NULL;
                }
                else {
                    syslog(LOG_ERR, "MIP: injecting %s into %d failed: %d", dylib, pid, ret);
                    error = "Injection failed, check Console for details.";
                }
                done = true;
            }
            thread_resume(thread);
        }
        mach_port_deallocate(mach_task_self(), thread);
        if (done || monotonic_ms() >= deadline_ms) break;
        usleep(50000);
    }

    mach_port_deallocate(mach_task_self(), task);
    return error;
}

typedef struct {
    pid_t pid;
    bool done;
    unsigned failures;
} catch_up_entry_t;

static catch_up_entry_t *find_or_add_entry(catch_up_entry_t *entries, unsigned *count, unsigned capacity, pid_t pid)
{
    for (unsigned i = 0; i < *count; i++) {
        if (entries[i].pid == pid) return &entries[i];
    }
    if (*count >= capacity) return NULL;
    catch_up_entry_t *e = &entries[(*count)++];
    e->pid = pid;
    e->done = false;
    e->failures = 0;
    return e;
}

static void catch_up(const char *dylib, pid_t server)
{
    /* MIP's kill switch: <MIP root>/disabled, beside the loader. */
    char disabled[PATH_MAX];
    char *dylib_copy = strdup(dylib);
    if (!dylib_copy) return;
    snprintf(disabled, sizeof(disabled), "%s/disabled", dirname(dylib_copy));
    free(dylib_copy);

    /* Each application is handled once on success, and retried up to
       CATCH_UP_MAX_FAILURES times on transient injection errors. */
    catch_up_entry_t entries[1024];
    unsigned entry_count = 0;

    time_t deadline = time(NULL) + CATCH_UP_SECONDS;
    do {
        bool pending = false;
        if (access(disabled, F_OK) == 0) return;
        CFArrayRef applications = _LSCopyRunningApplicationArray(kLSDefaultSessionID);
        if (!applications) return;
        for (CFIndex i = 0; i < CFArrayGetCount(applications); i++) {
            CFTypeRef asn = CFArrayGetValueAtIndex(applications, i);
            CFNumberRef number = _LSCopyApplicationInformationItem(kLSDefaultSessionID, asn, _kLSPIDKey);
            CFTypeRef ready = _LSCopyApplicationInformationItem(kLSDefaultSessionID, asn, _kLSApplicationHasSignalledItIsReadyKey);
            pid_t pid = 0;
            if (number && CFGetTypeID(number) == CFNumberGetTypeID()) CFNumberGetValue(number, kCFNumberIntType, &pid);
            if (pid > 0 && pid != server && pid != getpid()) {
                catch_up_entry_t *entry = find_or_add_entry(entries, &entry_count, sizeof(entries) / sizeof(entries[0]), pid);
                if (entry && !entry->done) {
                    catch_up_state st = catch_up_pid(pid, dylib, ready == kCFBooleanTrue);
                    if (st == CATCH_UP_DONE) {
                        entry->done = true;
                    }
                    else if (st == CATCH_UP_RETRY) {
                        if (++entry->failures >= CATCH_UP_MAX_FAILURES) entry->done = true;
                        else pending = true;
                    }
                    else {
                        pending = true;
                    }
                }
            }
            if (number) CFRelease(number);
            if (ready) CFRelease(ready);
        }
        CFRelease(applications);
        if (!pending) return;
        usleep(200000);
    } while (time(NULL) < deadline);

    /* Still launching, or never idle: left alone, as before. */
    CFArrayRef applications = _LSCopyRunningApplicationArray(kLSDefaultSessionID);
    if (!applications) return;
    for (CFIndex i = 0; i < CFArrayGetCount(applications); i++) {
        CFNumberRef number = _LSCopyApplicationInformationItem(kLSDefaultSessionID, CFArrayGetValueAtIndex(applications, i), _kLSPIDKey);
        pid_t pid = 0;
        if (number && CFGetTypeID(number) == CFNumberGetTypeID()) CFNumberGetValue(number, kCFNumberIntType, &pid);
        if (number) CFRelease(number);
        bool handled_or_attempted = false;
        for (unsigned j = 0; j < entry_count; j++) {
            if (entries[j].pid == pid && (entries[j].done || entries[j].failures > 0)) {
                handled_or_attempted = true;
            }
        }
        if (pid > 0 && pid != server && pid != getpid() && !handled_or_attempted
            && !pid_has_image(pid, dylib) && !process_is_off_limits(pid)) {
            syslog(LOG_NOTICE, "MIP: %d had checked in before launchservicesd was hooked, but never became ready and idle; %s was not injected", pid, dylib);
        }
    }
    CFRelease(applications);
}

int main(int argc, const char **argv)
{
    bool wait_for_process = false;
    bool wait_for_idle = false;
    unsigned delay = 0;
    const char *catch_up_dylib = NULL;

    /* inject [-i|--idle] pid/name dylib [-w[delay] [-c dylib]] */
    int positional = 0;
    const char *target = NULL, *dylib = NULL;
    bool usage_error = false;
    for (int i = 1; i < argc; i++) {
        if (argv[i][0] == '-' && argv[i][1] == 'w') {
            wait_for_process = true;
            delay = atoi(argv[i] + 2);
        }
        else if (strcmp(argv[i], "-i") == 0 || strcmp(argv[i], "--idle") == 0) {
            wait_for_idle = true;
        }
        else if (strcmp(argv[i], "-c") == 0 && i + 1 < argc) {
            catch_up_dylib = argv[++i];
        }
        else if (positional == 0) {
            target = argv[i];
            positional++;
        }
        else if (positional == 1) {
            dylib = argv[i];
            positional++;
        }
        else {
            usage_error = true;
        }
    }

    if (usage_error || positional != 2 || (catch_up_dylib && !wait_for_process) || (wait_for_idle && wait_for_process)) {
        fprintf(stderr, "Usage: %s [-i|--idle] pid/name dylib [-w[delay] [-c dylib]]\n", argv[0]);
        exit(-1);
    }

    mach_port_t task = 0;
    int pid = atoi(target);
    bool waited = false;
    if (pid == 0) {
        do {
            fprintf(stderr, "Searching...\n");
            if (strlen(target) > 16) {
                fprintf(stderr, "Searching for process by name is currently not supported "
                                "for names longer than 16 characters. Use PID instead. \n");
                exit(-1);
            }

            int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_ALL, 0 };
            size_t buf_size = 0;

            if (sysctl(mib, sizeof(mib) / sizeof(mib[0]), NULL, &buf_size, NULL, 0) < 0) {
                perror("Failure calling sysctl");
                return errno;
            }

            struct kinfo_proc *kprocbuf = malloc(buf_size);
            if (sysctl(mib, sizeof(mib) / sizeof(mib[0]), kprocbuf, &buf_size, NULL, 0) < 0) {
                perror("Failure calling sysctl");
                return errno;
            }

            size_t count = buf_size / sizeof(kprocbuf[0]);
            for (int i = 0; i < count; i++) {
                if (strcmp(kprocbuf[i].kp_proc.p_comm, target) == 0) {
                    pid = kprocbuf[i].kp_proc.p_pid;
                    break;
                }
            }

            free(kprocbuf);
            /* Mavericks port: poll gently while waiting (this runs at boot). */
            if (pid == 0 && wait_for_process) {
                waited = true;
                usleep(100000);
            }
        } while (pid == 0 && wait_for_process);
    }

    else if (wait_for_process) {
        fprintf(stderr, "-w must be used with a process name, not PID\n");
        exit(-1);
    }

    if (pid == 0) {
        fprintf(stderr, "Failed to find process named %s.\n", target);
        exit(-1);
    }

    /* A fresh process: started since we began waiting, or very recently. */
    bool fresh = waited || time(NULL) - process_start_time(pid) < FRESH_SECONDS;

    if (delay) {
        sleep(delay);
    }

    fprintf(stderr, "Injecting to process %d\n", pid);

    const char *error = wait_for_process ? inject_verified(pid, dylib)
                      : wait_for_idle    ? inject_to_pid_when_idle(pid, dylib)
                                         : inject_to_pid(pid, dylib, true);
    if (error) {
        fprintf(stderr, "Injection failed: %s\n", error);
        exit(1);
    }

    if (catch_up_dylib && fresh) {
        usleep(500000);   /* the dylib is listed as dyld maps it; let its initializer (the hook) finish */
        catch_up(catch_up_dylib, pid);
    }

    return 0;
}
