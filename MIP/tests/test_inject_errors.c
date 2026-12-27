/* Tests error-handling and Mach-O verification invariants in injector/inject/inject.c:
   1. inject_call_to_thread_x86_64 checks mach_vm_write return values and does
      not overwrite PC when the target stack is unwritable.
   2. inject_to_task_thread deallocates the injected stub page when
      inject_call_to_thread_* fails (no remote VM leak on error).
   3. task_image_uuid extracts LC_UUID from valid Mach-O headers and rejects
      corrupted/missing-UUID headers.
   4. prepare_run_loop_idle_check verifies live shared-cache LC_UUID match.
   5. find_check_in_thread verifies LaunchServices LC_UUID match and reports
      "no thread is in _LSApplicationCheckIn" when idle. */

#include <CoreFoundation/CoreFoundation.h>
#include <CoreServices/CoreServices.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <mach-o/loader.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "injector/inject/inject.h"

extern kern_return_t inject_call_to_thread_x86_64(mach_port_t task, mach_port_t thread, uint64_t function, uint64_t ret_addr);

static semaphore_t g_sem;
static volatile mach_port_t g_victim_thread = MACH_PORT_NULL;

static void *victim_entry(void *arg)
{
    (void)arg;
    g_victim_thread = mach_thread_self();
    semaphore_wait(g_sem);
    return NULL;
}

static int count_rx_single_pages(mach_port_t task)
{
    int count = 0;
    mach_vm_address_t addr = 0;
    mach_vm_size_t size = 0;
    natural_t depth = 0;
    for (;;) {
        vm_region_submap_info_data_64_t info;
        mach_msg_type_number_t info_count = VM_REGION_SUBMAP_INFO_COUNT_64;
        kern_return_t kr = mach_vm_region_recurse(task, &addr, &size, &depth,
                                                  (vm_region_recurse_info_t)&info, &info_count);
        if (kr != KERN_SUCCESS) break;
        if (info.is_submap) {
            depth++;
            continue;
        }
        if (size == PAGE_SIZE
            && info.protection == (VM_PROT_READ | VM_PROT_EXECUTE)) {
            count++;
        }
        addr += size;
    }
    return count;
}

static int test_task_image_uuid(void)
{
    int failures = 0;

    /* Valid 64-bit Mach-O header with LC_UUID */
    typedef struct {
        struct mach_header_64 hdr;
        struct uuid_command uuid;
    } test_macho_t;
    test_macho_t valid_img;
    memset(&valid_img, 0, sizeof(valid_img));
    valid_img.hdr.magic = MH_MAGIC_64;
    valid_img.hdr.ncmds = 1;
    valid_img.hdr.sizeofcmds = sizeof(valid_img.uuid);
    valid_img.uuid.cmd = LC_UUID;
    valid_img.uuid.cmdsize = sizeof(valid_img.uuid);
    const uint8_t expected[16] = {
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87,
        0x98, 0xa9, 0xba, 0xcb, 0xdc, 0xed, 0xfe, 0x0f
    };
    memcpy(valid_img.uuid.uuid, expected, 16);

    uint8_t got[16] = {0};
    if (!task_image_uuid(mach_task_self(), (uint64_t)(uintptr_t)&valid_img, false, got)
        || memcmp(got, expected, 16) != 0) {
        fprintf(stderr, "FAIL [task-image-uuid-valid]: failed to extract expected LC_UUID\n");
        failures++;
    } else {
        printf("PASS [task-image-uuid-valid]\n");
    }

    /* Corrupted cmdsize must be rejected cleanly */
    test_macho_t bad_img = valid_img;
    bad_img.uuid.cmdsize = 4; /* smaller than struct load_command */
    if (task_image_uuid(mach_task_self(), (uint64_t)(uintptr_t)&bad_img, false, got)) {
        fprintf(stderr, "FAIL [task-image-uuid-corrupt]: accepted invalid cmdsize\n");
        failures++;
    } else {
        printf("PASS [task-image-uuid-corrupt]\n");
    }

    /* uint32_t wraparound cmdsize (offset=8, cmdsize=0xFFFFFFFC -> offset+cmdsize wraps to 4) */
    struct {
        struct mach_header_64 hdr;
        struct load_command lc0;
        struct load_command lc1;
    } wrap_img;
    memset(&wrap_img, 0, sizeof(wrap_img));
    wrap_img.hdr.magic = MH_MAGIC_64;
    wrap_img.hdr.ncmds = 2;
    wrap_img.hdr.sizeofcmds = sizeof(wrap_img.lc0) + sizeof(wrap_img.lc1);
    wrap_img.lc0.cmd = 0;
    wrap_img.lc0.cmdsize = sizeof(wrap_img.lc0);
    wrap_img.lc1.cmd = LC_UUID;
    wrap_img.lc1.cmdsize = 0xFFFFFFFCU;
    if (task_image_uuid(mach_task_self(), (uint64_t)(uintptr_t)&wrap_img, false, got)) {
        fprintf(stderr, "FAIL [task-image-uuid-wraparound]: accepted wrapping uint32_t cmdsize\n");
        failures++;
    } else {
        printf("PASS [task-image-uuid-wraparound]\n");
    }

    return failures;
}

static int test_uuid_and_checkin(void)
{
    int failures = 0;

    /* Ensure LaunchServices is loaded so find_check_in_thread exercises LC_UUID match. */
    (void)LSCopyApplicationForMIMEType(CFSTR("text/plain"), kLSRolesAll, NULL);

    run_loop_idle_context_t ctx;
    if (!prepare_run_loop_idle_check(mach_task_self(), &ctx)) {
        fprintf(stderr, "FAIL [prepare-run-loop-idle-uuid]: prepare_run_loop_idle_check failed (LC_UUID mismatch?)\n");
        failures++;
    } else {
        printf("PASS [prepare-run-loop-idle-uuid]\n");
    }

    mach_port_t found = MACH_PORT_NULL;
    const char *why = NULL;
    if (find_check_in_thread(mach_task_self(), &found, &why)) {
        mach_port_deallocate(mach_task_self(), found);
        fprintf(stderr, "FAIL [find-check-in-thread-idle]: unexpectedly found check-in thread\n");
        failures++;
    } else if (!why || strcmp(why, "no thread is in _LSApplicationCheckIn") != 0) {
        fprintf(stderr, "FAIL [find-check-in-thread-idle]: unexpected reason: %s\n", why ? why : "(null)");
        failures++;
    } else {
        printf("PASS [find-check-in-thread-idle]\n");
    }

    return failures;
}

int main(void)
{
    if (semaphore_create(mach_task_self(), &g_sem, SYNC_POLICY_FIFO, 0) != KERN_SUCCESS) {
        fprintf(stderr, "FAIL: semaphore_create\n");
        return 1;
    }

    pthread_t th;
    pthread_create(&th, NULL, victim_entry, NULL);
    while (g_victim_thread == MACH_PORT_NULL) usleep(1000);
    usleep(20000);

    mach_port_t victim = g_victim_thread;
    if (thread_suspend(victim) != KERN_SUCCESS) {
        fprintf(stderr, "FAIL: thread_suspend\n");
        return 1;
    }

    x86_thread_state64_t orig_state;
    mach_msg_type_number_t count = x86_THREAD_STATE64_COUNT;
    if (thread_get_state(victim, x86_THREAD_STATE64, (thread_state_t)&orig_state, &count) != KERN_SUCCESS) {
        fprintf(stderr, "FAIL: thread_get_state\n");
        return 1;
    }

    mach_vm_address_t ro_page = 0;
    if (mach_vm_allocate(mach_task_self(), &ro_page, PAGE_SIZE, VM_FLAGS_ANYWHERE) != KERN_SUCCESS
        || vm_protect(mach_task_self(), (vm_address_t)ro_page, PAGE_SIZE, FALSE, VM_PROT_READ) != KERN_SUCCESS) {
        fprintf(stderr, "FAIL: allocate read-only page\n");
        return 1;
    }

    x86_thread_state64_t bad_stack_state = orig_state;
    bad_stack_state.__rsp = ro_page + 0x100; /* 16-byte aligned, read-only */
    if (thread_set_state(victim, x86_THREAD_STATE64, (thread_state_t)&bad_stack_state, x86_THREAD_STATE64_COUNT) != KERN_SUCCESS) {
        fprintf(stderr, "FAIL: thread_set_state bad_stack_state\n");
        return 1;
    }

    int failures = 0;

    /* Test 1: inject_call_to_thread_x86_64 must fail and preserve RIP on unwritable stack. */
    uint64_t fake_fn = 0x123456780000ULL;
    uint64_t fake_ret = 0x1234567800ffULL;
    kern_return_t kr = inject_call_to_thread_x86_64(mach_task_self(), victim, fake_fn, fake_ret);

    x86_thread_state64_t after_state;
    count = x86_THREAD_STATE64_COUNT;
    thread_get_state(victim, x86_THREAD_STATE64, (thread_state_t)&after_state, &count);

    if (kr == KERN_SUCCESS) {
        fprintf(stderr, "FAIL [unwritable-stack]: inject_call_to_thread_x86_64 returned KERN_SUCCESS despite read-only stack\n");
        failures++;
    } else if (after_state.__rip != orig_state.__rip) {
        fprintf(stderr, "FAIL [unwritable-stack]: RIP was overwritten (0x%llx != 0x%llx)\n",
                after_state.__rip, orig_state.__rip);
        failures++;
    } else {
        printf("PASS [unwritable-stack]\n");
    }

    /* Test 1b: boundary straddle (first 8 bytes below RSP writable, next 8 bytes read-only).
       Must fail atomically without clobbering the writable 8 bytes in the red zone. */
    mach_vm_address_t split_pages = 0;
    if (mach_vm_allocate(mach_task_self(), &split_pages, PAGE_SIZE * 2, VM_FLAGS_ANYWHERE) == KERN_SUCCESS
        && vm_protect(mach_task_self(), (vm_address_t)split_pages, PAGE_SIZE, FALSE, VM_PROT_READ) == KERN_SUCCESS) {
        uint64_t *slot = (uint64_t *)(uintptr_t)(split_pages + PAGE_SIZE);
        const uint64_t sentinel = 0xCAFEBABEDEADBEEFULL;
        *slot = sentinel;

        /* orig_rsp = split_pages + PAGE_SIZE + 8:
           new_rsp for rip = split_pages + PAGE_SIZE (16-byte aligned -> needs 8 more bytes for alignment pad!),
           so pad falls at split_pages + PAGE_SIZE - 8 (inside the read-only lower page). */
        x86_thread_state64_t split_state = orig_state;
        split_state.__rsp = split_pages + PAGE_SIZE + 8;
        thread_set_state(victim, x86_THREAD_STATE64, (thread_state_t)&split_state, x86_THREAD_STATE64_COUNT);

        kern_return_t kr2 = inject_call_to_thread_x86_64(mach_task_self(), victim, fake_fn, fake_ret);
        if (kr2 == KERN_SUCCESS) {
            fprintf(stderr, "FAIL [atomic-stack-write]: succeeded across read-only page boundary\n");
            failures++;
        } else if (*slot != sentinel) {
            fprintf(stderr, "FAIL [atomic-stack-write]: red-zone slot clobbered on failed write (0x%llx != 0x%llx)\n",
                    *slot, sentinel);
            failures++;
        } else {
            printf("PASS [atomic-stack-write]\n");
        }
        mach_vm_deallocate(mach_task_self(), split_pages, PAGE_SIZE * 2);
    } else {
        fprintf(stderr, "FAIL [atomic-stack-write]: failed to allocate split pages\n");
        failures++;
    }

    /* Test 2: inject_to_task_thread must not leak remote stub pages on error. */
    int rx_before = count_rx_single_pages(mach_task_self());
    const int iterations = 8;
    int all_failed = 1;
    for (int i = 0; i < iterations; i++) {
        thread_set_state(victim, x86_THREAD_STATE64, (thread_state_t)&bad_stack_state, x86_THREAD_STATE64_COUNT);
        if (inject_to_task_thread(mach_task_self(), victim, "/nonexistent/mip_test.dylib") == KERN_SUCCESS) {
            all_failed = 0;
        }
    }
    int rx_after = count_rx_single_pages(mach_task_self());

    if (!all_failed) {
        fprintf(stderr, "FAIL [no-stub-leak-on-error]: inject_to_task_thread succeeded on read-only stack\n");
        failures++;
    } else if (rx_after > rx_before) {
        fprintf(stderr, "FAIL [no-stub-leak-on-error]: leaked %d RX stub page(s) across %d failed injections (%d -> %d)\n",
                rx_after - rx_before, iterations, rx_before, rx_after);
        failures++;
    } else {
        printf("PASS [no-stub-leak-on-error]\n");
    }

    /* Restore victim thread cleanly. */
    thread_set_state(victim, x86_THREAD_STATE64, (thread_state_t)&orig_state, x86_THREAD_STATE64_COUNT);
    thread_resume(victim);
    semaphore_signal(g_sem);
    pthread_join(th, NULL);
    mach_vm_deallocate(mach_task_self(), ro_page, PAGE_SIZE);
    semaphore_destroy(mach_task_self(), g_sem);

    failures += test_task_image_uuid();
    failures += test_uuid_and_checkin();

    return failures ? 1 : 0;
}
