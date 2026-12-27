#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <alloca.h>
#include <mach/mach_vm.h>
#include <mach/mach.h> /* Mavericks port: mach/thread_state.h is 10.15+ */
#include <mach/vm_map.h>
#include <sys/sysctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <pthread.h>
#include <syslog.h>
#include <mach-o/loader.h>
#include <mach-o/fat.h>
#include <mach-o/nlist.h>
#include <libkern/OSByteOrder.h>
#include <injector/payloads/injected.h>
#include "inject.h"
#include "loginwindow.h"
#include <libproc.h>

#ifndef __x86_64__
typedef struct {
    uint64_t    __rax;
    uint64_t    __rbx;
    uint64_t    __rcx;
    uint64_t    __rdx;
    uint64_t    __rdi;
    uint64_t    __rsi;
    uint64_t    __rbp;
    uint64_t    __rsp;
    uint64_t    __r8;
    uint64_t    __r9;
    uint64_t    __r10;
    uint64_t    __r11;
    uint64_t    __r12;
    uint64_t    __r13;
    uint64_t    __r14;
    uint64_t    __r15;
    uint64_t    __rip;
    uint64_t    __rflags;
    uint64_t    __cs;
    uint64_t    __fs;
    uint64_t    __gs;
    uint64_t    __rosetta_offset;
} x86_thread_state64_t;
#endif

typedef struct {
    uint64_t rax;
    uint64_t rcx;
    uint64_t rdx;
    uint64_t rbx;
    uint64_t rsp;
    uint64_t rbp;
    uint64_t rsi;
    uint64_t rdi;
    uint64_t r8;
    uint64_t r9;
    uint64_t r10;
    uint64_t r11;
    uint64_t r12;
    uint64_t r13;
    uint64_t r14;
    uint64_t r15;
    uint64_t flags;
} rosetta_state_t;


kern_return_t thread_get_state_x86_64(mach_port_t task, mach_port_t thread, x86_thread_state64_t *state)
{
#ifdef __x86_64__
    mach_msg_type_number_t size = x86_THREAD_STATE64_COUNT;
    return thread_get_state(thread, x86_THREAD_STATE64, (thread_state_t)state, &size);
#else
    arm_thread_state64_t arm_state;
    mach_msg_type_number_t size = ARM_THREAD_STATE64_COUNT;
    kern_return_t ret = thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t) &arm_state, &size);
    if (ret) return ret;
    
    /* Verify a "safe" injection state: the highest bit of X18 is set if we're
       outside of JIT code, then we know the registers stored in the Rosetta
       State buffer are up to date. Also, X28 *should* have the value of RIP
       during most instructions, so make sure it points to `retq` or a common
       libsystem_kernel return site. */
    if (!(arm_state.__x[18] & (1ULL << 63))) return -1;
    uint8_t opcodes[11];
    mach_vm_size_t read_size = sizeof(opcodes);
    ret = mach_vm_read_overwrite(task, arm_state.__x[28], read_size, (mach_vm_address_t)&opcodes, &read_size);
    if (ret) return ret;
    if (opcodes[0] != 0xc3) {
        /* Common return site pattern:
               73 08                   jae    .ret
               48 89 c7                mov    rdi,rax
               e9 xx xx xx xx          jmp    cerror_nocancel
           .ret
               c3                      ret
         */
        static const uint8_t return_site[] ={
            0x73, 0x08, 0x48, 0x89, 0xc7, 0xe9, 0, 0, 0, 0, 0xc3
        };
        opcodes[6] = opcodes[7] = opcodes[8] = opcodes[9] = 0;
        if (memcmp(opcodes, return_site, sizeof(return_site)) != 0) {
            return -2;
        }
    }
    
    rosetta_state_t rosetta_state;
    read_size = sizeof(rosetta_state);
    
    if (__builtin_available(macOS 13.0, *)) {
        state->__rosetta_offset = 16; // Only tested on macOS 15
    }
    else {
        state->__rosetta_offset = 64; // Only tested on macOS 12, known to not work on 13 & 14
    }
    
    ret = mach_vm_read_overwrite(task, (arm_state.__x[18] & ~(1ULL << 63)) + state->__rosetta_offset, read_size, (mach_vm_address_t) &rosetta_state, &read_size);
    
    if (ret) return ret;
    
    state->__rax = rosetta_state.rax;
    state->__rcx = rosetta_state.rcx;
    state->__rdx = rosetta_state.rdx;
    state->__rbx = rosetta_state.rbx;
    state->__rsp = rosetta_state.rsp;
    state->__rbp = rosetta_state.rbp;
    state->__rsi = rosetta_state.rsi;
    state->__rdi = rosetta_state.rdi;
    state->__r8  = rosetta_state.r8;
    state->__r9  = rosetta_state.r9;
    state->__r10 = rosetta_state.r10;
    state->__r11 = rosetta_state.r11;
    state->__r12 = rosetta_state.r12;
    state->__r13 = rosetta_state.r13;
    state->__r14 = rosetta_state.r14;
    state->__r15 = rosetta_state.r15;
    state->__rip = arm_state.__x[28];
    
    
    // Todo: convert flags from ARM to Intel, find the segment registers
        
    return 0;
#endif
}

kern_return_t thread_set_state_x86_64(mach_port_t task, mach_port_t thread, const x86_thread_state64_t *state)
{
#ifdef __x86_64__
    return thread_set_state(thread, x86_THREAD_STATE64, (thread_state_t)state, x86_THREAD_STATE64_COUNT);
#else
    arm_thread_state64_t arm_state;
    mach_msg_type_number_t size = ARM_THREAD_STATE64_COUNT;
    kern_return_t ret = thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t) &arm_state, &size);
    if (ret) return ret;
    if (!(arm_state.__x[18] & (1ULL << 63))) return -1;
    rosetta_state_t rosetta_state;
    mach_vm_size_t read_size = sizeof(rosetta_state);
    ret = mach_vm_read_overwrite(task, (arm_state.__x[18] & ~(1ULL << 63)) + state->__rosetta_offset, read_size, (mach_vm_address_t) &rosetta_state, &read_size);
    
    if (ret) return ret;
    
    rosetta_state.rax = state->__rax;
    rosetta_state.rcx = state->__rcx;
    rosetta_state.rdx = state->__rdx;
    rosetta_state.rbx = state->__rbx;
    rosetta_state.rsp = state->__rsp;
    rosetta_state.rbp = state->__rbp;
    rosetta_state.rsi = state->__rsi;
    rosetta_state.rdi = state->__rdi;
    rosetta_state.r8  = state->__r8;
    rosetta_state.r9  = state->__r9;
    rosetta_state.r10 = state->__r10;
    rosetta_state.r11 = state->__r11;
    rosetta_state.r12 = state->__r12;
    rosetta_state.r13 = state->__r13;
    rosetta_state.r14 = state->__r14;
    rosetta_state.r15 = state->__r15;
    
    return mach_vm_write(task, (arm_state.__x[18] & ~(1ULL << 63)) + state->__rosetta_offset, (vm_offset_t)&rosetta_state, sizeof(rosetta_state));
#endif
}

kern_return_t inject_call_to_thread_x86_64(mach_port_t task, mach_port_t thread, uint64_t function, uint64_t ret_addr)
{
    x86_thread_state64_t state;
    kern_return_t ret = KERN_SUCCESS;
    
    ret = thread_suspend(thread);
    if (ret) return ret;
    
    ret = thread_get_state_x86_64(task, thread, &state);
    if (ret) goto exit;
    
    if (state.__rsp & 7) {
        ret = KERN_INVALID_ADDRESS;
        goto exit;
    }
    
#ifdef __x86_64__
    /* Compute the exact 8- or 16-byte frame to push below __rsp so we can
       save the original bytes (which lie inside the SysV AMD64 red zone),
       write atomically in one mach_vm_write, and roll back if thread_set_state fails. */
    uint64_t new_rsp = state.__rsp - sizeof(state.__rip);
    uint64_t frame[2];
    size_t frame_size;
    if ((new_rsp & 0xF) == 0) {
        /* x86-64 stack % 16 must be 8 bytes after a call instruction:
           push a nop ret_addr below the saved rip for alignment. */
        new_rsp -= sizeof(state.__rip);
        frame[0] = ret_addr;
        frame[1] = state.__rip;
        frame_size = sizeof(frame);
    }
    else {
        frame[0] = state.__rip;
        frame_size = sizeof(frame[0]);
    }

    uint8_t saved_stack[16];
    mach_vm_size_t read_size = 0;
    ret = mach_vm_read_overwrite(task, new_rsp, frame_size, (mach_vm_address_t)saved_stack, &read_size);
    if (ret || read_size != frame_size) {
        if (!ret) ret = KERN_INVALID_ADDRESS;
        goto exit;
    }

    ret = mach_vm_write(task, new_rsp, (vm_offset_t)frame, (mach_msg_type_number_t)frame_size);
    if (ret) goto exit;

    state.__rsp = new_rsp;
    state.__rip = function;
#else
    /* Push a NOP function as a return address for alignment, followed by our call */
    uint64_t new_rsp = state.__rsp - sizeof(state.__rip) * 2;
    uint64_t stack[2] = {
        ret_addr,
        function,
    };
    uint8_t saved_stack[16];
    mach_vm_size_t read_size = 0;
    size_t frame_size = sizeof(stack);
    ret = mach_vm_read_overwrite(task, new_rsp, frame_size, (mach_vm_address_t)saved_stack, &read_size);
    if (ret || read_size != frame_size) {
        if (!ret) ret = KERN_INVALID_ADDRESS;
        goto exit;
    }
    ret = mach_vm_write(task, new_rsp, (vm_offset_t)&stack, (mach_msg_type_number_t)frame_size);
    if (ret) goto exit;
    state.__rsp = new_rsp;
#endif
    
    ret = thread_set_state_x86_64(task, thread, &state);
    if (ret) {
        mach_vm_write(task, new_rsp, (vm_offset_t)saved_stack, (mach_msg_type_number_t)frame_size);
        goto exit;
    }
    
exit:
    thread_resume(thread);
    return ret;
}

#ifndef __x86_64__
kern_return_t inject_call_to_thread_arm(mach_port_t task, mach_port_t thread, uint64_t function, uint64_t ret_addr)
{
    arm_thread_state64_t state;
    mach_msg_type_number_t size = ARM_THREAD_STATE64_COUNT;
    kern_return_t ret = KERN_SUCCESS;
    
    ret = thread_suspend(thread);
    if (ret) return ret;
    
    ret = thread_get_state(thread, ARM_THREAD_STATE64, (thread_state_t) &state, &size);
    if (ret) goto exit;
    
    thread_convert_thread_state(thread, THREAD_CONVERT_THREAD_STATE_TO_SELF, ARM_THREAD_STATE64, (thread_state_t)&state, size, (thread_state_t)&state, &size);

    /* Save PC to FP */
    __darwin_arm_thread_state64_set_fp(state, (void *)((uint64_t)state.__opaque_pc & 0xFFFFFFFFFFF));
    
    /* Update PC */
    __darwin_arm_thread_state64_set_pc_fptr(state, ptrauth_sign_unauthenticated((void *)function, ptrauth_key_function_pointer, 0));
    
    thread_convert_thread_state(thread, THREAD_CONVERT_THREAD_STATE_FROM_SELF, ARM_THREAD_STATE64, (thread_state_t)&state, size, (thread_state_t)&state, &size);
    ret = thread_set_state(thread, ARM_THREAD_STATE64, (thread_state_t) &state, size);
    if (ret) goto exit;
    
exit:
    thread_resume(thread);
    return ret;
}
#endif

#ifdef __x86_64__
kern_return_t inject_call_to_thread_i386(mach_port_t task, mach_port_t thread, uint32_t function, uint32_t ret_addr)
{
    x86_thread_state32_t state;
    mach_msg_type_number_t size = x86_THREAD_STATE32_COUNT;
    kern_return_t ret = KERN_SUCCESS;

    ret = thread_suspend(thread);
    if (ret) return ret;

    ret = thread_get_state(thread, x86_THREAD_STATE32, (thread_state_t) &state, &size);
    if (ret) goto exit;

    if (state.__esp & 3) {
        ret = KERN_INVALID_ADDRESS;
        goto exit;
    }

    /* Build the 4..16 byte aligned return sequence in one buffer, save the
       existing bytes first, write atomically, and roll back on thread_set_state failure. */
    uint32_t new_esp = state.__esp - sizeof(state.__eip);
    unsigned pad_count = 0;
    while ((new_esp & 0xF) != 0xC) {
        new_esp -= sizeof(state.__eip);
        pad_count++;
    }
    uint32_t frame[4];
    for (unsigned i = 0; i < pad_count; i++) frame[i] = ret_addr;
    frame[pad_count] = state.__eip;
    size_t frame_size = (pad_count + 1) * sizeof(uint32_t);

    uint8_t saved_stack[16];
    mach_vm_size_t read_size = 0;
    ret = mach_vm_read_overwrite(task, new_esp, frame_size, (mach_vm_address_t)saved_stack, &read_size);
    if (ret || read_size != frame_size) {
        if (!ret) ret = KERN_INVALID_ADDRESS;
        goto exit;
    }

    ret = mach_vm_write(task, new_esp, (vm_offset_t)frame, (mach_msg_type_number_t)frame_size);
    if (ret) goto exit;

    /* Update PC and SP */
    state.__esp = new_esp;
    state.__eip = function;
    ret = thread_set_state(thread, x86_THREAD_STATE32, (thread_state_t) &state, size);
    if (ret) {
        mach_vm_write(task, new_esp, (vm_offset_t)saved_stack, (mach_msg_type_number_t)frame_size);
        goto exit;
    }

exit:
    thread_resume(thread);
    return ret;
}
#endif

kern_return_t get_thread_port_for_task(mach_port_t task, mach_port_t *thread)
{
    thread_array_t thread_list = NULL;
    mach_msg_type_number_t thread_list_count = 0;
    kern_return_t ret = task_threads(task, &thread_list, &thread_list_count);
    if (ret) return ret;
    if (thread_list_count == 0) {
        if (thread_list) vm_deallocate(mach_task_self(), (vm_address_t) thread_list, 0);
        return KERN_FAILURE;
    }
    /* The first thread returned is the first thread created in the task, which is the main thread.
       This was verified in the kernel sources. */
    *thread = thread_list[0];
    for (unsigned i = 1; i < thread_list_count; i++) {
        mach_port_destroy(mach_task_self(), thread_list[i]);
    }
    vm_deallocate(mach_task_self(), (vm_address_t) thread_list, thread_list_count * sizeof(thread_list[0]));
    return KERN_SUCCESS;
}

static bool is_arm(mach_port_t task)
{
#ifdef __x86_64__
    return false;
#else
    pid_t pid;
    pid_for_task(task, &pid);
    int mib[] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid};
    
    struct kinfo_proc proc;
    size_t buf_size = sizeof(proc);

    if (sysctl(mib, sizeof(mib) / sizeof(mib[0]), &proc, &buf_size, NULL, 0) < 0) {
        perror("Failure calling sysctl");
        return false;
    }
    
    return !(proc.kp_proc.p_flag & P_TRANSLATED);
#endif
}

kern_return_t inject_stub_to_task(mach_port_t task, mach_vm_address_t *addr, mach_vm_address_t *ret_addr,
                                  mach_vm_size_t *alloc_size, const char *argument, bool is_arm, bool *is_32_bit)
{
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    struct task_dyld_info info;
    kern_return_t ret = task_info(task, TASK_DYLD_INFO, (task_info_t) &info, &count);
    if (ret) return ret;
    *is_32_bit = info.all_image_info_format == TASK_DYLD_ALL_IMAGE_INFO_32;
    
    uint8_t *code = NULL;
    size_t code_size = 0;
#ifdef __x86_64__
    if (*is_32_bit) {
        code_size = &injected_i386_end - &injected_i386_start + 1; // +1 for the injected ret instruction, for stack alignment
        code = alloca(code_size);
        memcpy(code, &injected_i386_start, code_size - 1);
        code[code_size - 1] = 0xc3; // ret;
        
        uint32_t dyld_magic = DYLD_MAGIC_32;
        *(uint32_t*) memmem(code, code_size, &dyld_magic, sizeof(dyld_magic)) = (uint32_t)info.all_image_info_addr;
        
        strcpy(memmem(code, code_size, ARGUMENT_MAGIC_STR, sizeof(ARGUMENT_MAGIC_STR)), argument);
    }
    else
#endif
#ifndef __x86_64__
    if (is_arm) {
        code_size = &injected_arm_end - &injected_arm_start;
        code = alloca(code_size);
        memcpy(code, &injected_arm_start, code_size);
        
        uint64_t dyld_magic = DYLD_MAGIC_64;
        *(uint64_t*) memmem(code, code_size, &dyld_magic, sizeof(dyld_magic)) = info.all_image_info_addr;
        
        strcpy(memmem(code, code_size, ARGUMENT_MAGIC_STR, sizeof(ARGUMENT_MAGIC_STR)), argument);
    }
    else
#endif
    {
        code_size = &injected_x86_64_end - &injected_x86_64_start + 1; // +1 for the injected ret instruction, for stack alignment
        code = alloca(code_size);
        memcpy(code, &injected_x86_64_start, code_size - 1);
        code[code_size - 1] = 0xc3; // ret;
        
        uint64_t dyld_magic = DYLD_MAGIC_64;
        *(uint64_t*) memmem(code, code_size, &dyld_magic, sizeof(dyld_magic)) = info.all_image_info_addr;
        
        strcpy(memmem(code, code_size, ARGUMENT_MAGIC_STR, sizeof(ARGUMENT_MAGIC_STR)), argument);
    }
    
    ret = mach_vm_allocate(task, addr, code_size, VM_FLAGS_ANYWHERE);
    if (ret) return ret;
    
    ret = mach_vm_write(task, *addr, (vm_offset_t) code, (mach_msg_type_number_t) code_size);
    if (ret) {
        mach_vm_deallocate(task, *addr, code_size);
        *addr = 0;
        return ret;
    }
    
    vm_prot_t prot = VM_PROT_READ | VM_PROT_EXECUTE;
#ifndef __x86_64__
    if (!is_arm) {
        prot |= VM_PROT_WRITE;
    }
#endif
    
    ret = vm_protect(task, *addr, code_size, FALSE, prot);
    if (ret) {
        mach_vm_deallocate(task, *addr, code_size);
        *addr = 0;
        return ret;
    }
    
    *ret_addr = *addr + code_size - 1;
    if (alloc_size) *alloc_size = code_size;
    
    return KERN_SUCCESS;
}

kern_return_t inject_to_task(mach_port_t task, const char *argument)
{
    mach_port_t thread;
    kern_return_t ret = KERN_SUCCESS;
    
    if ((ret = get_thread_port_for_task(task, &thread))) {
        return ret;
    }
    
    ret = inject_to_task_thread(task, thread, argument);
    mach_port_destroy(mach_task_self(), thread);
    return ret;
}

/* Mavericks port: inject_to_task, with the main thread's port given by the
   caller (and left to it): ports for the same thread share a name, so
   destroying one would take the caller's away too. */
kern_return_t inject_to_task_thread(mach_port_t task, mach_port_t thread, const char *argument)
{
    kern_return_t ret = KERN_SUCCESS;
    
    if (strlen(argument) + 1 > ARGUMENT_MAX_LENGTH) {
        return KERN_INVALID_ARGUMENT;
    }
    
    mach_vm_address_t code_addr = 0;
    mach_vm_address_t ret_addr = 0;
    mach_vm_size_t code_size = 0;
    bool is_32_bit = false;
    bool arm = is_arm(task);
    
    if ((ret = inject_stub_to_task(task, &code_addr, &ret_addr, &code_size, argument, arm, &is_32_bit))) {
        return ret;
    }
    
#ifndef __x86_64__
    if (arm) {
        ret = inject_call_to_thread_arm(task, thread, code_addr, ret_addr);
    }
#else
    if (is_32_bit) {
        ret = inject_call_to_thread_i386(task, thread, (uint32_t)code_addr, (uint32_t)ret_addr);
    }
#endif
    else {
        ret = inject_call_to_thread_x86_64(task, thread, code_addr, ret_addr);
    }
    
    if (ret) {
        mach_vm_deallocate(task, code_addr, code_size);
    }
    return ret;
}

/* Mavericks port: whether an image with this exact path is in the task's dyld
   image list (as dlopen records it: the path it was given). */
bool task_has_image(mach_port_t task, const char *path)
{
    struct task_dyld_info info;
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    if (task_info(task, TASK_DYLD_INFO, (task_info_t)&info, &count)) return false;
    bool is_32_bit = info.all_image_info_format == TASK_DYLD_ALL_IMAGE_INFO_32;

    /* dyld_all_image_infos starts { uint32_t version; uint32_t infoArrayCount; infoArray pointer }. */
    uint8_t header[16];
    mach_vm_size_t size = 0;
    if (mach_vm_read_overwrite(task, info.all_image_info_addr, sizeof(header), (mach_vm_address_t)header, &size)) return false;
    uint32_t image_count = *(uint32_t *)(header + 4);
    uint64_t images = is_32_bit ? *(uint32_t *)(header + 8) : *(uint64_t *)(header + 8);
    if (!images) return false;   /* dyld is changing the list */

    /* Each dyld_image_info: { load address, path, modification date }, pointer-sized. */
    size_t pointer_size = is_32_bit ? 4 : 8;
    size_t length = strlen(path) + 1;
    char name[length];
    for (uint32_t i = 0; i < image_count; i++) {
        uint64_t name_address = 0;
        if (mach_vm_read_overwrite(task, images + i * 3 * pointer_size + pointer_size, pointer_size,
                                   (mach_vm_address_t)&name_address, &size)) return false;
        if (!name_address) continue;
        if (mach_vm_read_overwrite(task, name_address, length, (mach_vm_address_t)name, &size)) continue;
        if (memcmp(name, path, length) == 0) return true;
    }
    return false;
}

/* Mavericks port: setuid/setgid processes (P_SUGID: what issetugid() reports
   in the process itself) are left alone, as dyld leaves them alone with
   DYLD_INSERT_LIBRARIES. Bundles have no business running with privileges the
   user doesn't have, and AppKit refuses to run in such processes: the first
   use of NSApplication or NSWindow logs "...is running setugid(), which is
   not allowed." and exits. A process like VMware Fusion's vmware-vmx (setuid
   root) links AppKit without using it, and a bundle loaded into it - any
   that touches NSWindow as it loads - kills it. The loader checks too.

   loginwindow is the exception: launchd starts it as root, and it takes on the
   user's effective ID as the user logs in, which sets P_SUGID. It is an
   application like any other, and AppKit makes its check once, in
   -[NSApplication init], before that. (See loginwindow.h.) */
static bool process_is_loginwindow(pid_t pid)
{
    char path[PROC_PIDPATHINFO_MAXSIZE] = "";
    return proc_pidpath(pid, path, sizeof(path)) > 0 && strcmp(path, LOGINWINDOW_PATH) == 0;
}

bool process_is_off_limits(pid_t pid)
{
    struct kinfo_proc info;
    size_t size = sizeof(info);
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, pid };
    if (sysctl(mib, 4, &info, &size, NULL, 0) != 0 || size == 0) return true;  /* unknown: leave it alone */
    return (info.kp_proc.p_flag & P_SUGID) != 0 && !process_is_loginwindow(pid);
}

/* Mavericks port: the thread that is checking in.

   launchservicesd injects when a process checks in (_LSApplicationCheckIn,
   command 500), before replying, so that the injected call runs at a known
   point: in the thread blocked waiting for that reply. An application checks
   in from its main thread, but not every process does - a view service (such
   as AppKit's save panel service) checks in from a background queue while its
   main thread idles in a run loop, and a call injected into the main thread
   there runs at whatever point it next wakes. So the call goes to the thread
   that is actually checking in: the one blocked in the kernel (waiting for
   the reply) with _LSApplicationCheckIn among its callers (found by walking its frame
   pointers; it is waited for if it hasn't blocked yet). If there is none,
   nothing is injected.

   _LSApplicationCheckIn's extent (from its symbol to the next function start,
   LC_FUNCTION_STARTS) is read once per architecture from LaunchServices on
   disk, as offsets; each process's copy is found in its dyld image list. */

#define LAUNCHSERVICES_PATH "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/LaunchServices.framework/Versions/A/LaunchServices"
#define LAUNCHSERVICES_SUFFIX "/LaunchServices.framework/Versions/A/LaunchServices"
#define COREFOUNDATION_PATH "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
#define LIBSYSTEM_KERNEL_PATH "/usr/lib/system/libsystem_kernel.dylib"

typedef struct { bool done, valid, has_uuid; uint64_t start, end; uint8_t uuid[16]; } function_range_t;

static uint64_t read_uleb128(const uint8_t **p, const uint8_t *end)
{
    uint64_t value = 0; int shift = 0;
    while (*p < end && shift < 64) {
        uint8_t byte = *(*p)++;
        value |= (uint64_t)(byte & 0x7f) << shift;
        shift += 7;
        if (!(byte & 0x80)) break;
    }
    return value;
}

/* Offsets of a symbol's first byte and of the next function's (from
   LC_FUNCTION_STARTS), relative to __TEXT, plus LC_UUID if present,
   in a Mach-O slice for `cpu`. */
static bool function_range_from_file(const char *path, const char *symbol_name, cpu_type_t cpu,
                                     uint64_t *start, uint64_t *end, bool *has_uuid, uint8_t uuid_out[16])
{
    bool found = false;
    *has_uuid = false;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); return false; }
    const uint8_t *file = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (file == MAP_FAILED) return false;
    size_t size = (size_t)st.st_size;

    /* The slice for this CPU type. */
    const uint8_t *slice = NULL;
    size_t slice_size = 0;
    if (size >= sizeof(struct fat_header) && OSSwapBigToHostInt32(((const struct fat_header *)file)->magic) == FAT_MAGIC) {
        uint32_t count = OSSwapBigToHostInt32(((const struct fat_header *)file)->nfat_arch);
        const struct fat_arch *arch = (const struct fat_arch *)(file + sizeof(struct fat_header));
        for (uint32_t i = 0; i < count && (const uint8_t *)(arch + i + 1) <= file + size; i++) {
            if ((cpu_type_t)OSSwapBigToHostInt32(arch[i].cputype) != cpu) continue;
            uint32_t offset = OSSwapBigToHostInt32(arch[i].offset), length = OSSwapBigToHostInt32(arch[i].size);
            if ((uint64_t)offset + length <= size) { slice = file + offset; slice_size = length; }
        }
    }
    else if (size >= sizeof(struct mach_header) && ((const struct mach_header *)file)->cputype == cpu) {
        slice = file; slice_size = size;
    }
    if (!slice || slice_size < sizeof(struct mach_header_64)) goto done;

    const struct mach_header *header = (const struct mach_header *)slice;
    bool is_64 = header->magic == MH_MAGIC_64;
    if (!is_64 && header->magic != MH_MAGIC) goto done;
    const uint8_t *command = slice + (is_64 ? sizeof(struct mach_header_64) : sizeof(struct mach_header));
    uint64_t text_address = 0, text_size = 0;
    const struct symtab_command *symtab = NULL;
    const struct linkedit_data_command *function_starts = NULL;
    bool have_text = false;
    for (uint32_t i = 0; i < header->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)command;
        if (command + sizeof(*lc) > slice + slice_size || lc->cmdsize < sizeof(*lc)
            || command + lc->cmdsize > slice + slice_size) goto done;
        if (lc->cmd == LC_SEGMENT_64 && is_64 && lc->cmdsize >= sizeof(struct segment_command_64)
            && strncmp(((const struct segment_command_64 *)lc)->segname, SEG_TEXT, 16) == 0) {
            text_address = ((const struct segment_command_64 *)lc)->vmaddr; text_size = ((const struct segment_command_64 *)lc)->vmsize; have_text = true;
        }
        else if (lc->cmd == LC_SEGMENT && !is_64 && lc->cmdsize >= sizeof(struct segment_command)
                 && strncmp(((const struct segment_command *)lc)->segname, SEG_TEXT, 16) == 0) {
            text_address = ((const struct segment_command *)lc)->vmaddr; text_size = ((const struct segment_command *)lc)->vmsize; have_text = true;
        }
        else if (lc->cmd == LC_SYMTAB && lc->cmdsize >= sizeof(struct symtab_command)) symtab = (const struct symtab_command *)lc;
        else if (lc->cmd == LC_FUNCTION_STARTS && lc->cmdsize >= sizeof(struct linkedit_data_command)) function_starts = (const struct linkedit_data_command *)lc;
        else if (lc->cmd == LC_UUID && lc->cmdsize >= sizeof(struct uuid_command)) {
            memcpy(uuid_out, ((const struct uuid_command *)lc)->uuid, 16);
            *has_uuid = true;
        }
        command += lc->cmdsize;
    }
    if (!have_text || !symtab || !function_starts) goto done;
    if ((uint64_t)symtab->stroff + symtab->strsize > slice_size
        || (uint64_t)symtab->symoff + (uint64_t)symtab->nsyms * (is_64 ? sizeof(struct nlist_64) : sizeof(struct nlist)) > slice_size
        || (uint64_t)function_starts->dataoff + function_starts->datasize > slice_size) goto done;

    /* The symbol (excluding STAB entries, whose low bits can equal N_SECT). */
    const char *strings = (const char *)slice + symtab->stroff;
    size_t sym_len = strlen(symbol_name);
    uint64_t symbol = 0;
    for (uint32_t i = 0; i < symtab->nsyms; i++) {
        uint32_t strx; uint8_t type; uint64_t value;
        if (is_64) { const struct nlist_64 *n = (const struct nlist_64 *)(slice + symtab->symoff) + i; strx = n->n_un.n_strx; type = n->n_type; value = n->n_value; }
        else { const struct nlist *n = (const struct nlist *)(slice + symtab->symoff) + i; strx = n->n_un.n_strx; type = n->n_type; value = n->n_value; }
        if ((type & N_STAB) || (type & N_TYPE) != N_SECT || strx >= symtab->strsize) continue;
        size_t avail = symtab->strsize - strx;
        if (avail > sym_len && memcmp(strings + strx, symbol_name, sym_len + 1) == 0) { symbol = value; break; }
    }
    if (!symbol) goto done;

    /* The function start after it (or the end of __TEXT). */
    const uint8_t *p = slice + function_starts->dataoff, *p_end = p + function_starts->datasize;
    uint64_t address = text_address;
    bool at_symbol = false;
    uint64_t next = text_address + text_size;
    while (p < p_end) {
        uint64_t delta = read_uleb128(&p, p_end);
        if (!delta) break;
        address += delta;
        if (at_symbol) { next = address; break; }
        if (address == symbol) at_symbol = true;
    }
    if (!at_symbol || symbol < text_address || next <= symbol) goto done;
    *start = symbol - text_address;
    *end = next - text_address;
    found = true;

done:
    munmap((void *)file, size);
    return found;
}

static bool cached_function_range(pthread_mutex_t *lock, function_range_t cache[2],
                                  const char *path, const char *symbol_name,
                                  bool is_32_bit, function_range_t *out)
{
    pthread_mutex_lock(lock);
    function_range_t *range = &cache[is_32_bit ? 1 : 0];
    if (!range->done) {
        range->valid = function_range_from_file(path, symbol_name, is_32_bit ? CPU_TYPE_I386 : CPU_TYPE_X86_64,
                                                &range->start, &range->end, &range->has_uuid, range->uuid);
        range->done = true;
    }
    *out = *range;
    pthread_mutex_unlock(lock);
    return out->valid;
}

/* Read LC_UUID from a mapped Mach-O image header in `task`. */
bool task_image_uuid(mach_port_t task, uint64_t image_base, bool is_32_bit, uint8_t uuid_out[16])
{
    struct mach_header_64 hdr;
    size_t hdr_size = is_32_bit ? sizeof(struct mach_header) : sizeof(struct mach_header_64);
    mach_vm_size_t got = 0;
    if (mach_vm_read_overwrite(task, image_base, hdr_size, (mach_vm_address_t)&hdr, &got) || got != hdr_size) return false;
    if (is_32_bit ? (hdr.magic != MH_MAGIC) : (hdr.magic != MH_MAGIC_64)) return false;
    if (hdr.sizeofcmds == 0 || hdr.sizeofcmds > 65536) return false;

    uint8_t *cmds = malloc(hdr.sizeofcmds);
    if (!cmds) return false;
    bool found = false;
    if (mach_vm_read_overwrite(task, image_base + hdr_size, hdr.sizeofcmds, (mach_vm_address_t)cmds, &got) == KERN_SUCCESS
        && got == hdr.sizeofcmds) {
        uint32_t offset = 0;
        for (uint32_t i = 0; i < hdr.ncmds; i++) {
            if (hdr.sizeofcmds - offset < sizeof(struct load_command)) break;
            struct load_command lc;
            memcpy(&lc, cmds + offset, sizeof(lc));
            if (lc.cmdsize < sizeof(struct load_command) || (lc.cmdsize & 3) != 0 || lc.cmdsize > hdr.sizeofcmds - offset) break;
            if (lc.cmd == LC_UUID && lc.cmdsize >= sizeof(struct uuid_command)) {
                struct uuid_command uc;
                memcpy(&uc, cmds + offset, sizeof(uc));
                memcpy(uuid_out, uc.uuid, 16);
                found = true;
                break;
            }
            offset += lc.cmdsize;
        }
    }
    free(cmds);
    return found;
}

typedef enum { UUID_MATCH, UUID_MISMATCH, UUID_UNREADABLE } uuid_match_t;

static uuid_match_t mapped_image_matches_uuid(mach_port_t task, uint64_t image_base, bool is_32_bit, const function_range_t *r)
{
    if (!r->has_uuid) return UUID_MATCH;
    uint8_t mapped[16];
    if (!task_image_uuid(task, image_base, is_32_bit, mapped)) return UUID_UNREADABLE;
    return memcmp(mapped, r->uuid, 16) == 0 ? UUID_MATCH : UUID_MISMATCH;
}

/* Where a matching image is loaded in `task` (exact path or suffix match). */
static bool task_image_address(mach_port_t task, const char *match, bool exact, bool *is_32_bit, uint64_t *address)
{
    struct task_dyld_info info;
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    if (task_info(task, TASK_DYLD_INFO, (task_info_t)&info, &count)) return false;
    *is_32_bit = info.all_image_info_format == TASK_DYLD_ALL_IMAGE_INFO_32;
    uint8_t header[16];
    mach_vm_size_t size = 0;
    if (mach_vm_read_overwrite(task, info.all_image_info_addr, sizeof(header), (mach_vm_address_t)header, &size)) return false;
    uint32_t image_count = *(uint32_t *)(header + 4);
    uint64_t images = *is_32_bit ? *(uint32_t *)(header + 8) : *(uint64_t *)(header + 8);
    if (!images) return false;
    size_t pointer_size = *is_32_bit ? 4 : 8, match_length = strlen(match);
    for (uint32_t i = 0; i < image_count; i++) {
        uint64_t entry[2] = { 0, 0 };   /* load address, path */
        uint8_t raw[16];
        if (mach_vm_read_overwrite(task, images + i * 3 * pointer_size, 2 * pointer_size, (mach_vm_address_t)raw, &size)) return false;
        if (*is_32_bit) { entry[0] = *(uint32_t *)raw; entry[1] = *(uint32_t *)(raw + 4); }
        else { entry[0] = *(uint64_t *)raw; entry[1] = *(uint64_t *)(raw + 8); }
        if (!entry[1]) continue;
        /* Read the path, falling back to the end of its page if 1024 bytes crosses into unmapped memory. */
        char path[1025];
        mach_vm_size_t got = 0;
        mach_vm_size_t to_page_end = PAGE_SIZE - (entry[1] & (PAGE_SIZE - 1));
        if (to_page_end > 1024) to_page_end = 1024;
        if (mach_vm_read_overwrite(task, entry[1], 1024, (mach_vm_address_t)path, &got)
            && (to_page_end == 1024
                || mach_vm_read_overwrite(task, entry[1], to_page_end, (mach_vm_address_t)path, &got))) continue;
        path[got] = 0;
        size_t length = strnlen(path, sizeof(path));
        if (exact) {
            if (length == match_length && strcmp(path, match) == 0) { *address = entry[0]; return true; }
        }
        else if (length >= match_length && strcmp(path + length - match_length, match) == 0) {
            *address = entry[0]; return true;
        }
    }
    return false;
}

/* Whether one of the thread's callers (by its frame pointers) is in [start, end). */
static bool thread_has_caller_in(mach_port_t task, mach_port_t thread, uint64_t start, uint64_t end)
{
    x86_thread_state_t state;
    mach_msg_type_number_t count = x86_THREAD_STATE_COUNT;
    if (thread_get_state(thread, x86_THREAD_STATE, (thread_state_t)&state, &count)) return false;
    bool is_64 = state.tsh.flavor == x86_THREAD_STATE64;
    if (!is_64 && state.tsh.flavor != x86_THREAD_STATE32) return false;
    uint64_t frame = is_64 ? state.uts.ts64.__rbp : state.uts.ts32.__ebp;
    size_t pointer_size = is_64 ? 8 : 4;
    for (int depth = 0; depth < 64 && frame && !(frame & (pointer_size - 1)); depth++) {
        uint8_t raw[16];
        mach_vm_size_t size = 0;
        if (mach_vm_read_overwrite(task, frame, 2 * pointer_size, (mach_vm_address_t)raw, &size) || size != 2 * pointer_size) return false;
        uint64_t next = is_64 ? *(uint64_t *)raw : *(uint32_t *)raw;
        uint64_t return_address = is_64 ? *(uint64_t *)(raw + 8) : *(uint32_t *)(raw + 4);
        if (return_address > start && return_address <= end) return true;   /* a return address follows its call */
        if (next <= frame) return false;   /* frames go up the stack */
        frame = next;
    }
    return false;
}

/* Whether the thread is blocked in the kernel - as the one checking in is,
   waiting for launchservicesd's reply (in semaphore_wait_trap, under
   xpc_connection_send_message_with_reply_sync), or an idle main thread
   waiting in mach_msg_trap inside __CFRunLoopServiceMachPort. */
static bool thread_is_blocked(mach_port_t thread)
{
    thread_basic_info_data_t info;
    mach_msg_type_number_t count = THREAD_BASIC_INFO_COUNT;
    if (thread_info(thread, THREAD_BASIC_INFO, (thread_info_t)&info, &count)) return false;
    return info.run_state == TH_STATE_WAITING;
}

/* Mavericks port: pre-resolve image addresses and function extents for
   thread_is_idle_in_run_loop before suspending the target thread, so the
   target is never held frozen across disk I/O or dyld image scanning. */
static pthread_mutex_t idle_ranges_lock = PTHREAD_MUTEX_INITIALIZER;
static function_range_t service_port_ranges[2];   /* [0] x86_64, [1] i386 */
static function_range_t mach_msg_trap_ranges[2];  /* [0] x86_64, [1] i386 */
static bool idle_lookup_logged[2];
static bool idle_uuid_logged[2];

bool prepare_run_loop_idle_check(mach_port_t task, run_loop_idle_context_t *ctx)
{
    memset(ctx, 0, sizeof(*ctx));
    bool cf_32 = false, kernel_32 = false;
    uint64_t cf_base = 0, kernel_base = 0;
    if (!task_image_address(task, COREFOUNDATION_PATH, true, &cf_32, &cf_base)) return false;
    if (!task_image_address(task, LIBSYSTEM_KERNEL_PATH, true, &kernel_32, &kernel_base)) return false;
    if (cf_32 != kernel_32) return false;

    function_range_t service_port, mach_msg_trap;
    bool sp_ok = cached_function_range(&idle_ranges_lock, service_port_ranges,
                                       COREFOUNDATION_PATH, "___CFRunLoopServiceMachPort",
                                       cf_32, &service_port);
    bool km_ok = cached_function_range(&idle_ranges_lock, mach_msg_trap_ranges,
                                       LIBSYSTEM_KERNEL_PATH, "_mach_msg_trap",
                                       cf_32, &mach_msg_trap);
    if (!sp_ok || !km_ok) {
        pthread_mutex_lock(&idle_ranges_lock);
        if (!idle_lookup_logged[cf_32 ? 1 : 0]) {
            idle_lookup_logged[cf_32 ? 1 : 0] = true;
            syslog(LOG_ERR, "MIP: could not resolve %s for %s; run-loop idle check unavailable for this arch",
                   !sp_ok ? "___CFRunLoopServiceMachPort" : "_mach_msg_trap",
                   cf_32 ? "i386" : "x86_64");
        }
        pthread_mutex_unlock(&idle_ranges_lock);
        return false;
    }

    uuid_match_t cf_uuid = mapped_image_matches_uuid(task, cf_base, cf_32, &service_port);
    uuid_match_t km_uuid = mapped_image_matches_uuid(task, kernel_base, cf_32, &mach_msg_trap);
    if (cf_uuid != UUID_MATCH || km_uuid != UUID_MATCH) {
        if (cf_uuid == UUID_MISMATCH || km_uuid == UUID_MISMATCH) {
            pthread_mutex_lock(&idle_ranges_lock);
            if (!idle_uuid_logged[cf_32 ? 1 : 0]) {
                idle_uuid_logged[cf_32 ? 1 : 0] = true;
                syslog(LOG_ERR, "MIP: mapped %s LC_UUID does not match on-disk image for %s; refusing run-loop idle check",
                       cf_uuid == UUID_MISMATCH ? "CoreFoundation" : "libsystem_kernel.dylib",
                       cf_32 ? "i386" : "x86_64");
            }
            pthread_mutex_unlock(&idle_ranges_lock);
        }
        return false;
    }

    ctx->valid = true;
    ctx->is_32_bit = cf_32;
    ctx->mach_msg_trap_start = kernel_base + mach_msg_trap.start;
    ctx->mach_msg_trap_end = kernel_base + mach_msg_trap.end;
    ctx->service_port_start = cf_base + service_port.start;
    ctx->service_port_end = cf_base + service_port.end;
    return true;
}

/* Mavericks port: whether a suspended thread is genuinely idle in its
   CFRunLoop - waiting in the kernel inside mach_msg_trap whose immediate
   caller (mach_msg's return address) is inside __CFRunLoopServiceMachPort.

   Checking only the mach_msg_trap syscall register is not enough: an active
   callback can hold a non-recursive lock (such as CarbonCore's _CSCheckFix
   mutex) across a synchronous Mach RPC (_scsclient_CacheableControl), or
   __CFRunLoopServiceMachPort can call realloc/free. Requiring TH_STATE_WAITING,
   PC inside _mach_msg_trap, and the direct frame's return address inside
   __CFRunLoopServiceMachPort excludes both in-flight RPCs and allocator calls. */
bool thread_is_idle_in_run_loop(mach_port_t task, mach_port_t thread, const run_loop_idle_context_t *ctx)
{
    if (!ctx || !ctx->valid) return false;
    if (!thread_is_blocked(thread)) return false;

    x86_thread_state_t state;
    mach_msg_type_number_t count = x86_THREAD_STATE_COUNT;
    if (thread_get_state(thread, x86_THREAD_STATE, (thread_state_t)&state, &count)) return false;

    bool is_64 = state.tsh.flavor == x86_THREAD_STATE64;
    if (is_64) {
        if (ctx->is_32_bit) return false;
        if (state.uts.ts64.__rax != 0x100001f) return false;   /* SYSCALL_CLASS_MACH | 31 */
    }
    else if (state.tsh.flavor == x86_THREAD_STATE32) {
        if (!ctx->is_32_bit) return false;
        if (state.uts.ts32.__eax != (uint32_t)-31) return false;
    }
    else {
        return false;
    }

    uint64_t ip = is_64 ? state.uts.ts64.__rip : state.uts.ts32.__eip;
    if (ip < ctx->mach_msg_trap_start || ip >= ctx->mach_msg_trap_end) return false;

    /* mach_msg_trap is a leaf; rbp/ebp points to mach_msg's frame, whose saved
       return address must lie directly inside __CFRunLoopServiceMachPort. */
    uint64_t frame = is_64 ? state.uts.ts64.__rbp : state.uts.ts32.__ebp;
    size_t pointer_size = is_64 ? 8 : 4;
    if (!frame || (frame & (pointer_size - 1))) return false;
    uint8_t raw[16];
    mach_vm_size_t size = 0;
    if (mach_vm_read_overwrite(task, frame, 2 * pointer_size, (mach_vm_address_t)raw, &size) || size != 2 * pointer_size) return false;
    uint64_t return_address = is_64 ? *(uint64_t *)(raw + 8) : *(uint32_t *)(raw + 4);
    return return_address > ctx->service_port_start && return_address <= ctx->service_port_end;
}

static pthread_mutex_t check_in_ranges_lock = PTHREAD_MUTEX_INITIALIZER;
static function_range_t check_in_ranges[2];    /* [0] x86_64, [1] i386 */

bool find_check_in_thread(mach_port_t task, mach_port_t *thread_out, const char **why)
{
    bool is_32_bit = false;
    uint64_t launchservices = 0;
    if (!task_image_address(task, LAUNCHSERVICES_SUFFIX, false, &is_32_bit, &launchservices)) {
        *why = "LaunchServices not found in its images";
        return false;
    }

    function_range_t r;
    if (!cached_function_range(&check_in_ranges_lock, check_in_ranges,
                               LAUNCHSERVICES_PATH, "__LSApplicationCheckIn",
                               is_32_bit, &r)) {
        *why = "_LSApplicationCheckIn not found in LaunchServices";
        return false;
    }
    uuid_match_t ls_uuid = mapped_image_matches_uuid(task, launchservices, is_32_bit, &r);
    if (ls_uuid != UUID_MATCH) {
        *why = ls_uuid == UUID_MISMATCH ? "LaunchServices LC_UUID does not match on-disk image"
                                        : "LaunchServices header could not be read";
        return false;
    }

    /* The thread sends its check-in, then waits for the reply - and the
       check-in can reach us in between, while it is still running. It can't
       go on without the reply, so it is waited for: the threads are looked at
       again every 0.1 ms, for up to 100 ms. */
    mach_port_t found = MACH_PORT_NULL;
    unsigned in_check_in = 0;   /* (at the last look) threads with it among their callers, blocked or not */
    for (int attempt = 0; attempt < 1000 && found == MACH_PORT_NULL; attempt++) {
        in_check_in = 0;
        if (attempt) usleep(100);
        thread_array_t threads = NULL;
        mach_msg_type_number_t thread_count = 0;
        if (task_threads(task, &threads, &thread_count)) {
            *why = "its threads could not be listed";
            return false;
        }
        /* The main thread (the first) first: an application's. */
        for (mach_msg_type_number_t i = 0; i < thread_count; i++) {
            if (found == MACH_PORT_NULL && thread_has_caller_in(task, threads[i], launchservices + r.start, launchservices + r.end)) {
                in_check_in++;
                if (!thread_is_blocked(threads[i])) {
                    mach_port_deallocate(mach_task_self(), threads[i]);
                    continue;
                }
                found = threads[i];
                continue;
            }
            mach_port_deallocate(mach_task_self(), threads[i]);
        }
        vm_deallocate(mach_task_self(), (vm_address_t)threads, thread_count * sizeof(threads[0]));
    }
    if (found == MACH_PORT_NULL) {
        *why = in_check_in ? "a thread in _LSApplicationCheckIn didn't block within 100 ms"
                           : "no thread is in _LSApplicationCheckIn";
        return false;
    }
    *thread_out = found;
    return true;
}
