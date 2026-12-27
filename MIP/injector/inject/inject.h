#include <mach/mach_types.h>
kern_return_t inject_to_task(mach_port_t task, const char *argument);
kern_return_t inject_to_task_thread(mach_port_t task, mach_port_t thread, const char *argument);
kern_return_t get_thread_port_for_task(mach_port_t task, mach_port_t *thread);

/* Mavericks port: used by `inject` to verify and catch up (see inject.c). */
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>
typedef struct {
    bool valid;
    bool is_32_bit;
    uint64_t mach_msg_trap_start;
    uint64_t mach_msg_trap_end;
    uint64_t service_port_start;
    uint64_t service_port_end;
} run_loop_idle_context_t;

bool task_has_image(mach_port_t task, const char *path);
bool process_is_off_limits(pid_t pid);
bool task_image_uuid(mach_port_t task, uint64_t image_base, bool is_32_bit, uint8_t uuid_out[16]);
bool prepare_run_loop_idle_check(mach_port_t task, run_loop_idle_context_t *ctx);
bool thread_is_idle_in_run_loop(mach_port_t task, mach_port_t thread, const run_loop_idle_context_t *ctx);
bool find_check_in_thread(mach_port_t task, mach_port_t *thread, const char **why);
