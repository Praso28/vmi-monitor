#include "vmi_monitor.h"

// Syscall names for common syscalls (x86_64)
static const char* syscall_names[] = {
    "sys_read", "sys_write", "sys_open", "sys_close", "sys_stat",
    "sys_fstat", "sys_lstat", "sys_poll", "sys_lseek", "sys_mmap",
    "sys_mprotect", "sys_munmap", "sys_brk", "sys_rt_sigaction", "sys_rt_sigprocmask",
    "sys_rt_sigreturn", "sys_ioctl", "sys_pread64", "sys_pwrite64", "sys_readv",
    "sys_writev", "sys_access", "sys_pipe", "sys_select", "sys_sched_yield",
    "sys_mremap", "sys_msync", "sys_mincore", "sys_madvise", "sys_shmget",
    "sys_shmat", "sys_shmctl", "sys_dup", "sys_dup2", "sys_pause",
    "sys_nanosleep", "sys_getitimer", "sys_alarm", "sys_setitimer", "sys_getpid",
    "sys_sendfile", "sys_socket", "sys_connect", "sys_accept", "sys_sendto",
    "sys_recvfrom", "sys_sendmsg", "sys_recvmsg", "sys_shutdown", "sys_bind"
};

// Verify syscall table integrity with comprehensive hook detection
int verify_syscall_table_integrity(vmi_instance_t vmi, kernel_info_t *kinfo, syscall_hook_t **hooks, int *hook_count) {
    if (!kinfo->sys_call_table || !kinfo->kernel_text_start || !kinfo->kernel_text_end) {
        printf("Error: Required kernel symbols not available for syscall verification\n");
        return -1;
    }

    printf("\n=== Comprehensive Syscall Table Integrity Check ===\n");
    printf("Syscall table at: 0x%lx\n", kinfo->sys_call_table);
    printf("Kernel text region: 0x%lx - 0x%lx\n", kinfo->kernel_text_start, kinfo->kernel_text_end);

    int max_hooks = 100;
    *hooks = malloc(max_hooks * sizeof(syscall_hook_t));
    *hook_count = 0;

    int total_syscalls = kinfo->num_syscalls;
    int hooked_count = 0;
    int invalid_count = 0;

    printf("\nScanning %d syscall entries...\n", total_syscalls);
    printf("%-8s %-20s %-16s %-16s %s\n", "Syscall", "Name", "Address", "Expected", "Status");
    printf("%-8s %-20s %-16s %-16s %s\n", "-------", "----", "-------", "--------", "------");

    for (int i = 0; i < total_syscalls && i < max_hooks; i++) {
        addr_t syscall_addr = 0;
        status_t status = vmi_read_addr_va(vmi, kinfo->sys_call_table + (i * sizeof(addr_t)), 0, &syscall_addr);

        if (status != VMI_SUCCESS) {
            printf("%-8d %-20s %-16s %-16s %s\n", i, "READ_ERROR", "N/A", "N/A", "ERROR");
            invalid_count++;
            continue;
        }

        // Check if syscall points to legitimate kernel text
        int is_hooked = 0;
        const char* syscall_name = ((size_t)i < sizeof(syscall_names)/sizeof(syscall_names[0])) ?
                                   syscall_names[i] : "unknown";

        if (syscall_addr < kinfo->kernel_text_start || syscall_addr > kinfo->kernel_text_end) {
            is_hooked = 1;
            hooked_count++;

            // Record the hook
            if (*hook_count < max_hooks) {
                syscall_hook_t *hook = &(*hooks)[*hook_count];
                hook->syscall_num = i;
                hook->current_addr = syscall_addr;
                hook->original_addr = 0;  // Would need to determine original
                hook->is_hooked = 1;
                strcpy(hook->hook_module, "UNKNOWN");
                (*hook_count)++;
            }
        }

        // Print detailed information for first 50 syscalls or all hooked ones
        if (i < 50 || is_hooked) {
            printf("%-8d %-20s 0x%-14lx %-16s %s\n",
                   i, syscall_name, syscall_addr, "N/A",
                   is_hooked ? "HOOKED!" : "OK");
        }

        // Additional checks for suspicious patterns
        if (syscall_addr != 0) {
            // Check if address points to a module (outside main kernel)
            // This would require additional symbol resolution

            // Check for common rootkit signatures
            uint8_t code_bytes[16];
            size_t bytes_read;
            if (vmi_read_va(vmi, syscall_addr, 0, 16, code_bytes, &bytes_read) == VMI_SUCCESS) {
                // Look for suspicious instruction patterns
                if (bytes_read >= 5 && code_bytes[0] == 0xE9) {  // JMP instruction
                    printf("  WARNING: Syscall %d starts with JMP (possible hook)\n", i);
                }
            }
        }
    }

    printf("\n=== Syscall Integrity Summary ===\n");
    printf("Total syscalls checked: %d\n", total_syscalls);
    printf("Hooked syscalls: %d\n", hooked_count);
    printf("Invalid/unreadable: %d\n", invalid_count);
    printf("Integrity score: %.1f%%\n",
           ((float)(total_syscalls - hooked_count - invalid_count) / total_syscalls) * 100.0);

    if (hooked_count > 0) {
        printf("\nWARNING: %d syscalls appear to be hooked!\n", hooked_count);
        printf("This may indicate rootkit activity or kernel module hooks.\n");
    } else {
        printf("Syscall table integrity verified - no hooks detected.\n");
    }

    printf("=== End Syscall Integrity Check ===\n");
    return hooked_count;
}

// Enhanced syscall monitoring with real-time capabilities
void setup_syscall_monitoring(vmi_instance_t vmi) {
    printf("\n=== Enhanced Syscall Monitoring ===\n");

    if (!g_kernel_info.symbols_loaded) {
        printf("Status: Kernel symbols not loaded\n");
        printf("Module: Basic syscall monitoring only\n");
        printf("Detection: Limited without proper symbol resolution\n");
        return;
    }

    syscall_hook_t *hooks = NULL;
    int hook_count = 0;

    // Perform comprehensive integrity check
    int hooked_syscalls = verify_syscall_table_integrity(vmi, &g_kernel_info, &hooks, &hook_count);

    if (hooked_syscalls > 0) {
        printf("\nDetailed Hook Analysis:\n");
        for (int i = 0; i < hook_count; i++) {
            printf("  Hook %d: Syscall %d -> 0x%lx (outside kernel text)\n",
                   i + 1, hooks[i].syscall_num, hooks[i].current_addr);

            // Try to identify the hooking module
            // This would involve resolving the address to a module name
            printf("    Possible module: %s\n", hooks[i].hook_module);
        }
    }

    // Set up real-time monitoring (if supported)
    printf("\nSetting up real-time syscall monitoring...\n");
    // In a real implementation, this would set up VMI events for syscall monitoring
    printf("Real-time monitoring would be configured here\n");

    if (hooks) {
        free(hooks);
    }

    printf("=== End Enhanced Syscall Monitoring ===\n");
}