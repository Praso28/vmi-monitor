#include "vmi_monitor.h"

void detect_rootkit(vmi_instance_t vmi) {
    addr_t sys_call_table_addr = 0;
    status_t status;

    status = vmi_translate_ksym2v(vmi, "sys_call_table", &sys_call_table_addr);
    if (VMI_SUCCESS != status) {
        printf("Failed to find sys_call_table for rootkit detection\n");
        return;
    }

    printf("\n=== Rootkit Detection ===\n");

    // Check if syscall table entries are in kernel text area
    addr_t kernel_start = 0, kernel_end = 0;
    status = vmi_translate_ksym2v(vmi, "_text", &kernel_start);
    status |= vmi_translate_ksym2v(vmi, "_etext", &kernel_end);

    if (VMI_SUCCESS == status) {
        printf("Kernel text area: 0x%" PRIx64 " - 0x%" PRIx64 "\n", kernel_start, kernel_end);

        // Check first few syscalls
        for (int i = 0; i < 5; i++) {
            addr_t syscall_addr = 0;
            status = vmi_read_addr_va(vmi, sys_call_table_addr + (i * sizeof(addr_t)), 0, &syscall_addr);
            if (VMI_SUCCESS == status) {
                if (syscall_addr < kernel_start || syscall_addr > kernel_end) {
                    printf("WARNING: Syscall %d points outside kernel text! (0x%" PRIx64 ")\n", i, syscall_addr);
                } else {
                    printf("Syscall %d OK: 0x%" PRIx64 "\n", i, syscall_addr);
                }
            }
        }
    }

    printf("=== End Rootkit Detection ===\n");
}