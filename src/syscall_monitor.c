#include "vmi_monitor.h"

void setup_syscall_monitoring(vmi_instance_t vmi) {
    addr_t sys_call_table_addr = 0;
    status_t status;

    // Find sys_call_table address
    status = vmi_translate_ksym2v(vmi, "sys_call_table", &sys_call_table_addr);
    if (VMI_SUCCESS != status) {
        printf("Failed to find sys_call_table\n");
        return;
    }

    printf("Syscall table found at: 0x%" PRIx64 "\n", sys_call_table_addr);

    // Read first few syscall entries
    printf("\n=== Syscall Table Entries ===\n");
    for (int i = 0; i < 10; i++) {
        addr_t syscall_addr = 0;
        status = vmi_read_addr_va(vmi, sys_call_table_addr + (i * sizeof(addr_t)), 0, &syscall_addr);
        if (VMI_SUCCESS == status) {
            printf("Syscall %d: 0x%" PRIx64 "\n", i, syscall_addr);
        }
    }
    printf("=== End Syscall Table ===\n");
}