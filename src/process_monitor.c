#include "vmi_monitor.h"

void print_process_list(vmi_instance_t vmi) {
    addr_t list_head = 0, next_list_entry = 0;
    addr_t current_process = 0;
    char *procname = NULL;
    vmi_pid_t pid = 0;
    status_t status;

    // Get the head of the process list
    if (VMI_OS_LINUX == vmi_get_ostype(vmi)) {
        // For Linux, init_task is the head
        status = vmi_translate_ksym2v(vmi, "init_task", &list_head);
        if (VMI_SUCCESS != status) {
            printf("Failed to find init_task\n");
            return;
        }
    }

    printf("\n=== Process List ===\n");

    // Walk the process list
    current_process = list_head;
    int count = 0;
    do {
        // Read process name
        procname = vmi_read_str_va(vmi, current_process + vmi_get_offset(vmi, "linux_tasks") + vmi_get_offset(vmi, "linux_name"), 0);
        if (procname) {
            // Read PID
            vmi_read_32_va(vmi, current_process + vmi_get_offset(vmi, "linux_pid"), 0, &pid);
            printf("PID: %d, Name: %s\n", pid, procname);
            free(procname);
            count++;
        }

        // Get next process
        status = vmi_read_addr_va(vmi, current_process + vmi_get_offset(vmi, "linux_tasks") + sizeof(addr_t), 0, &next_list_entry);
        if (VMI_SUCCESS != status) {
            break;
        }

        current_process = next_list_entry - vmi_get_offset(vmi, "linux_tasks");

        // Safety check to prevent infinite loop
        if (count > 1000) {
            printf("Process list too long, stopping...\n");
            break;
        }
    } while (current_process != list_head && current_process != 0);

    printf("Total processes found: %d\n", count);
    printf("=== End Process List ===\n");
}