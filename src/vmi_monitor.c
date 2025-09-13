#include "vmi_monitor.h"

vmi_instance_t vmi;
int interrupted = 0;

void cleanup_monitor(vmi_instance_t vmi) {
    printf("\nCleaning up VMI resources...\n");
    vmi_destroy(vmi);
}

void close_handler(int sig) {
    interrupted = 1;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        printf("Usage: %s <vm_name> [options]\n", argv[0]);
        printf("Options:\n");
        printf("  --monitor    Enable continuous monitoring\n");
        printf("  --syscalls   Show syscall table\n");
        printf("  --rootkit    Run rootkit detection\n");
        return 1;
    }

    char *vm_name = argv[1];
    int monitor_mode = 0;
    int show_syscalls = 0;
    int detect_rootkit_flag = 0;

    // Parse arguments
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--monitor") == 0) {
            monitor_mode = 1;
        } else if (strcmp(argv[i], "--syscalls") == 0) {
            show_syscalls = 1;
        } else if (strcmp(argv[i], "--rootkit") == 0) {
            detect_rootkit_flag = 1;
        }
    }

    // Initialize VMI
    status_t status = vmi_init(&vmi, VMI_XEN | VMI_KVM, vm_name);
    if (VMI_SUCCESS != status) {
        printf("Failed to init VMI for VM: %s\n", vm_name);
        printf("Make sure the VM is running and KVMI is configured.\n");
        return 1;
    }

    printf("VMI initialized for VM: %s\n", vm_name);

    // Print OS type
    os_t os = vmi_get_ostype(vmi);
    if (os == VMI_OS_LINUX) {
        printf("OS: Linux\n");
    } else if (os == VMI_OS_WINDOWS) {
        printf("OS: Windows\n");
    } else {
        printf("OS: Unknown\n");
    }

    // Set up signal handler
    signal(SIGINT, close_handler);

    if (monitor_mode) {
        printf("Starting continuous monitoring mode...\n");
        printf("Press Ctrl+C to stop\n");

        while (!interrupted) {
            print_process_list(vmi);

            if (show_syscalls) {
                setup_syscall_monitoring(vmi);
            }

            if (detect_rootkit_flag) {
                detect_rootkit(vmi);
            }

            sleep(5); // Monitor every 5 seconds
        }
    } else {
        // Single run mode
        print_process_list(vmi);

        if (show_syscalls) {
            setup_syscall_monitoring(vmi);
        }

        if (detect_rootkit_flag) {
            detect_rootkit(vmi);
        }
    }

    cleanup_monitor(vmi);
    printf("VMI monitoring completed.\n");
    return 0;
}