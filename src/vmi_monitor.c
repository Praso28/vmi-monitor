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
        printf("VMI Monitor - Virtual Machine Introspection Malware Detector\n");
        printf("Usage: %s <vm_name> [options]\n", argv[0]);
        printf("Options:\n");
        printf("  --monitor           Enable continuous monitoring\n");
        printf("  --syscalls          Show syscall table\n");
        printf("  --rootkit           Run rootkit detection\n");
        printf("  --hollowing         Run process hollowing detection\n");
        printf("  --all               Run all detection methods\n");
        printf("  --config <file>     Use custom configuration file\n");
        printf("  --output <file>     Save results to file\n");
        printf("  --verbose           Enable verbose output\n");
        printf("  --json              Output in JSON format\n");
        printf("  --generate-config <file>  Generate default config file\n");
        printf("  --help              Show this help message\n");
        return 1;
    }

    // Initialize configuration with defaults
    init_default_config();

    char *vm_name = argv[1];
    char *config_file = NULL;
    char *output_file = NULL;
    int monitor_mode = 0;
    int show_syscalls = 0;
    int detect_rootkit_flag = 0;
    int detect_hollowing_flag = 0;
    int run_all = 0;
    int verbose = 0;
    int json_output = 0;

    // Parse arguments
    for (int i = 2; i < argc; i++) {
        if (strcmp(argv[i], "--monitor") == 0) {
            monitor_mode = 1;
        } else if (strcmp(argv[i], "--syscalls") == 0) {
            show_syscalls = 1;
        } else if (strcmp(argv[i], "--rootkit") == 0) {
            detect_rootkit_flag = 1;
        } else if (strcmp(argv[i], "--hollowing") == 0) {
            detect_hollowing_flag = 1;
        } else if (strcmp(argv[i], "--all") == 0) {
            run_all = 1;
            show_syscalls = 1;
            detect_rootkit_flag = 1;
            detect_hollowing_flag = 1;
        } else if (strcmp(argv[i], "--config") == 0 && i + 1 < argc) {
            config_file = argv[++i];
        } else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) {
            output_file = argv[++i];
        } else if (strcmp(argv[i], "--verbose") == 0) {
            verbose = 1;
        } else if (strcmp(argv[i], "--json") == 0) {
            json_output = 1;
        } else if (strcmp(argv[i], "--generate-config") == 0 && i + 1 < argc) {
            save_default_config(argv[++i]);
            return 0;
        } else if (strcmp(argv[i], "--help") == 0) {
            printf("VMI Monitor - Virtual Machine Introspection Malware Detector\n");
            printf("For detailed usage information, see docs/USER_MANUAL.md\n");
            return 0;
        }
    }

    // Load configuration file if specified
    if (config_file) {
        if (!load_config(config_file)) {
            printf("Warning: Could not load config file %s, using defaults\n", config_file);
        }
    }

    // Override config with command line options
    if (verbose) g_config.verbose_output = 1;
    if (json_output) g_config.json_output = 1;
    if (output_file) strncpy(g_config.output_file, output_file, sizeof(g_config.output_file) - 1);

    // Initialize logging
    init_logging();
    log_message(LOG_INFO, "VMI Monitor starting for VM: %s", vm_name);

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
        printf("Monitoring interval: %d seconds\n", g_config.monitor_interval);
        printf("Press Ctrl+C to stop\n");
        log_message(LOG_INFO, "Continuous monitoring started");

        while (!interrupted) {
            if (g_config.verbose_output) {
                printf("\n=== Monitoring Cycle - %s ===\n", __TIME__);
            }

            print_process_list(vmi);

            if (show_syscalls) {
                setup_syscall_monitoring(vmi);
            }

            if (detect_rootkit_flag) {
                detect_rootkit(vmi);
            }

            if (detect_hollowing_flag) {
                detect_process_hollowing(vmi);
            }

            sleep(g_config.monitor_interval);
        }
        log_message(LOG_INFO, "Continuous monitoring stopped");
    } else {
        // Single run mode
        log_message(LOG_INFO, "Single scan mode started");

        print_process_list(vmi);

        if (show_syscalls) {
            setup_syscall_monitoring(vmi);
        }

        if (detect_rootkit_flag) {
            detect_rootkit(vmi);
        }

        if (detect_hollowing_flag) {
            detect_process_hollowing(vmi);
        }

        log_message(LOG_INFO, "Single scan completed");
    }

    cleanup_monitor(vmi);
    cleanup_logging();
    printf("VMI monitoring completed.\n");
    return 0;
}