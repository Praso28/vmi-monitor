/**
 * VMI Monitor - Main Application (Research-Grade)
 * 
 * Entry point for the VMI-based malware detection system
 */

#include "core/vmi_engine.h"
#include "features/feature_extraction.h"
#include <signal.h>
#include <getopt.h>

/* Global state */
static vmi_context_t *g_ctx = NULL;
static volatile bool g_running = true;

/* Configuration */
typedef struct {
    char *vm_name;
    bool continuous_mode;
    bool extract_features;
    char *output_csv;
    bool verbose;
    int scan_interval;
} config_t;

static config_t g_config = {
    .vm_name = NULL,
    .continuous_mode = false,
    .extract_features = false,
    .output_csv = "features.csv",
    .verbose = false,
    .scan_interval = 5
};

/* Signal handler */
void signal_handler(int sig) {
    printf("\n[!] Received signal %d, shutting down...\n", sig);
    g_running = false;
}

/* Print usage */
void print_usage(const char *prog_name) {
    printf("VMI Monitor - Research-Grade Malware Detection\n");
    printf("Version 2.0.0\n\n");
    printf("Usage: %s [OPTIONS] <vm_name>\n\n", prog_name);
    printf("Required:\n");
    printf("  <vm_name>              Name of the virtual machine to monitor\n\n");
    printf("Options:\n");
    printf("  -c, --continuous       Continuous monitoring mode\n");
    printf("  -f, --features         Extract features for ML training\n");
    printf("  -o, --output FILE      Output CSV file (default: features.csv)\n");
    printf("  -i, --interval SEC     Scan interval in seconds (default: 5)\n");
    printf("  -v, --verbose          Verbose output\n");
    printf("  -h, --help             Show this help message\n\n");
    printf("Examples:\n");
    printf("  %s ubuntu-target\n", prog_name);
    printf("  %s -c -v ubuntu-target\n", prog_name);
    printf("  %s -f -o training_data.csv ubuntu-target\n\n", prog_name);
}

/* Parse command line arguments */
bool parse_args(int argc, char **argv) {
    static struct option long_options[] = {
        {"continuous", no_argument, 0, 'c'},
        {"features", no_argument, 0, 'f'},
        {"output", required_argument, 0, 'o'},
        {"interval", required_argument, 0, 'i'},
        {"verbose", no_argument, 0, 'v'},
        {"help", no_argument, 0, 'h'},
        {0, 0, 0, 0}
    };
    
    int opt;
    while ((opt = getopt_long(argc, argv, "cfo:i:vh", long_options, NULL)) != -1) {
        switch (opt) {
            case 'c':
                g_config.continuous_mode = true;
                break;
            case 'f':
                g_config.extract_features = true;
                break;
            case 'o':
                g_config.output_csv = optarg;
                break;
            case 'i':
                g_config.scan_interval = atoi(optarg);
                break;
            case 'v':
                g_config.verbose = true;
                break;
            case 'h':
                print_usage(argv[0]);
                return false;
            default:
                print_usage(argv[0]);
                return false;
        }
    }
    
    /* Get VM name */
    if (optind < argc) {
        g_config.vm_name = argv[optind];
    } else {
        fprintf(stderr, "Error: VM name required\n\n");
        print_usage(argv[0]);
        return false;
    }
    
    return true;
}

/* Scan VM for malware */
void scan_vm(vmi_context_t *ctx) {
    printf("\n[*] Starting scan...\n");
    
    /* Get process list */
    process_info_t processes[MAX_PROCESSES];
    int num_processes = vmi_get_process_list(ctx, processes, MAX_PROCESSES);
    
    if (num_processes < 0) {
        fprintf(stderr, "[ERROR] Failed to enumerate processes\n");
        return;
    }
    
    printf("[*] Found %d processes\n", num_processes);
    
    /* Analyze each process */
    int suspicious_count = 0;
    
    for (int i = 0; i < num_processes; i++) {
        if (g_config.verbose) {
            printf("\n[*] Analyzing PID %d (%s)...\n", 
                   processes[i].pid, processes[i].name);
        }
        
        /* Extract features */
        if (g_config.extract_features) {
            feature_vector_t fv;
            if (extract_features(ctx, &processes[i], &fv)) {
                save_feature_vector_csv(g_config.output_csv, &fv);
                
                if (g_config.verbose) {
                    print_feature_vector(&fv);
                }
            }
        }
        
        /* Check for suspicious indicators */
        if (processes[i].is_suspicious) {
            suspicious_count++;
            printf("[!] SUSPICIOUS: PID %d (%s)\n", 
                   processes[i].pid, processes[i].name);
        }
    }
    
    printf("\n[*] Scan complete: %d processes, %d suspicious\n", 
           num_processes, suspicious_count);
}

int main(int argc, char **argv) {
    printf("===========================================\n");
    printf("VMI Monitor - Research-Grade Implementation\n");
    printf("Version 2.0.0\n");
    printf("===========================================\n\n");
    
    /* Parse arguments */
    if (!parse_args(argc, argv)) {
        return 1;
    }
    
    /* Set up signal handlers */
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    /* Initialize VMI */
    printf("[*] Initializing VMI for VM: %s\n", g_config.vm_name);
    g_ctx = vmi_engine_init(g_config.vm_name);
    
    if (!g_ctx) {
        fprintf(stderr, "[ERROR] Failed to initialize VMI\n");
        fprintf(stderr, "\nTroubleshooting:\n");
        fprintf(stderr, "  1. Ensure VM is running: virsh list\n");
        fprintf(stderr, "  2. Check LibVMI config: /etc/libvmi.conf\n");
        fprintf(stderr, "  3. Verify permissions: groups | grep libvirt\n");
        return 1;
    }
    
    printf("[*] VMI initialized successfully\n");
    
    if (g_config.extract_features) {
        printf("[*] Feature extraction enabled\n");
        printf("[*] Output file: %s\n", g_config.output_csv);
    }
    
    /* Main loop */
    if (g_config.continuous_mode) {
        printf("[*] Continuous monitoring mode (interval: %d seconds)\n", 
               g_config.scan_interval);
        printf("[*] Press Ctrl+C to stop\n\n");
        
        while (g_running) {
            scan_vm(g_ctx);
            
            if (g_running) {
                sleep(g_config.scan_interval);
            }
        }
    } else {
        /* Single scan */
        scan_vm(g_ctx);
    }
    
    /* Cleanup */
    printf("\n[*] Shutting down...\n");
    vmi_engine_destroy(g_ctx);
    
    printf("[*] Goodbye!\n");
    return 0;
}
