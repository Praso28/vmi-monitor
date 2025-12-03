/**
 * VMI Feature Extractor Tool
 * 
 * Extracts features from running processes in a VM for ML-based malware detection.
 * Outputs features in CSV format for training/evaluation.
 * 
 * Usage: vmi_feature_extractor <vm_name> [options]
 * 
 * Options:
 *   -o <file>    Output CSV file (default: features.csv)
 *   -p <pid>     Extract features for specific PID only
 *   -l <label>   Label for samples (0=benign, 1=malicious)
 *   -v           Verbose output
 *   -h           Show help
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>

#include "core/vmi_engine.h"
#include "features/feature_extraction.h"

/* Global flag for graceful shutdown */
static volatile int running = 1;

void signal_handler(int sig) {
    (void)sig;
    running = 0;
    printf("\nShutting down...\n");
}

void print_usage(const char *prog_name) {
    printf("VMI Feature Extractor - Extract ML features from VM processes\n\n");
    printf("Usage: %s <vm_name> [options]\n\n", prog_name);
    printf("Options:\n");
    printf("  -o <file>    Output CSV file (default: features.csv)\n");
    printf("  -p <pid>     Extract features for specific PID only\n");
    printf("  -l <label>   Label for samples (0=benign, 1=malicious)\n");
    printf("  -c           Continuous mode - keep extracting\n");
    printf("  -i <secs>    Interval for continuous mode (default: 5)\n");
    printf("  -v           Verbose output\n");
    printf("  -h           Show this help\n");
    printf("\nExamples:\n");
    printf("  %s ubuntu-vm -o benign.csv -l 0\n", prog_name);
    printf("  %s malware-vm -o malware.csv -l 1 -c -i 2\n", prog_name);
}

void write_csv_header(FILE *fp) {
    fprintf(fp, "pid,process_name,label,timestamp");
    
    /* Memory features (15) */
    fprintf(fp, ",mem_regions,exec_regions,wx_regions,total_mem_mb,image_size_mb");
    fprintf(fp, ",has_wx,many_exec,mem_f7,mem_f8,mem_f9,mem_f10,mem_f11,mem_f12,mem_f13,mem_f14");
    
    /* Structural features (15) */
    fprintf(fp, ",file_type,section_count,entry_point,no_entry,struct_f4,struct_f5");
    fprintf(fp, ",struct_f6,struct_f7,struct_f8,struct_f9,incomplete_header");
    fprintf(fp, ",struct_f11,struct_f12,struct_f13,struct_f14");
    
    /* Statistical features (10) */
    fprintf(fp, ",code_entropy,high_entropy,suspicious_patterns");
    fprintf(fp, ",stat_f3,stat_f4,stat_f5,stat_f6,stat_f7,stat_f8,stat_f9");
    
    /* Behavioral features (10) */
    fprintf(fp, ",thread_count,handle_count,parent_mismatch,hidden_process");
    fprintf(fp, ",hollow_indicator,injection_score,privilege_level");
    fprintf(fp, ",memory_anomaly,timing_anomaly,network_activity");
    
    fprintf(fp, "\n");
}

int main(int argc, char *argv[]) {
    const char *vm_name = NULL;
    const char *output_file = "features.csv";
    vmi_pid_t target_pid = 0;
    int label = -1;  /* -1 means unlabeled */
    int verbose = 0;
    int continuous = 0;
    int interval = 5;
    int opt;

    /* Parse command line arguments */
    while ((opt = getopt(argc, argv, "o:p:l:ci:vh")) != -1) {
        switch (opt) {
            case 'o':
                output_file = optarg;
                break;
            case 'p':
                target_pid = atoi(optarg);
                break;
            case 'l':
                label = atoi(optarg);
                break;
            case 'c':
                continuous = 1;
                break;
            case 'i':
                interval = atoi(optarg);
                break;
            case 'v':
                verbose = 1;
                break;
            case 'h':
                print_usage(argv[0]);
                return 0;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    if (optind >= argc) {
        fprintf(stderr, "Error: VM name required\n\n");
        print_usage(argv[0]);
        return 1;
    }

    vm_name = argv[optind];

    /* Set up signal handler */
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    printf("VMI Feature Extractor v1.0\n");
    printf("==========================\n");
    printf("VM: %s\n", vm_name);
    printf("Output: %s\n", output_file);
    printf("Label: %s\n", label == 0 ? "benign" : (label == 1 ? "malicious" : "unlabeled"));
    if (continuous) {
        printf("Mode: Continuous (interval: %ds)\n", interval);
    }
    printf("\n");

    /* Initialize VMI engine */
    printf("Initializing VMI connection...\n");
    vmi_context_t *ctx = vmi_engine_init(vm_name);
    if (!ctx) {
        fprintf(stderr, "Error: Failed to initialize VMI for VM '%s'\n", vm_name);
        fprintf(stderr, "Make sure:\n");
        fprintf(stderr, "  1. The VM is running\n");
        fprintf(stderr, "  2. LibVMI is configured (/etc/libvmi.conf)\n");
        fprintf(stderr, "  3. You have root privileges\n");
        return 1;
    }

    printf("VMI initialized successfully!\n");
    printf("OS Type: %s\n\n", ctx->os_type == VMI_OS_LINUX ? "Linux" : 
                              ctx->os_type == VMI_OS_WINDOWS ? "Windows" : "Unknown");

    /* Open output file */
    FILE *fp = fopen(output_file, "a");
    if (!fp) {
        fprintf(stderr, "Error: Cannot open output file '%s'\n", output_file);
        vmi_engine_destroy(ctx);
        return 1;
    }

    /* Check if file is empty and write header */
    fseek(fp, 0, SEEK_END);
    if (ftell(fp) == 0) {
        write_csv_header(fp);
    }

    int total_samples = 0;

    do {
        /* Get process list */
        process_info_t *processes = malloc(sizeof(process_info_t) * MAX_PROCESSES);
        if (!processes) {
            fprintf(stderr, "Error: Memory allocation failed\n");
            break;
        }

        int num_processes = vmi_get_process_list(ctx, processes, MAX_PROCESSES);
        
        if (verbose) {
            printf("Found %d processes\n", num_processes);
        }

        for (int i = 0; i < num_processes && running; i++) {
            /* Skip if targeting specific PID */
            if (target_pid > 0 && processes[i].pid != target_pid) {
                continue;
            }

            /* Skip kernel threads */
            if (processes[i].pid <= 1 || processes[i].name[0] == '[') {
                continue;
            }

            /* Extract features */
            feature_vector_t fv;
            if (extract_features(ctx, &processes[i], &fv)) {
                fv.is_malicious = (label == 1);

                /* Write to CSV */
                fprintf(fp, "%d,%s,%d,%ld", 
                        fv.pid, fv.process_name, 
                        label >= 0 ? label : -1,
                        fv.timestamp);

                for (int j = 0; j < fv.num_features; j++) {
                    fprintf(fp, ",%.6f", fv.features[j]);
                }
                fprintf(fp, "\n");
                fflush(fp);

                total_samples++;

                if (verbose) {
                    printf("  [%d] %s - extracted %d features\n", 
                           fv.pid, fv.process_name, fv.num_features);
                }
            }
        }

        free(processes);

        if (continuous && running) {
            printf("Extracted %d samples, sleeping %ds...\n", total_samples, interval);
            sleep(interval);
        }

    } while (continuous && running);

    printf("\n");
    printf("Extraction complete!\n");
    printf("Total samples: %d\n", total_samples);
    printf("Output file: %s\n", output_file);

    fclose(fp);
    vmi_engine_destroy(ctx);

    return 0;
}

