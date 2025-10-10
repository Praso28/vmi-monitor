#include "vmi_monitor.h"
#include <time.h>

// JSON output functions
void json_start_object(FILE *fp) {
    fprintf(fp, "{\n");
}

void json_end_object(FILE *fp) {
    fprintf(fp, "}\n");
}

void json_start_array(FILE *fp, const char *name) {
    fprintf(fp, "  \"%s\": [\n", name);
}

void json_end_array(FILE *fp) {
    fprintf(fp, "  ]\n");
}

void json_add_string(FILE *fp, const char *key, const char *value, int last) {
    fprintf(fp, "    \"%s\": \"%s\"%s\n", key, value, last ? "" : ",");
}

void json_add_number(FILE *fp, const char *key, int value, int last) {
    fprintf(fp, "    \"%s\": %d%s\n", key, value, last ? "" : ",");
}

void json_add_timestamp(FILE *fp) {
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);
    char timestamp[64];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm_info);
    json_add_string(fp, "timestamp", timestamp, 0);
}

// XML output functions
void xml_start_document(FILE *fp) {
    fprintf(fp, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    fprintf(fp, "<vmi_monitor_report>\n");
}

void xml_end_document(FILE *fp) {
    fprintf(fp, "</vmi_monitor_report>\n");
}

void xml_start_element(FILE *fp, const char *name) {
    fprintf(fp, "  <%s>\n", name);
}

void xml_end_element(FILE *fp, const char *name) {
    fprintf(fp, "  </%s>\n", name);
}

void xml_add_element(FILE *fp, const char *name, const char *value) {
    fprintf(fp, "    <%s>%s</%s>\n", name, value, name);
}

void xml_add_number_element(FILE *fp, const char *name, int value) {
    fprintf(fp, "    <%s>%d</%s>\n", name, value, name);
}

void xml_add_timestamp(FILE *fp) {
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);
    char timestamp[64];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm_info);
    xml_add_element(fp, "timestamp", timestamp);
}

// Report generation functions
void generate_summary_report(const char *vm_name, int processes_scanned, int threats_found) {
    FILE *fp = NULL;
    
    // Determine output format and file
    if (g_config.json_output) {
        fp = fopen(g_config.output_file, "w");
        if (!fp) {
            printf("Error: Cannot create output file %s\n", g_config.output_file);
            return;
        }
        
        // Generate JSON report
        json_start_object(fp);
        json_add_timestamp(fp);
        json_add_string(fp, "vm_name", vm_name, 0);
        json_add_string(fp, "scan_type", "comprehensive", 0);
        json_add_number(fp, "processes_scanned", processes_scanned, 0);
        json_add_number(fp, "threats_found", threats_found, 0);
        
        // Add configuration info
        fprintf(fp, "  \"configuration\": {\n");
        json_add_number(fp, "hollowing_threshold_high", g_config.hollowing_threshold_high, 0);
        json_add_number(fp, "hollowing_threshold_med", g_config.hollowing_threshold_med, 0);
        json_add_number(fp, "hollowing_threshold_low", g_config.hollowing_threshold_low, 1);
        fprintf(fp, "  },\n");
        
        // Add system info
        fprintf(fp, "  \"system_info\": {\n");
        json_add_string(fp, "monitor_version", "1.0", 0);
        json_add_string(fp, "detection_methods", "process_hollowing,rootkit,syscall", 1);
        fprintf(fp, "  }\n");
        
        json_end_object(fp);
        
    } else if (g_config.xml_output) {
        fp = fopen(g_config.output_file, "w");
        if (!fp) {
            printf("Error: Cannot create output file %s\n", g_config.output_file);
            return;
        }
        
        // Generate XML report
        xml_start_document(fp);
        xml_add_timestamp(fp);
        xml_add_element(fp, "vm_name", vm_name);
        xml_add_element(fp, "scan_type", "comprehensive");
        xml_add_number_element(fp, "processes_scanned", processes_scanned);
        xml_add_number_element(fp, "threats_found", threats_found);
        
        xml_start_element(fp, "configuration");
        xml_add_number_element(fp, "hollowing_threshold_high", g_config.hollowing_threshold_high);
        xml_add_number_element(fp, "hollowing_threshold_med", g_config.hollowing_threshold_med);
        xml_add_number_element(fp, "hollowing_threshold_low", g_config.hollowing_threshold_low);
        xml_end_element(fp, "configuration");
        
        xml_start_element(fp, "system_info");
        xml_add_element(fp, "monitor_version", "1.0");
        xml_add_element(fp, "detection_methods", "process_hollowing,rootkit,syscall");
        xml_end_element(fp, "system_info");
        
        xml_end_document(fp);
        
    } else {
        // Generate text report
        fp = fopen(g_config.output_file, "w");
        if (!fp) {
            printf("Error: Cannot create output file %s\n", g_config.output_file);
            return;
        }
        
        time_t now = time(NULL);
        struct tm *tm_info = localtime(&now);
        char timestamp[64];
        strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm_info);
        
        fprintf(fp, "VMI Monitor Scan Report\n");
        fprintf(fp, "=======================\n\n");
        fprintf(fp, "Scan Date: %s\n", timestamp);
        fprintf(fp, "Target VM: %s\n", vm_name);
        fprintf(fp, "Scan Type: Comprehensive\n\n");
        
        fprintf(fp, "Results Summary:\n");
        fprintf(fp, "- Processes Scanned: %d\n", processes_scanned);
        fprintf(fp, "- Threats Found: %d\n", threats_found);
        fprintf(fp, "- Threat Level: %s\n", 
                threats_found > 0 ? "HIGH" : "NORMAL");
        
        fprintf(fp, "\nConfiguration Used:\n");
        fprintf(fp, "- High Threshold: %d\n", g_config.hollowing_threshold_high);
        fprintf(fp, "- Medium Threshold: %d\n", g_config.hollowing_threshold_med);
        fprintf(fp, "- Low Threshold: %d\n", g_config.hollowing_threshold_low);
        
        fprintf(fp, "\nDetection Methods:\n");
        fprintf(fp, "- Process Hollowing Detection: Enabled\n");
        fprintf(fp, "- Rootkit Detection: Enabled\n");
        fprintf(fp, "- Syscall Monitoring: Enabled\n");
        
        fprintf(fp, "\nRecommendations:\n");
        if (threats_found > 0) {
            fprintf(fp, "- Immediate investigation required\n");
            fprintf(fp, "- Isolate affected VM from network\n");
            fprintf(fp, "- Create forensic snapshot\n");
            fprintf(fp, "- Review detailed logs\n");
        } else {
            fprintf(fp, "- Continue routine monitoring\n");
            fprintf(fp, "- No immediate action required\n");
        }
        
        fprintf(fp, "\nFor detailed analysis, review the console output and log files.\n");
    }
    
    if (fp) {
        fclose(fp);
        printf("Report saved to: %s\n", g_config.output_file);
    }
}

// Progress indicator for long operations
void show_progress(int current, int total, const char *operation) {
    if (!g_config.verbose_output) return;
    
    int percentage = (current * 100) / total;
    int bar_length = 50;
    int filled = (percentage * bar_length) / 100;
    
    printf("\r%s: [", operation);
    for (int i = 0; i < bar_length; i++) {
        if (i < filled) {
            printf("=");
        } else if (i == filled) {
            printf(">");
        } else {
            printf(" ");
        }
    }
    printf("] %d%% (%d/%d)", percentage, current, total);
    fflush(stdout);
    
    if (current == total) {
        printf("\n");
    }
}

// Enhanced console output formatting
void print_banner(void) {
    printf("\n");
    printf("╔══════════════════════════════════════════════════════════════╗\n");
    printf("║                    VMI Monitor v1.0                         ║\n");
    printf("║            Virtual Machine Introspection Tool               ║\n");
    printf("║                Process Hollowing Detector                   ║\n");
    printf("╚══════════════════════════════════════════════════════════════╝\n");
    printf("\n");
}

void print_section_header(const char *title) {
    printf("\n┌─ %s ", title);
    for (int i = strlen(title); i < 50; i++) {
        printf("─");
    }
    printf("┐\n");
}

void print_section_footer(void) {
    printf("└");
    for (int i = 0; i < 60; i++) {
        printf("─");
    }
    printf("┘\n");
}

void print_threat_alert(int score, const char *process_name, int pid) {
    const char *level;
    const char *color;
    
    if (score >= g_config.hollowing_threshold_high) {
        level = "HIGH";
        color = "\033[1;31m"; // Bright red
    } else if (score >= g_config.hollowing_threshold_med) {
        level = "MEDIUM";
        color = "\033[1;33m"; // Bright yellow
    } else if (score >= g_config.hollowing_threshold_low) {
        level = "LOW";
        color = "\033[1;36m"; // Bright cyan
    } else {
        level = "NORMAL";
        color = "\033[1;32m"; // Bright green
    }
    
    printf("%s⚠ THREAT LEVEL: %s - Process: %s (PID: %d) - Score: %d\033[0m\n", 
           color, level, process_name, pid, score);
}

void print_summary_stats(int processes, int threats, double scan_time) {
    print_section_header("SCAN SUMMARY");
    printf("│ Processes Analyzed: %d\n", processes);
    printf("│ Threats Detected:   %d\n", threats);
    printf("│ Scan Duration:      %.2f seconds\n", scan_time);
    printf("│ Status:             %s\n", 
           threats > 0 ? "\033[1;31mTHREATS FOUND\033[0m" : "\033[1;32mCLEAN\033[0m");
    print_section_footer();
}
