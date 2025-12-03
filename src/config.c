#include "config.h"
#include <stdarg.h>

// Global configuration instance
vmi_monitor_config_t g_config;
FILE *g_log_file = NULL;

// Initialize configuration with default values
void init_default_config(void) {
    g_config.monitor_interval = DEFAULT_MONITOR_INTERVAL;
    g_config.max_processes = DEFAULT_MAX_PROCESSES;
    g_config.enable_logging = 1;
    strcpy(g_config.log_file, DEFAULT_LOG_FILE);
    
    g_config.hollowing_threshold_high = DEFAULT_HOLLOWING_THRESHOLD_HIGH;
    g_config.hollowing_threshold_med = DEFAULT_HOLLOWING_THRESHOLD_MED;
    g_config.hollowing_threshold_low = DEFAULT_HOLLOWING_THRESHOLD_LOW;
    
    g_config.verbose_output = 1;
    g_config.json_output = 0;
    g_config.xml_output = 0;
    strcpy(g_config.output_file, DEFAULT_OUTPUT_FILE);
    
    g_config.memory_chunk_size = DEFAULT_MEMORY_CHUNK_SIZE;
    g_config.max_memory_regions = DEFAULT_MAX_MEMORY_REGIONS;
    
    g_config.strict_system_processes = 1;
    g_config.enable_checksums = 1;
}

// Load configuration from file
int load_config(const char *config_file) {
    FILE *file = fopen(config_file, "r");
    if (!file) {
        printf("Config file not found, using defaults\n");
        init_default_config();
        return 0;
    }
    
    init_default_config(); // Start with defaults
    
    char line[512];
    char key[128], value[384];
    
    while (fgets(line, sizeof(line), file)) {
        // Skip comments and empty lines
        if (line[0] == '#' || line[0] == '\n' || line[0] == '\r') {
            continue;
        }
        
        // Parse key=value pairs
        if (sscanf(line, "%127[^=]=%383[^\n\r]", key, value) == 2) {
            // Trim whitespace
            char *key_start = key;
            while (*key_start == ' ' || *key_start == '\t') key_start++;
            char *key_end = key_start + strlen(key_start) - 1;
            while (key_end > key_start && (*key_end == ' ' || *key_end == '\t')) key_end--;
            *(key_end + 1) = '\0';
            
            char *value_start = value;
            while (*value_start == ' ' || *value_start == '\t') value_start++;
            char *value_end = value_start + strlen(value_start) - 1;
            while (value_end > value_start && (*value_end == ' ' || *value_end == '\t' || *value_end == '\n' || *value_end == '\r')) value_end--;
            *(value_end + 1) = '\0';
            
            // Set configuration values
            if (strcmp(key_start, "monitor_interval") == 0) {
                g_config.monitor_interval = atoi(value_start);
            } else if (strcmp(key_start, "max_processes") == 0) {
                g_config.max_processes = atoi(value_start);
            } else if (strcmp(key_start, "enable_logging") == 0) {
                g_config.enable_logging = atoi(value_start);
            } else if (strcmp(key_start, "log_file") == 0) {
                size_t len = strlen(value_start);
                if (len >= sizeof(g_config.log_file)) len = sizeof(g_config.log_file) - 1;
                memcpy(g_config.log_file, value_start, len);
                g_config.log_file[len] = '\0';
            } else if (strcmp(key_start, "hollowing_threshold_high") == 0) {
                g_config.hollowing_threshold_high = atoi(value_start);
            } else if (strcmp(key_start, "hollowing_threshold_med") == 0) {
                g_config.hollowing_threshold_med = atoi(value_start);
            } else if (strcmp(key_start, "hollowing_threshold_low") == 0) {
                g_config.hollowing_threshold_low = atoi(value_start);
            } else if (strcmp(key_start, "verbose_output") == 0) {
                g_config.verbose_output = atoi(value_start);
            } else if (strcmp(key_start, "json_output") == 0) {
                g_config.json_output = atoi(value_start);
            } else if (strcmp(key_start, "xml_output") == 0) {
                g_config.xml_output = atoi(value_start);
            } else if (strcmp(key_start, "output_file") == 0) {
                size_t len = strlen(value_start);
                if (len >= sizeof(g_config.output_file)) len = sizeof(g_config.output_file) - 1;
                memcpy(g_config.output_file, value_start, len);
                g_config.output_file[len] = '\0';
            } else if (strcmp(key_start, "memory_chunk_size") == 0) {
                g_config.memory_chunk_size = atoi(value_start);
            } else if (strcmp(key_start, "max_memory_regions") == 0) {
                g_config.max_memory_regions = atoi(value_start);
            } else if (strcmp(key_start, "strict_system_processes") == 0) {
                g_config.strict_system_processes = atoi(value_start);
            } else if (strcmp(key_start, "enable_checksums") == 0) {
                g_config.enable_checksums = atoi(value_start);
            }
        }
    }
    
    fclose(file);
    return 1;
}

// Save default configuration to file
void save_default_config(const char *config_file) {
    FILE *file = fopen(config_file, "w");
    if (!file) {
        printf("Error: Cannot create config file %s\n", config_file);
        return;
    }
    
    fprintf(file, "# VMI Monitor Configuration File\n");
    fprintf(file, "# Generated automatically - modify as needed\n\n");
    
    fprintf(file, "# Monitoring Settings\n");
    fprintf(file, "monitor_interval=%d\n", DEFAULT_MONITOR_INTERVAL);
    fprintf(file, "max_processes=%d\n", DEFAULT_MAX_PROCESSES);
    fprintf(file, "enable_logging=1\n");
    fprintf(file, "log_file=%s\n\n", DEFAULT_LOG_FILE);
    
    fprintf(file, "# Detection Thresholds (0-100)\n");
    fprintf(file, "hollowing_threshold_high=%d\n", DEFAULT_HOLLOWING_THRESHOLD_HIGH);
    fprintf(file, "hollowing_threshold_med=%d\n", DEFAULT_HOLLOWING_THRESHOLD_MED);
    fprintf(file, "hollowing_threshold_low=%d\n\n", DEFAULT_HOLLOWING_THRESHOLD_LOW);
    
    fprintf(file, "# Output Settings\n");
    fprintf(file, "verbose_output=1\n");
    fprintf(file, "json_output=0\n");
    fprintf(file, "xml_output=0\n");
    fprintf(file, "output_file=%s\n\n", DEFAULT_OUTPUT_FILE);
    
    fprintf(file, "# Performance Settings\n");
    fprintf(file, "memory_chunk_size=%d\n", DEFAULT_MEMORY_CHUNK_SIZE);
    fprintf(file, "max_memory_regions=%d\n\n", DEFAULT_MAX_MEMORY_REGIONS);
    
    fprintf(file, "# Security Settings\n");
    fprintf(file, "strict_system_processes=1\n");
    fprintf(file, "enable_checksums=1\n");
    
    fclose(file);
    printf("Default configuration saved to %s\n", config_file);
}

// Initialize logging system
void init_logging(void) {
    if (g_config.enable_logging) {
        g_log_file = fopen(g_config.log_file, "a");
        if (!g_log_file) {
            printf("Warning: Cannot open log file %s\n", g_config.log_file);
        } else {
            log_message(LOG_INFO, "VMI Monitor started");
        }
    }
}

// Cleanup logging system
void cleanup_logging(void) {
    if (g_log_file) {
        log_message(LOG_INFO, "VMI Monitor stopped");
        fclose(g_log_file);
        g_log_file = NULL;
    }
}

// Log message with timestamp and level
void log_message(log_level_t level, const char *format, ...) {
    if (!g_config.enable_logging || !g_log_file) {
        return;
    }
    
    // Get current time
    time_t now = time(NULL);
    struct tm *tm_info = localtime(&now);
    char timestamp[64];
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", tm_info);
    
    // Level strings
    const char *level_str[] = {"ERROR", "WARNING", "INFO", "DEBUG"};
    
    // Write timestamp and level
    fprintf(g_log_file, "[%s] [%s] ", timestamp, level_str[level]);
    
    // Write formatted message
    va_list args;
    va_start(args, format);
    vfprintf(g_log_file, format, args);
    va_end(args);
    
    fprintf(g_log_file, "\n");
    fflush(g_log_file);
}

// Print current configuration
void print_config(void) {
    printf("\n=== Current Configuration ===\n");
    printf("Monitor interval: %d seconds\n", g_config.monitor_interval);
    printf("Max processes: %d\n", g_config.max_processes);
    printf("Logging enabled: %s\n", g_config.enable_logging ? "Yes" : "No");
    printf("Log file: %s\n", g_config.log_file);
    printf("Hollowing thresholds: High=%d, Med=%d, Low=%d\n", 
           g_config.hollowing_threshold_high, g_config.hollowing_threshold_med, g_config.hollowing_threshold_low);
    printf("Verbose output: %s\n", g_config.verbose_output ? "Yes" : "No");
    printf("JSON output: %s\n", g_config.json_output ? "Yes" : "No");
    printf("XML output: %s\n", g_config.xml_output ? "Yes" : "No");
    printf("Output file: %s\n", g_config.output_file);
    printf("Memory chunk size: %d bytes\n", g_config.memory_chunk_size);
    printf("Max memory regions: %d\n", g_config.max_memory_regions);
    printf("Strict system processes: %s\n", g_config.strict_system_processes ? "Yes" : "No");
    printf("Enable checksums: %s\n", g_config.enable_checksums ? "Yes" : "No");
    printf("=============================\n\n");
}
