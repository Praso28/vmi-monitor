#ifndef CONFIG_H
#define CONFIG_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

// Configuration structure
typedef struct {
    // Monitoring settings
    int monitor_interval;           // Seconds between monitoring cycles
    int max_processes;             // Maximum processes to analyze
    int enable_logging;            // Enable file logging
    char log_file[256];           // Log file path
    
    // Detection thresholds
    int hollowing_threshold_high;  // High probability threshold
    int hollowing_threshold_med;   // Medium probability threshold
    int hollowing_threshold_low;   // Low probability threshold
    
    // Output settings
    int verbose_output;           // Verbose console output
    int json_output;             // JSON format output
    int xml_output;              // XML format output
    char output_file[256];       // Output file path
    
    // Performance settings
    int memory_chunk_size;       // Memory reading chunk size
    int max_memory_regions;      // Maximum memory regions to analyze
    
    // Security settings
    int strict_system_processes; // Apply stricter checks to system processes
    int enable_checksums;        // Enable memory checksumming
    
} vmi_monitor_config_t;

// Logging levels
typedef enum {
    LOG_ERROR = 0,
    LOG_WARNING = 1,
    LOG_INFO = 2,
    LOG_DEBUG = 3
} log_level_t;

// Global configuration
extern vmi_monitor_config_t g_config;
extern FILE *g_log_file;

// Function declarations
void init_default_config(void);
int load_config(const char *config_file);
void save_default_config(const char *config_file);
void init_logging(void);
void cleanup_logging(void);
void log_message(log_level_t level, const char *format, ...);
void print_config(void);

// Default configuration values
#define DEFAULT_MONITOR_INTERVAL 5
#define DEFAULT_MAX_PROCESSES 100
#define DEFAULT_LOG_FILE "vmi_monitor.log"
#define DEFAULT_OUTPUT_FILE "vmi_results.txt"
#define DEFAULT_HOLLOWING_THRESHOLD_HIGH 50
#define DEFAULT_HOLLOWING_THRESHOLD_MED 25
#define DEFAULT_HOLLOWING_THRESHOLD_LOW 10
#define DEFAULT_MEMORY_CHUNK_SIZE 4096
#define DEFAULT_MAX_MEMORY_REGIONS 50

#endif // CONFIG_H
