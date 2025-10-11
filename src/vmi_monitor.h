#ifndef VMI_MONITOR_H
#define VMI_MONITOR_H

#include <libvmi/libvmi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/mman.h>
#include <inttypes.h>
#include <signal.h>
#include <unistd.h>
#include <time.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <elf.h>
#include "config.h"

// Kernel symbol structure
typedef struct {
    char name[256];
    addr_t address;
    char type;
} kernel_symbol_t;

// Kernel information structure
typedef struct {
    addr_t init_task;
    addr_t sys_call_table;
    addr_t kernel_text_start;
    addr_t kernel_text_end;
    size_t tasks_offset;
    size_t pid_offset;
    size_t name_offset;
    size_t mm_offset;
    size_t next_task_offset;
    int num_syscalls;
    int symbols_loaded;
} kernel_info_t;

// Process information structure (enhanced)
typedef struct {
    vmi_pid_t pid;
    char name[256];
    addr_t task_struct_addr;
    addr_t mm_struct_addr;
    addr_t base_addr;
    size_t image_size;
    uint32_t checksum;
    int suspicious_score;
    time_t last_seen;
    int is_hidden;
    int has_hooks;
} process_info_t;

// Syscall hook information
typedef struct {
    int syscall_num;
    addr_t original_addr;
    addr_t current_addr;
    int is_hooked;
    char hook_module[256];
} syscall_hook_t;

// Function declarations
int init_kernel_symbols(vmi_instance_t vmi, kernel_info_t *kinfo);
int load_system_map(const char *system_map_path, kernel_info_t *kinfo);
int resolve_kernel_offsets(vmi_instance_t vmi, kernel_info_t *kinfo);
int get_process_info(vmi_instance_t vmi, addr_t task_struct_addr, kernel_info_t *kinfo, process_info_t *proc);
void print_process_list(vmi_instance_t vmi);
void setup_syscall_monitoring(vmi_instance_t vmi);
void detect_rootkit(vmi_instance_t vmi);
void detect_process_hollowing(vmi_instance_t vmi);
void cleanup_monitor(vmi_instance_t vmi);

// New real functionality
int enumerate_processes_real(vmi_instance_t vmi, kernel_info_t *kinfo, process_info_t **processes, int *count);
int enumerate_processes_fallback(vmi_instance_t vmi, kernel_info_t *kinfo, process_info_t **processes, int *count);
int detect_hidden_processes(vmi_instance_t vmi, kernel_info_t *kinfo);
int verify_syscall_table_integrity(vmi_instance_t vmi, kernel_info_t *kinfo, syscall_hook_t **hooks, int *hook_count);
int analyze_process_memory(vmi_instance_t vmi, process_info_t *proc);
int detect_code_injection(vmi_instance_t vmi, process_info_t *proc);

// Global variables
extern vmi_instance_t vmi;
extern int interrupted;
extern kernel_info_t g_kernel_info;

#endif // VMI_MONITOR_H