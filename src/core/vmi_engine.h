/**
 * VMI Engine - Core Virtual Machine Introspection Interface
 * 
 * This module provides the core VMI functionality using LibVMI for
 * external memory monitoring and malware detection.
 * 
 * Research-grade implementation for publication-quality results.
 */

#ifndef VMI_ENGINE_H
#define VMI_ENGINE_H

#include <libvmi/libvmi.h>
#include <libvmi/events.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <inttypes.h>
#include <time.h>

/* Version information */
#define VMI_ENGINE_VERSION "2.0.0"
#define VMI_ENGINE_BUILD "Research-Grade"

/* Configuration constants */
#define MAX_PROCESS_NAME 256
#define MAX_PATH_LENGTH 4096
#define MAX_PROCESSES 10000
#define MEMORY_CHUNK_SIZE 4096

/* Process information structure */
typedef struct process_info {
    vmi_pid_t pid;
    char name[MAX_PROCESS_NAME];
    addr_t eprocess;          // Windows: EPROCESS address
    addr_t task_struct;       // Linux: task_struct address
    addr_t cr3;               // Page directory base
    addr_t image_base;        // Base address of main executable
    size_t image_size;        // Size of main executable
    addr_t entry_point;       // Entry point address
    time_t start_time;        // Process start time
    bool is_suspicious;       // Flagged as suspicious
    int parent_pid;           // Parent process ID
} process_info_t;

/* Memory region information */
typedef struct memory_region {
    addr_t start_addr;
    addr_t end_addr;
    size_t size;
    uint32_t permissions;     // RWX flags
    char *backing_file;       // File backing this region (if any)
    bool is_executable;
    bool is_writable;
} memory_region_t;

/* VMI engine context */
typedef struct vmi_context {
    vmi_instance_t vmi;
    char *vm_name;
    os_t os_type;
    bool initialized;
    bool event_monitoring;
    uint64_t total_processes;
    uint64_t total_detections;
    time_t start_time;
} vmi_context_t;

/* VMI Engine API */

/**
 * Initialize VMI engine for a specific VM
 * @param vm_name Name of the virtual machine
 * @return Pointer to VMI context, NULL on failure
 */
vmi_context_t* vmi_engine_init(const char *vm_name);

/**
 * Cleanup and destroy VMI engine
 * @param ctx VMI context to destroy
 */
void vmi_engine_destroy(vmi_context_t *ctx);

/**
 * Get list of all running processes in guest
 * @param ctx VMI context
 * @param processes Array to store process information
 * @param max_count Maximum number of processes to retrieve
 * @return Number of processes retrieved
 */
int vmi_get_process_list(vmi_context_t *ctx, process_info_t *processes, int max_count);

/**
 * Get detailed information about a specific process
 * @param ctx VMI context
 * @param pid Process ID
 * @param info Pointer to store process information
 * @return true on success, false on failure
 */
bool vmi_get_process_info(vmi_context_t *ctx, vmi_pid_t pid, process_info_t *info);

/**
 * Read memory from a process virtual address space
 * @param ctx VMI context
 * @param pid Process ID
 * @param vaddr Virtual address to read
 * @param buffer Buffer to store read data
 * @param size Number of bytes to read
 * @return Number of bytes actually read
 */
size_t vmi_read_process_memory(vmi_context_t *ctx, vmi_pid_t pid, addr_t vaddr, 
                                void *buffer, size_t size);

/**
 * Get memory regions for a process
 * @param ctx VMI context
 * @param pid Process ID
 * @param regions Array to store memory regions
 * @param max_regions Maximum number of regions to retrieve
 * @return Number of regions retrieved
 */
int vmi_get_memory_regions(vmi_context_t *ctx, vmi_pid_t pid, 
                           memory_region_t *regions, int max_regions);

/**
 * Read kernel memory at virtual address
 * @param ctx VMI context
 * @param vaddr Virtual address
 * @param buffer Buffer to store data
 * @param size Number of bytes to read
 * @return Number of bytes read
 */
size_t vmi_read_kernel_memory(vmi_context_t *ctx, addr_t vaddr, void *buffer, size_t size);

/**
 * Translate kernel symbol to virtual address
 * @param ctx VMI context
 * @param symbol Symbol name
 * @param vaddr Pointer to store virtual address
 * @return true on success
 */
bool vmi_translate_ksym(vmi_context_t *ctx, const char *symbol, addr_t *vaddr);

/**
 * Check if memory address is in kernel space
 * @param ctx VMI context
 * @param vaddr Virtual address
 * @return true if kernel space
 */
bool vmi_is_kernel_address(vmi_context_t *ctx, addr_t vaddr);

/**
 * Pause VM execution
 * @param ctx VMI context
 * @return true on success
 */
bool vmi_engine_pause_vm(vmi_context_t *ctx);

/**
 * Resume VM execution
 * @param ctx VMI context
 * @return true on success
 */
bool vmi_engine_resume_vm(vmi_context_t *ctx);

/**
 * Print VMI engine statistics
 * @param ctx VMI context
 */
void vmi_print_stats(vmi_context_t *ctx);

#endif /* VMI_ENGINE_H */
