/**
 * VMI Engine - Core Implementation
 * 
 * Real LibVMI integration for production-grade VMI monitoring
 */

#include "vmi_engine.h"
#include <errno.h>
#include <unistd.h>

/* OS-specific offset names */
#define LINUX_TASKS_OFFSET "linux_tasks"
#define LINUX_PID_OFFSET "linux_pid"
#define LINUX_NAME_OFFSET "linux_name"
#define LINUX_MM_OFFSET "linux_mm"

#define WINDOWS_PNAME_OFFSET "win_pname"
#define WINDOWS_PID_OFFSET "win_pid"
#define WINDOWS_PDBASE_OFFSET "win_pdbase"

/* Forward declarations */
static int enumerate_linux_processes(vmi_context_t *ctx, process_info_t *processes, int max_count);
static int enumerate_windows_processes(vmi_context_t *ctx, process_info_t *processes, int max_count);
static bool get_linux_process_info(vmi_context_t *ctx, addr_t task_struct, process_info_t *info);
static bool get_windows_process_info(vmi_context_t *ctx, addr_t eprocess, process_info_t *info);

/**
 * Initialize VMI engine
 */
vmi_context_t* vmi_engine_init(const char *vm_name) {
    if (!vm_name) {
        fprintf(stderr, "[ERROR] VM name is NULL\n");
        return NULL;
    }

    printf("[VMI] Initializing VMI engine for VM: %s\n", vm_name);

    vmi_context_t *ctx = calloc(1, sizeof(vmi_context_t));
    if (!ctx) {
        fprintf(stderr, "[ERROR] Failed to allocate VMI context\n");
        return NULL;
    }

    ctx->vm_name = strdup(vm_name);
    ctx->start_time = time(NULL);

    /* Initialize LibVMI */
    vmi_init_data_t *init_data = malloc(sizeof(vmi_init_data_t) + sizeof(vmi_init_data_entry_t));
    if (!init_data) {
        fprintf(stderr, "[ERROR] Failed to allocate init data\n");
        free(ctx->vm_name);
        free(ctx);
        return NULL;
    }

    init_data->count = 1;
    init_data->entry[0].type = VMI_INIT_DATA_KVMI_SOCKET;
    init_data->entry[0].data = strdup("/tmp/introspector");

    /* Try to initialize VMI with KVM */
    status_t status = vmi_init_complete(&ctx->vmi, vm_name, VMI_INIT_DOMAINNAME | VMI_INIT_EVENTS,
                                       init_data, VMI_CONFIG_GLOBAL_FILE_ENTRY, NULL, NULL);

    if (status == VMI_FAILURE) {
        fprintf(stderr, "[ERROR] Failed to initialize LibVMI for VM: %s\n", vm_name);
        fprintf(stderr, "[INFO] Make sure:\n");
        fprintf(stderr, "  1. VM is running\n");
        fprintf(stderr, "  2. KVM introspection is enabled\n");
        fprintf(stderr, "  3. You have proper permissions\n");
        fprintf(stderr, "  4. LibVMI config file exists (/etc/libvmi.conf)\n");
        
        free((void*)init_data->entry[0].data);
        free(init_data);
        free(ctx->vm_name);
        free(ctx);
        return NULL;
    }

    free((void*)init_data->entry[0].data);
    free(init_data);

    /* Detect OS type */
    ctx->os_type = vmi_get_ostype(ctx->vmi);
    
    const char *os_name = "Unknown";
    if (ctx->os_type == VMI_OS_LINUX) {
        os_name = "Linux";
    } else if (ctx->os_type == VMI_OS_WINDOWS) {
        os_name = "Windows";
    }

    printf("[VMI] Successfully initialized for %s guest\n", os_name);
    printf("[VMI] LibVMI version: %s\n", VMI_ENGINE_VERSION);
    
    ctx->initialized = true;
    return ctx;
}

/**
 * Destroy VMI engine
 */
void vmi_engine_destroy(vmi_context_t *ctx) {
    if (!ctx) return;

    printf("[VMI] Shutting down VMI engine...\n");
    vmi_print_stats(ctx);

    if (ctx->initialized && ctx->vmi) {
        vmi_destroy(ctx->vmi);
    }

    if (ctx->vm_name) {
        free(ctx->vm_name);
    }

    free(ctx);
    printf("[VMI] Cleanup complete\n");
}

/**
 * Get process list
 */
int vmi_get_process_list(vmi_context_t *ctx, process_info_t *processes, int max_count) {
    if (!ctx || !ctx->initialized || !processes) {
        return -1;
    }

    int count = 0;

    if (ctx->os_type == VMI_OS_LINUX) {
        count = enumerate_linux_processes(ctx, processes, max_count);
    } else if (ctx->os_type == VMI_OS_WINDOWS) {
        count = enumerate_windows_processes(ctx, processes, max_count);
    } else {
        fprintf(stderr, "[ERROR] Unsupported OS type\n");
        return -1;
    }

    ctx->total_processes += count;
    return count;
}

/**
 * Enumerate Linux processes by walking task_struct list
 */
static int enumerate_linux_processes(vmi_context_t *ctx, process_info_t *processes, int max_count) {
    addr_t list_head = 0;
    addr_t current = 0;
    addr_t next = 0;
    int count = 0;

    /* Get init_task address (start of process list) */
    if (vmi_translate_ksym2v(ctx->vmi, "init_task", &list_head) == VMI_FAILURE) {
        fprintf(stderr, "[ERROR] Failed to find init_task symbol\n");
        return -1;
    }

    printf("[VMI] Found init_task at: 0x%lx\n", list_head);

    current = list_head;

    /* Walk the task_struct linked list */
    do {
        if (count >= max_count) {
            fprintf(stderr, "[WARN] Process limit reached (%d)\n", max_count);
            break;
        }

        /* Get process information */
        if (get_linux_process_info(ctx, current, &processes[count])) {
            count++;
        }

        /* Get next task_struct in list */
        addr_t tasks_offset = vmi_get_offset(ctx->vmi, LINUX_TASKS_OFFSET);
        if (tasks_offset == 0) {
            fprintf(stderr, "[ERROR] Failed to get tasks offset\n");
            break;
        }

        if (vmi_read_addr_va(ctx->vmi, current + tasks_offset, 0, &next) == VMI_FAILURE) {
            break;
        }

        current = next - tasks_offset;

        /* Sanity check to prevent infinite loops */
        if (count > MAX_PROCESSES) {
            fprintf(stderr, "[WARN] Too many processes, stopping enumeration\n");
            break;
        }

    } while (current != list_head && current != 0);

    printf("[VMI] Enumerated %d Linux processes\n", count);
    return count;
}

/**
 * Get information about a Linux process
 */
static bool get_linux_process_info(vmi_context_t *ctx, addr_t task_struct, process_info_t *info) {
    if (!info) return false;

    memset(info, 0, sizeof(process_info_t));
    info->task_struct = task_struct;

    /* Read PID */
    addr_t pid_offset = vmi_get_offset(ctx->vmi, LINUX_PID_OFFSET);
    uint32_t pid = 0;
    if (vmi_read_32_va(ctx->vmi, task_struct + pid_offset, 0, &pid) == VMI_FAILURE) {
        return false;
    }
    info->pid = pid;

    /* Read process name (comm) */
    addr_t name_offset = vmi_get_offset(ctx->vmi, LINUX_NAME_OFFSET);
    char *name = vmi_read_str_va(ctx->vmi, task_struct + name_offset, 0);
    if (name) {
        strncpy(info->name, name, MAX_PROCESS_NAME - 1);
        free(name);
    } else {
        strcpy(info->name, "<unknown>");
    }

    /* Read CR3 (page directory base) */
    addr_t mm_offset = vmi_get_offset(ctx->vmi, LINUX_MM_OFFSET);
    addr_t mm_struct = 0;
    if (vmi_read_addr_va(ctx->vmi, task_struct + mm_offset, 0, &mm_struct) == VMI_SUCCESS && mm_struct != 0) {
        // CR3 is in mm_struct->pgd
        vmi_read_addr_va(ctx->vmi, mm_struct, 0, &info->cr3);
    }

    return true;
}

/**
 * Enumerate Windows processes (stub for now - requires Windows symbols)
 */
static int enumerate_windows_processes(vmi_context_t *ctx, process_info_t *processes, int max_count) {
    fprintf(stderr, "[TODO] Windows process enumeration not yet fully implemented\n");
    fprintf(stderr, "[INFO] Requires: PsActiveProcessHead symbol and proper offsets\n");
    
    // TODO: Walk EPROCESS list via PsActiveProcessHead
    // Similar to Linux but using Windows structures
    
    return 0;
}

/**
 * Get Windows process info (stub)
 */
static bool get_windows_process_info(vmi_context_t *ctx, addr_t eprocess, process_info_t *info) {
    // TODO: Extract info from EPROCESS structure
    return false;
}

/**
 * Read process memory
 */
size_t vmi_read_process_memory(vmi_context_t *ctx, vmi_pid_t pid, addr_t vaddr, 
                                void *buffer, size_t size) {
    if (!ctx || !ctx->initialized || !buffer) {
        return 0;
    }

    size_t bytes_read = 0;
    
    /* Read from virtual address using PID context */
    if (vmi_read_va(ctx->vmi, vaddr, pid, size, buffer, &bytes_read) == VMI_FAILURE) {
        return 0;
    }

    return bytes_read;
}

/**
 * Read kernel memory
 */
size_t vmi_read_kernel_memory(vmi_context_t *ctx, addr_t vaddr, void *buffer, size_t size) {
    if (!ctx || !ctx->initialized || !buffer) {
        return 0;
    }

    size_t bytes_read = 0;
    
    if (vmi_read_va(ctx->vmi, vaddr, 0, size, buffer, &bytes_read) == VMI_FAILURE) {
        return 0;
    }

    return bytes_read;
}

/**
 * Translate kernel symbol
 */
bool vmi_translate_ksym(vmi_context_t *ctx, const char *symbol, addr_t *vaddr) {
    if (!ctx || !ctx->initialized || !symbol || !vaddr) {
        return false;
    }

    return (vmi_translate_ksym2v(ctx->vmi, symbol, vaddr) == VMI_SUCCESS);
}

/**
 * Check if address is in kernel space
 */
bool vmi_is_kernel_address(vmi_context_t *ctx, addr_t vaddr) {
    if (!ctx || !ctx->initialized) {
        return false;
    }

    /* Linux: kernel space is typically above 0xffff800000000000 (x86_64) */
    if (ctx->os_type == VMI_OS_LINUX) {
        return (vaddr >= 0xffff800000000000ULL);
    }
    
    /* Windows: kernel space is typically above 0xfffff80000000000 (x64) */
    if (ctx->os_type == VMI_OS_WINDOWS) {
        return (vaddr >= 0xfffff80000000000ULL);
    }

    return false;
}

/**
 * Pause VM
 */
bool vmi_engine_pause_vm(vmi_context_t *ctx) {
    if (!ctx || !ctx->initialized) {
        return false;
    }

    return (vmi_pause_vm(ctx->vmi) == VMI_SUCCESS);
}

/**
 * Resume VM
 */
bool vmi_engine_resume_vm(vmi_context_t *ctx) {
    if (!ctx || !ctx->initialized) {
        return false;
    }

    return (vmi_resume_vm(ctx->vmi) == VMI_SUCCESS);
}

/**
 * Print statistics
 */
void vmi_print_stats(vmi_context_t *ctx) {
    if (!ctx) return;

    time_t now = time(NULL);
    double uptime = difftime(now, ctx->start_time);

    printf("\n[VMI] Engine Statistics:\n");
    printf("  VM Name: %s\n", ctx->vm_name);
    printf("  Uptime: %.0f seconds\n", uptime);
    printf("  Total Processes Scanned: %lu\n", ctx->total_processes);
    printf("  Total Detections: %lu\n", ctx->total_detections);
    printf("  OS Type: %s\n", ctx->os_type == VMI_OS_LINUX ? "Linux" : 
                               ctx->os_type == VMI_OS_WINDOWS ? "Windows" : "Unknown");
    printf("\n");
}

/**
 * Get process info by PID
 */
bool vmi_get_process_info(vmi_context_t *ctx, vmi_pid_t pid, process_info_t *info) {
    if (!ctx || !ctx->initialized || !info) {
        return false;
    }

    /* Get all processes and find matching PID */
    process_info_t *all_processes = malloc(sizeof(process_info_t) * MAX_PROCESSES);
    if (!all_processes) {
        return false;
    }

    int count = vmi_get_process_list(ctx, all_processes, MAX_PROCESSES);
    bool found = false;

    for (int i = 0; i < count; i++) {
        if (all_processes[i].pid == pid) {
            memcpy(info, &all_processes[i], sizeof(process_info_t));
            found = true;
            break;
        }
    }

    free(all_processes);
    return found;
}

/**
 * Get memory regions for process (stub - requires additional VMI introspection)
 */
int vmi_get_memory_regions(vmi_context_t *ctx, vmi_pid_t pid, 
                           memory_region_t *regions, int max_regions) {
    if (!ctx || !ctx->initialized || !regions) {
        return -1;
    }

    fprintf(stderr, "[TODO] Memory region enumeration requires VM-specific implementation\n");
    fprintf(stderr, "[INFO] Need to parse /proc/pid/maps (Linux) or VAD tree (Windows)\n");
    
    // TODO: Implement for Linux: read /proc/<pid>/maps from guest
    // TODO: Implement for Windows: walk VAD (Virtual Address Descriptor) tree
    
    return 0;
}
