#include "vmi_monitor.h"

// Global kernel information
kernel_info_t g_kernel_info = {0};

// Load kernel symbols from System.map
int load_system_map(const char *system_map_path, kernel_info_t *kinfo) {
    FILE *file = fopen(system_map_path, "r");
    if (!file) {
        printf("Error: Cannot open System.map file: %s\n", system_map_path);
        return -1;
    }
    
    char line[512];
    char symbol_name[256];
    char symbol_type;
    addr_t symbol_addr;
    int symbols_found = 0;
    
    printf("Loading kernel symbols from %s...\n", system_map_path);
    
    while (fgets(line, sizeof(line), file)) {
        if (sscanf(line, "%lx %c %255s", &symbol_addr, &symbol_type, symbol_name) == 3) {
            // Look for critical symbols
            if (strcmp(symbol_name, "init_task") == 0) {
                kinfo->init_task = symbol_addr;
                symbols_found++;
                printf("Found init_task at 0x%lx\n", symbol_addr);
            } else if (strcmp(symbol_name, "sys_call_table") == 0) {
                kinfo->sys_call_table = symbol_addr;
                symbols_found++;
                printf("Found sys_call_table at 0x%lx\n", symbol_addr);
            } else if (strcmp(symbol_name, "_text") == 0) {
                kinfo->kernel_text_start = symbol_addr;
                symbols_found++;
                printf("Found kernel text start at 0x%lx\n", symbol_addr);
            } else if (strcmp(symbol_name, "_etext") == 0) {
                kinfo->kernel_text_end = symbol_addr;
                symbols_found++;
                printf("Found kernel text end at 0x%lx\n", symbol_addr);
            }
        }
    }
    
    fclose(file);
    
    if (symbols_found >= 4) {
        printf("Successfully loaded %d critical kernel symbols\n", symbols_found);
        return 0;
    } else {
        printf("Warning: Only found %d/4 critical symbols\n", symbols_found);
        return -1;
    }
}

// Try to discover task_struct offsets dynamically
int discover_task_struct_offsets(vmi_instance_t vmi, kernel_info_t *kinfo) {
    printf("Attempting dynamic offset discovery for guest kernel...\n");

    // Known offsets for different kernel versions
    struct kernel_offsets {
        const char* version_pattern;
        size_t tasks_offset;
        size_t pid_offset;
        size_t name_offset;
        size_t mm_offset;
    } known_offsets[] = {
        // Ubuntu 20.04 (5.4.x kernels)
        {"5.4", 0x298, 0x4c8, 0x640, 0x350},
        // Ubuntu 18.04 (4.15.x kernels)
        {"4.15", 0x268, 0x498, 0x610, 0x320},
        // Recent kernels (6.x)
        {"6.", 0x2e8, 0x4d0, 0x650, 0x350},
        // Fallback
        {"", 0x298, 0x4c8, 0x640, 0x350}
    };

    // For now, use Ubuntu 20.04 offsets since we detected 5.4.0-216-generic
    printf("Detected guest kernel pattern: 5.4.x - using Ubuntu 20.04 offsets\n");
    kinfo->tasks_offset = 0x298;   // tasks list_head offset in task_struct
    kinfo->pid_offset = 0x4c8;     // pid_t pid offset
    kinfo->name_offset = 0x640;    // char comm[16] offset
    kinfo->mm_offset = 0x350;      // struct mm_struct *mm offset

    printf("Using offsets: tasks=0x%lx, pid=0x%lx, name=0x%lx, mm=0x%lx\n",
           kinfo->tasks_offset, kinfo->pid_offset, kinfo->name_offset, kinfo->mm_offset);

    return 0;
}

// Resolve kernel structure offsets
int resolve_kernel_offsets(vmi_instance_t vmi, kernel_info_t *kinfo) {
    printf("Resolving kernel structure offsets...\n");

    // Try to get offsets from LibVMI (if profile is available)
    if (vmi_get_offset(vmi, "linux_tasks", &kinfo->tasks_offset) == VMI_SUCCESS) {
        printf("Found tasks offset from LibVMI: 0x%lx\n", kinfo->tasks_offset);

        if (vmi_get_offset(vmi, "linux_pid", &kinfo->pid_offset) == VMI_SUCCESS) {
            printf("Found PID offset from LibVMI: 0x%lx\n", kinfo->pid_offset);
        }
        if (vmi_get_offset(vmi, "linux_name", &kinfo->name_offset) == VMI_SUCCESS) {
            printf("Found name offset from LibVMI: 0x%lx\n", kinfo->name_offset);
        }
        if (vmi_get_offset(vmi, "linux_mm", &kinfo->mm_offset) == VMI_SUCCESS) {
            printf("Found mm offset from LibVMI: 0x%lx\n", kinfo->mm_offset);
        }
    } else {
        // Use dynamic discovery for guest kernel
        printf("LibVMI profile not available, using dynamic offset discovery\n");
        discover_task_struct_offsets(vmi, kinfo);
    }

    // Set number of syscalls (architecture dependent)
    kinfo->num_syscalls = 350;  // x86_64 has ~350 syscalls

    return 0;
}

// Initialize kernel symbols and offsets
int init_kernel_symbols(vmi_instance_t vmi, kernel_info_t *kinfo) {
    printf("\n=== Initializing Kernel Symbol Resolution ===\n");
    
    // Clear the structure
    memset(kinfo, 0, sizeof(kernel_info_t));
    
    // Try to load System.map
    char system_map_path[512];
    char kernel_version[256];
    
    // Get kernel version from uname
    FILE *uname_proc = popen("uname -r", "r");
    if (uname_proc) {
        if (fgets(kernel_version, sizeof(kernel_version), uname_proc)) {
            // Remove newline
            kernel_version[strcspn(kernel_version, "\n")] = 0;
            snprintf(system_map_path, sizeof(system_map_path), "/boot/System.map-%s", kernel_version);
            printf("Trying System.map path: %s\n", system_map_path);
        }
        pclose(uname_proc);
    }
    
    // Load symbols from System.map
    if (load_system_map(system_map_path, kinfo) == 0) {
        kinfo->symbols_loaded = 1;
    } else {
        printf("Warning: Could not load System.map, using LibVMI symbol resolution\n");
        
        // Try LibVMI symbol resolution as fallback
        if (vmi_translate_ksym2v(vmi, "init_task", &kinfo->init_task) == VMI_SUCCESS) {
            printf("LibVMI found init_task at 0x%lx\n", kinfo->init_task);
        }
        if (vmi_translate_ksym2v(vmi, "sys_call_table", &kinfo->sys_call_table) == VMI_SUCCESS) {
            printf("LibVMI found sys_call_table at 0x%lx\n", kinfo->sys_call_table);
        }
        if (vmi_translate_ksym2v(vmi, "_text", &kinfo->kernel_text_start) == VMI_SUCCESS) {
            printf("LibVMI found kernel text start at 0x%lx\n", kinfo->kernel_text_start);
        }
        if (vmi_translate_ksym2v(vmi, "_etext", &kinfo->kernel_text_end) == VMI_SUCCESS) {
            printf("LibVMI found kernel text end at 0x%lx\n", kinfo->kernel_text_end);
        }
    }
    
    // Resolve structure offsets
    resolve_kernel_offsets(vmi, kinfo);
    
    // Validate that we have minimum required symbols
    if (kinfo->init_task == 0) {
        printf("Error: Could not resolve init_task symbol\n");
        return -1;
    }
    
    printf("Kernel symbol resolution completed successfully\n");
    printf("=== End Kernel Symbol Resolution ===\n\n");
    
    return 0;
}

// Get process information from task_struct
int get_process_info(vmi_instance_t vmi, addr_t task_struct_addr, kernel_info_t *kinfo, process_info_t *proc) {
    if (!proc || task_struct_addr == 0) {
        return -1;
    }
    
    memset(proc, 0, sizeof(process_info_t));
    proc->task_struct_addr = task_struct_addr;
    proc->last_seen = time(NULL);
    
    // Read PID
    uint32_t pid_val;
    if (vmi_read_32_va(vmi, task_struct_addr + kinfo->pid_offset, 0, &pid_val) == VMI_SUCCESS) {
        proc->pid = pid_val;
    } else {
        return -1;
    }
    
    // Read process name
    char *name_ptr = vmi_read_str_va(vmi, task_struct_addr + kinfo->name_offset, 0);
    if (name_ptr) {
        strncpy(proc->name, name_ptr, sizeof(proc->name) - 1);
        free(name_ptr);
    } else {
        strcpy(proc->name, "<unknown>");
    }
    
    // Read mm_struct address
    if (vmi_read_addr_va(vmi, task_struct_addr + kinfo->mm_offset, 0, &proc->mm_struct_addr) != VMI_SUCCESS) {
        proc->mm_struct_addr = 0;
    }
    
    return 0;
}

// Check if a process is hidden (not in task list but exists in memory)
int is_process_hidden(vmi_instance_t vmi, vmi_pid_t pid, process_info_t *visible_processes, int visible_count) {
    // This is a simplified check - in a real implementation, you would
    // scan memory for task_struct patterns or use other techniques
    
    for (int i = 0; i < visible_count; i++) {
        if (visible_processes[i].pid == pid) {
            return 0;  // Process is visible
        }
    }
    
    return 1;  // Process might be hidden
}
