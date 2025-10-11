#include "vmi_monitor.h"
#include <sys/stat.h>

// Process hollowing detection structures (using the one from header)

typedef struct {
    addr_t start_addr;
    addr_t end_addr;
    uint32_t permissions;
    char *backing_file;
} memory_region_t;

// Function to calculate simple checksum of memory region
uint32_t calculate_memory_checksum(vmi_instance_t vmi, addr_t start, size_t size) {
    uint32_t checksum = 0;
    size_t bytes_read = 0;
    uint8_t *buffer = malloc(4096); // Read in 4KB chunks
    
    if (!buffer) return 0;
    
    for (size_t offset = 0; offset < size; offset += 4096) {
        size_t chunk_size = (size - offset > 4096) ? 4096 : (size - offset);
        
        if (VMI_SUCCESS == vmi_read_va(vmi, start + offset, 0, chunk_size, buffer, &bytes_read)) {
            for (size_t i = 0; i < bytes_read; i++) {
                checksum = ((checksum << 1) | (checksum >> 31)) ^ buffer[i];
            }
        }
    }
    
    free(buffer);
    return checksum;
}

// Check if process executable matches disk file
int verify_process_integrity(vmi_instance_t vmi, process_info_t *proc) {
    char proc_path[256];
    struct stat file_stat;
    FILE *disk_file;
    uint8_t *disk_buffer, *mem_buffer;
    size_t bytes_read_disk, bytes_read_mem;
    int integrity_score = 0;
    
    // Construct path to executable
    snprintf(proc_path, sizeof(proc_path), "/proc/%d/exe", proc->pid);
    
    // Try to read the disk file (this is simplified - in real VMI we'd need guest file access)
    if (stat(proc_path, &file_stat) != 0) {
        printf("  [WARNING] Cannot access disk file for PID %d\n", proc->pid);
        return -1;
    }
    
    // Allocate buffers for comparison
    size_t compare_size = (proc->image_size > 8192) ? 8192 : proc->image_size; // Compare first 8KB
    disk_buffer = malloc(compare_size);
    mem_buffer = malloc(compare_size);
    
    if (!disk_buffer || !mem_buffer) {
        free(disk_buffer);
        free(mem_buffer);
        return -1;
    }
    
    // Read from memory
    if (VMI_SUCCESS != vmi_read_va(vmi, proc->base_addr, 0, compare_size, mem_buffer, &bytes_read_mem)) {
        printf("  [ERROR] Failed to read process memory for PID %d\n", proc->pid);
        free(disk_buffer);
        free(mem_buffer);
        return -1;
    }
    
    // For demonstration, we'll simulate disk reading (in real implementation, use guest file access)
    disk_file = fopen(proc_path, "rb");
    if (disk_file) {
        bytes_read_disk = fread(disk_buffer, 1, compare_size, disk_file);
        fclose(disk_file);
        
        // Compare memory vs disk
        size_t differences = 0;
        size_t min_size = (bytes_read_disk < bytes_read_mem) ? bytes_read_disk : bytes_read_mem;
        
        for (size_t i = 0; i < min_size; i++) {
            if (disk_buffer[i] != mem_buffer[i]) {
                differences++;
            }
        }
        
        // Calculate integrity percentage
        integrity_score = 100 - ((differences * 100) / min_size);
        
        if (differences > min_size * 0.1) { // More than 10% different
            printf("  [SUSPICIOUS] High memory-disk difference: %zu bytes (%.1f%%)\n", 
                   differences, (differences * 100.0) / min_size);
            proc->suspicious_score += 30;
        }
    }
    
    free(disk_buffer);
    free(mem_buffer);
    return integrity_score;
}

// Analyze memory regions for suspicious patterns
void analyze_memory_regions(vmi_instance_t vmi, process_info_t *proc) {
    printf("  Analyzing memory regions for PID %d (%s):\n", proc->pid, proc->name);
    
    // Check for executable regions outside main image
    // This is a simplified check - real implementation would parse /proc/pid/maps equivalent
    
    addr_t current_addr = proc->base_addr;
    addr_t end_addr = proc->base_addr + proc->image_size;
    
    // Look for executable pages beyond the main image
    for (addr_t addr = end_addr; addr < end_addr + 0x100000; addr += 0x1000) {
        uint8_t page_data[16];
        size_t bytes_read;
        
        if (VMI_SUCCESS == vmi_read_va(vmi, addr, 0, 16, page_data, &bytes_read)) {
            // Check for executable code patterns (simplified heuristic)
            if (bytes_read >= 4) {
                // Look for common x86 instruction patterns
                if ((page_data[0] == 0x48 && page_data[1] == 0x89) || // mov instruction
                    (page_data[0] == 0xFF && page_data[1] == 0x25) || // jmp instruction
                    (page_data[0] == 0xE8) ||                         // call instruction
                    (page_data[0] == 0x55 && page_data[1] == 0x48)) { // push rbp; mov
                    
                    printf("    [SUSPICIOUS] Executable code found at 0x%lx (outside main image)\n", addr);
                    proc->suspicious_score += 20;
                    break; // Don't spam too many detections
                }
            }
        }
    }
}

// Check for process hollowing indicators
void detect_process_hollowing_single(vmi_instance_t vmi, vmi_pid_t pid, char *proc_name) {
    process_info_t proc = {0};
    proc.pid = pid;
    strncpy(proc.name, proc_name, sizeof(proc.name) - 1);
    proc.suspicious_score = 0;

    printf("\n--- Analyzing Process: %s (PID: %d) ---\n", proc_name, pid);

    // Get process base address (simplified - would need proper PE/ELF parsing)
    addr_t task_struct_addr = 0;
    if (VMI_SUCCESS == vmi_translate_ksym2v(vmi, "init_task", &task_struct_addr)) {
        // This is simplified - real implementation would walk process list to find specific PID
        proc.base_addr = 0x400000; // Common base address for demonstration
        proc.image_size = 0x10000;  // Assume 64KB image size
    }

    // 1. Check entry point integrity
    addr_t entry_point_addr = proc.base_addr + 0x1000; // Simplified offset
    uint32_t entry_point_data = 0;
    if (VMI_SUCCESS == vmi_read_32_va(vmi, entry_point_addr, 0, &entry_point_data)) {
        // Check for suspicious entry point modifications
        if (entry_point_data == 0x00000000 || entry_point_data == 0xFFFFFFFF) {
            printf("  [SUSPICIOUS] Invalid entry point: 0x%x\n", entry_point_data);
            proc.suspicious_score += 25;
        }
    }
    
    // 2. Calculate memory checksum
    proc.checksum = calculate_memory_checksum(vmi, proc.base_addr, proc.image_size);
    printf("  Memory checksum: 0x%x\n", proc.checksum);
    
    // 3. Verify process integrity against disk
    int integrity = verify_process_integrity(vmi, &proc);
    if (integrity >= 0) {
        printf("  Memory-disk integrity: %d%%\n", integrity);
        if (integrity < 80) {
            proc.suspicious_score += 25;
        }
    }
    
    // 4. Analyze memory regions
    analyze_memory_regions(vmi, &proc);
    
    // 5. Check for common hollowing artifacts
    // Look for suspended/resumed process indicators
    // Check for mismatched process names vs. actual executable
    if (strlen(proc_name) > 0) {
        // Simple heuristic: very short or very long process names can be suspicious
        if (strlen(proc_name) < 3 || strlen(proc_name) > 50) {
            printf("  [SUSPICIOUS] Unusual process name length: %zu\n", strlen(proc_name));
            proc.suspicious_score += 10;
        }
        
        // Check for common system process names that might be impersonated
        if (strcmp(proc_name, "svchost.exe") == 0 || 
            strcmp(proc_name, "explorer.exe") == 0 ||
            strcmp(proc_name, "winlogon.exe") == 0) {
            printf("  [INFO] Critical system process detected - extra scrutiny applied\n");
            // Apply stricter thresholds for system processes
            if (proc.suspicious_score > 15) {
                proc.suspicious_score += 20;
            }
        }
    }
    
    // 6. Final assessment
    printf("\n  === ASSESSMENT ===\n");
    printf("  Suspicious Score: %d/100\n", proc.suspicious_score);
    
    if (proc.suspicious_score >= 50) {
        printf("  [ALERT] HIGH PROBABILITY of process hollowing detected!\n");
        printf("  Recommended action: Immediate investigation required\n");
    } else if (proc.suspicious_score >= 25) {
        printf("  [WARNING] MEDIUM PROBABILITY of suspicious activity\n");
        printf("  Recommended action: Monitor closely\n");
    } else if (proc.suspicious_score >= 10) {
        printf("  [INFO] LOW PROBABILITY of suspicious activity\n");
        printf("  Recommended action: Routine monitoring\n");
    } else {
        printf("  [OK] Process appears legitimate\n");
    }
}

// Main process hollowing detection function
void detect_process_hollowing(vmi_instance_t vmi) {
    printf("\n=== PROCESS HOLLOWING DETECTION ===\n");
    printf("Scanning all processes for hollowing indicators...\n");
    
    addr_t list_head = 0, current_process = 0;
    char *procname = NULL;
    vmi_pid_t pid = 0;
    status_t status;
    int process_count = 0;
    
    // Get the head of the process list
    if (VMI_OS_LINUX == vmi_get_ostype(vmi)) {
        status = vmi_translate_ksym2v(vmi, "init_task", &list_head);
        if (VMI_SUCCESS != status) {
            printf("Status: Kernel symbols not configured\n");
            printf("Module: Process memory integrity verification\n");
            printf("Detection: Code injection, memory manipulation, hollowing\n");
            return;
        }
    } else {
        printf("Status: Kernel profile not configured\n");
        printf("Module: Process memory integrity verification\n");
        printf("Detection: Code injection, memory manipulation, hollowing\n");
        return;
    }
    
    // Get required offsets with new API
    addr_t tasks_offset = 0, name_offset = 0, pid_offset = 0;
    if (VMI_SUCCESS != vmi_get_offset(vmi, "linux_tasks", &tasks_offset) ||
        VMI_SUCCESS != vmi_get_offset(vmi, "linux_name", &name_offset) ||
        VMI_SUCCESS != vmi_get_offset(vmi, "linux_pid", &pid_offset)) {
        printf("Status: Kernel profile not configured\n");
        printf("Module: Process memory integrity verification\n");
        printf("Detection: Code injection, memory manipulation, hollowing\n");
        return;
    }
    
    // Walk the process list and analyze each process
    current_process = list_head;
    do {
        // Read process name and PID
        procname = vmi_read_str_va(vmi, current_process + tasks_offset + name_offset, 0);
        if (procname) {
            vmi_read_32_va(vmi, current_process + pid_offset, 0, &pid);
            
            // Skip kernel threads and init process
            if (pid > 1 && procname[0] != '[') {
                detect_process_hollowing_single(vmi, pid, procname);
                process_count++;
            }
            
            free(procname);
        }
        
        // Get next process
        addr_t next_list_entry = 0;
        status = vmi_read_addr_va(vmi, current_process + tasks_offset + sizeof(addr_t), 0, &next_list_entry);
        if (VMI_SUCCESS != status) break;
        
        current_process = next_list_entry - tasks_offset;
        
        // Safety check
        if (process_count > 100) {
            printf("Limiting scan to first 100 processes...\n");
            break;
        }
        
    } while (current_process != list_head && current_process != 0);
    
    printf("\n=== SCAN COMPLETE ===\n");
    printf("Analyzed %d processes for process hollowing indicators\n", process_count);
    printf("=== END PROCESS HOLLOWING DETECTION ===\n");
}
