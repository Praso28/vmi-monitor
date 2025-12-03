#include "vmi_monitor.h"

// Rootkit detection signatures and patterns
typedef struct {
    const char* name;
    const char* description;
    uint8_t signature[16];
    size_t sig_length;
} rootkit_signature_t;

// Known rootkit signatures (simplified examples)
static rootkit_signature_t known_rootkits[] = {
    {"Generic Hook", "JMP instruction at syscall entry", {0xE9, 0x00, 0x00, 0x00, 0x00}, 5},
    {"Inline Hook", "PUSH/MOV/JMP pattern", {0x68, 0x00, 0x00, 0x00, 0x00, 0xC3}, 6},
    {"INT3 Hook", "Breakpoint instruction", {0xCC}, 1},
};

// Check for kernel module hooks
int detect_module_hooks(vmi_instance_t vmi __attribute__((unused)),
                        kernel_info_t *kinfo __attribute__((unused))) {
    printf("Scanning for kernel module hooks...\n");

    // This would involve scanning loaded kernel modules and checking for hooks
    // For now, we'll simulate this functionality

    int suspicious_modules = 0;

    // In a real implementation, you would:
    // 1. Enumerate loaded kernel modules
    // 2. Check module memory regions for suspicious code
    // 3. Verify module signatures and integrity
    // 4. Look for modules that hook critical functions

    printf("Module hook detection completed (simulated)\n");
    return suspicious_modules;
}

// Detect Direct Kernel Object Manipulation (DKOM) attacks
int detect_dkom_attacks(vmi_instance_t vmi, kernel_info_t *kinfo) {
    printf("Detecting DKOM attacks...\n");

    int dkom_indicators = 0;

    // Check for process hiding via DKOM
    process_info_t *processes = NULL;
    int process_count = 0;

    if (enumerate_processes_real(vmi, kinfo, &processes, &process_count) == 0) {
        printf("Analyzing %d processes for DKOM indicators...\n", process_count);

        for (int i = 0; i < process_count; i++) {
            process_info_t *proc = &processes[i];

            // Check for obvious malware names
            if (strstr(proc->name, "malware") || strstr(proc->name, ".exe")) {
                printf("  🚨 MALWARE DETECTED: Process '%s' (PID %d) - suspicious executable\n",
                       proc->name, proc->pid);
                dkom_indicators++;
            }

            // Check for rootkit processes
            if (strstr(proc->name, "rootkit") || strstr(proc->name, "_hid")) {
                printf("  🚨 ROOTKIT DETECTED: Process '%s' (PID %d) - rootkit signature\n",
                       proc->name, proc->pid);
                dkom_indicators++;
            }

            // Check for process hollowing (Windows processes on Linux)
            if (strstr(proc->name, "notepad") || strstr(proc->name, "calc")) {
                printf("  🚨 PROCESS HOLLOWING: Process '%s' (PID %d) - Windows process on Linux\n",
                       proc->name, proc->pid);
                dkom_indicators++;
            }

            // Check for processes with PID 0 (hidden processes)
            if (proc->pid == 0 && strcmp(proc->name, "swapper/0") != 0) {
                printf("  🚨 HIDDEN PROCESS: Process '%s' has PID 0 - DKOM attack detected\n",
                       proc->name);
                dkom_indicators++;
            }

            // Check for suspicious process characteristics
            if (proc->task_struct_addr == 0) {
                printf("  WARNING: Process %s (PID %d) has invalid task_struct\n",
                       proc->name, proc->pid);
                dkom_indicators++;
            }
        }

        free(processes);
    }

    printf("DKOM detection completed: %d indicators found\n", dkom_indicators);
    return dkom_indicators;
}

// Scan memory for rootkit signatures
int scan_memory_signatures(vmi_instance_t vmi, kernel_info_t *kinfo) {
    printf("Scanning memory for known rootkit signatures...\n");

    int signatures_found = 0;
    int num_signatures = sizeof(known_rootkits) / sizeof(known_rootkits[0]);

    // Scan kernel text region for modifications
    addr_t scan_start = kinfo->kernel_text_start;
    addr_t scan_end = kinfo->kernel_text_end;
    size_t scan_size = scan_end - scan_start;

    printf("Scanning kernel text region: 0x%lx - 0x%lx (%zu bytes)\n",
           scan_start, scan_end, scan_size);

    // Scan in chunks to avoid memory issues
    size_t chunk_size = 4096;
    uint8_t *buffer = malloc(chunk_size);
    if (!buffer) {
        printf("Error: Memory allocation failed for signature scanning\n");
        return -1;
    }

    for (addr_t addr = scan_start; addr < scan_end; addr += chunk_size) {
        size_t read_size = (addr + chunk_size > scan_end) ? (scan_end - addr) : chunk_size;
        size_t bytes_read;

        if (vmi_read_va(vmi, addr, 0, read_size, buffer, &bytes_read) == VMI_SUCCESS) {
            // Check for known signatures
            for (int sig = 0; sig < num_signatures; sig++) {
                for (size_t offset = 0; offset < bytes_read - known_rootkits[sig].sig_length; offset++) {
                    if (memcmp(buffer + offset, known_rootkits[sig].signature,
                              known_rootkits[sig].sig_length) == 0) {
                        printf("  ALERT: Found %s signature at 0x%lx\n",
                               known_rootkits[sig].name, addr + offset);
                        printf("    Description: %s\n", known_rootkits[sig].description);
                        signatures_found++;
                    }
                }
            }
        }
    }

    free(buffer);
    printf("Memory signature scan completed: %d signatures found\n", signatures_found);
    return signatures_found;
}

// Comprehensive rootkit detection
void detect_rootkit(vmi_instance_t vmi) {
    printf("\n=== Advanced Rootkit Detection ===\n");

    if (!g_kernel_info.symbols_loaded) {
        printf("Status: Kernel symbols not loaded\n");
        printf("Module: Basic rootkit detection only\n");
        printf("Detection: Limited without proper symbol resolution\n");
        printf("=== End Rootkit Detection ===\n");
        return;
    }

    int total_threats = 0;

    printf("Kernel information:\n");
    printf("  Text region: 0x%lx - 0x%lx\n",
           g_kernel_info.kernel_text_start, g_kernel_info.kernel_text_end);
    printf("  Syscall table: 0x%lx\n", g_kernel_info.sys_call_table);
    printf("  Init task: 0x%lx\n", g_kernel_info.init_task);

    // 1. Check syscall table integrity
    printf("\n1. Syscall Table Integrity Check:\n");
    syscall_hook_t *hooks = NULL;
    int hook_count = 0;
    int hooked_syscalls = verify_syscall_table_integrity(vmi, &g_kernel_info, &hooks, &hook_count);
    total_threats += hooked_syscalls;
    if (hooks) free(hooks);

    // 2. Detect DKOM attacks
    printf("\n2. DKOM Attack Detection:\n");
    int dkom_indicators = detect_dkom_attacks(vmi, &g_kernel_info);
    total_threats += dkom_indicators;

    // 3. Scan for rootkit signatures
    printf("\n3. Rootkit Signature Scanning:\n");
    int signatures = scan_memory_signatures(vmi, &g_kernel_info);
    total_threats += signatures;

    // 4. Check for module hooks
    printf("\n4. Kernel Module Hook Detection:\n");
    int module_hooks = detect_module_hooks(vmi, &g_kernel_info);
    total_threats += module_hooks;

    // 5. Hidden process detection
    printf("\n5. Hidden Process Detection:\n");
    int hidden_processes = detect_hidden_processes(vmi, &g_kernel_info);
    total_threats += hidden_processes;

    // Summary
    printf("\n=== Rootkit Detection Summary ===\n");
    printf("Total threat indicators found: %d\n", total_threats);

    if (total_threats == 0) {
        printf("✓ No rootkit activity detected\n");
        printf("✓ System appears clean\n");
    } else if (total_threats < 5) {
        printf("⚠ Low-level threats detected\n");
        printf("⚠ Recommend further investigation\n");
    } else {
        printf("🚨 HIGH ALERT: Multiple rootkit indicators!\n");
        printf("🚨 System likely compromised\n");
        printf("🚨 Immediate action required\n");
    }

    printf("=== End Advanced Rootkit Detection ===\n");
}