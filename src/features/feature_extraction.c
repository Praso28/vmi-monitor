/**
 * Feature Extraction Implementation
 */

#include "feature_extraction.h"
#include <math.h>
#include <string.h>

/* Feature indices */
#define F_MEM_REGIONS 0
#define F_EXEC_REGIONS 1
#define F_WRITABLE_EXEC 2
#define F_IMAGE_SIZE 3
#define F_ENTRY_POINT 4
#define F_SECTION_COUNT 5
#define F_IMPORT_COUNT 6
#define F_EXPORT_COUNT 7
#define F_CODE_ENTROPY 8
#define F_DATA_ENTROPY 9
#define F_TOTAL_ENTROPY 10

/**
 * Extract complete feature vector
 */
bool extract_features(vmi_context_t *ctx, process_info_t *proc, feature_vector_t *fv) {
    if (!ctx || !proc || !fv) {
        return false;
    }

    memset(fv, 0, sizeof(feature_vector_t));
    fv->pid = proc->pid;
    /* Safe string copy with explicit null termination */
    size_t name_len = strlen(proc->name);
    if (name_len >= sizeof(fv->process_name)) {
        name_len = sizeof(fv->process_name) - 1;
    }
    memcpy(fv->process_name, proc->name, name_len);
    fv->process_name[name_len] = '\0';
    fv->timestamp = time(NULL);
    fv->num_features = FEATURE_VECTOR_SIZE;

    int offset = 0;

    /* Extract different feature categories */
    if (!extract_memory_features(ctx, proc, fv->features, offset)) {
        fprintf(stderr, "[WARN] Failed to extract memory features for PID %d\n", proc->pid);
    }
    offset += 15;

    if (!extract_structural_features(ctx, proc, fv->features, offset)) {
        fprintf(stderr, "[WARN] Failed to extract structural features for PID %d\n", proc->pid);
    }
    offset += 15;

    if (!extract_statistical_features(ctx, proc, fv->features, offset)) {
        fprintf(stderr, "[WARN] Failed to extract statistical features for PID %d\n", proc->pid);
    }
    offset += 10;

    if (!extract_behavioral_features(ctx, proc, fv->features, offset)) {
        fprintf(stderr, "[WARN] Failed to extract behavioral features for PID %d\n", proc->pid);
    }
    offset += 10;

    /* Set feature names */
    snprintf(fv->feature_names[F_MEM_REGIONS], 64, "memory_regions");
    snprintf(fv->feature_names[F_EXEC_REGIONS], 64, "exec_regions");
    snprintf(fv->feature_names[F_WRITABLE_EXEC], 64, "writable_exec_regions");
    // ... more feature names

    return true;
}

/**
 * Extract memory-based features
 */
bool extract_memory_features(vmi_context_t *ctx, process_info_t *proc, double *features, int offset) {
    if (!ctx || !proc || !features) {
        return false;
    }

    memory_region_t regions[256];
    int num_regions = vmi_get_memory_regions(ctx, proc->pid, regions, 256);

    if (num_regions < 0) {
        // If we can't get regions, use defaults
        features[offset + 0] = 0;  // Total regions
        features[offset + 1] = 0;  // Executable regions
        features[offset + 2] = 0;  // Writable+Executable regions
        return false;
    }

    int exec_count = 0;
    int wx_count = 0;
    uint64_t total_mem = 0;

    for (int i = 0; i < num_regions; i++) {
        total_mem += regions[i].size;
        if (regions[i].is_executable) {
            exec_count++;
            if (regions[i].is_writable) {
                wx_count++;  // Suspicious: writable + executable
            }
        }
    }

    features[offset + 0] = (double)num_regions;
    features[offset + 1] = (double)exec_count;
    features[offset + 2] = (double)wx_count;
    features[offset + 3] = (double)total_mem / (1024.0 * 1024.0);  // MB
    features[offset + 4] = (double)proc->image_size / (1024.0 * 1024.0);

    /* Check for common process hollowing indicators */
    features[offset + 5] = (wx_count > 0) ? 1.0 : 0.0;  // Has W+X regions
    features[offset + 6] = (exec_count > 5) ? 1.0 : 0.0;  // Many exec regions

    return true;
}

/**
 * Extract structural features (PE/ELF headers)
 */
bool extract_structural_features(vmi_context_t *ctx, process_info_t *proc, double *features, int offset) {
    if (!ctx || !proc || !features) {
        return false;
    }

    /* Read first page of process memory (contains PE/ELF header) */
    uint8_t header[4096];
    size_t bytes_read = vmi_read_process_memory(ctx, proc->pid, proc->image_base, 
                                                 header, sizeof(header));

    if (bytes_read < 64) {
        // Can't read header
        for (int i = 0; i < 15; i++) {
            features[offset + i] = 0.0;
        }
        return false;
    }

    /* Check if PE (Windows) */
    if (header[0] == 'M' && header[1] == 'Z') {
        // DOS header found
        uint32_t pe_offset = *(uint32_t*)(header + 0x3C);
        
        if (pe_offset < 4096 - 4 && header[pe_offset] == 'P' && header[pe_offset + 1] == 'E') {
            features[offset + 0] = 1.0;  // Is PE
            
            // Extract PE characteristics
            uint16_t num_sections = *(uint16_t*)(header + pe_offset + 6);
            uint32_t entry_point = *(uint32_t*)(header + pe_offset + 40);
            
            features[offset + 1] = (double)num_sections;
            features[offset + 2] = (double)entry_point;
            
            // More PE-specific features
            features[offset + 3] = (entry_point == 0) ? 1.0 : 0.0;  // Suspicious: no entry point
        }
    }
    /* Check if ELF (Linux) */
    else if (header[0] == 0x7f && header[1] == 'E' && header[2] == 'L' && header[3] == 'F') {
        features[offset + 0] = 2.0;  // Is ELF

        // ELF header parsing
        uint64_t e_entry = *(uint64_t*)(header + 24);
        uint16_t e_shnum = *(uint16_t*)(header + 60);

        features[offset + 1] = (double)e_shnum;  // Section count
        features[offset + 2] = (double)e_entry;
        features[offset + 3] = (e_entry == 0) ? 1.0 : 0.0;
    } else {
        features[offset + 0] = 0.0;  // Unknown format (suspicious!)
    }

    /* Check for header anomalies */
    features[offset + 10] = (bytes_read < 4096) ? 1.0 : 0.0;  // Incomplete header
    
    return true;
}

/**
 * Extract statistical features
 */
bool extract_statistical_features(vmi_context_t *ctx, process_info_t *proc, double *features, int offset) {
    if (!ctx || !proc || !features) {
        return false;
    }

    /* Read code section for entropy analysis */
    uint8_t code_data[4096];
    size_t bytes_read = vmi_read_process_memory(ctx, proc->pid, proc->entry_point, 
                                                 code_data, sizeof(code_data));

    if (bytes_read > 0) {
        double entropy = calculate_entropy(code_data, bytes_read);
        features[offset + 0] = entropy;
        
        /* High entropy can indicate packed/encrypted code */
        features[offset + 1] = (entropy > 7.0) ? 1.0 : 0.0;  // Suspicious high entropy
        
        /* Check for suspicious patterns */
        features[offset + 2] = has_suspicious_patterns(code_data, bytes_read) ? 1.0 : 0.0;
    }

    return true;
}

/**
 * Extract behavioral features from process state
 * These features capture runtime behavior indicators
 */
bool extract_behavioral_features(vmi_context_t *ctx, process_info_t *proc, double *features, int offset) {
    if (!ctx || !proc || !features) {
        return false;
    }

    /* Feature indices within behavioral category */
    #define BF_THREAD_COUNT      0
    #define BF_HANDLE_COUNT      1
    #define BF_PARENT_MISMATCH   2
    #define BF_HIDDEN_PROCESS    3
    #define BF_HOLLOW_INDICATOR  4
    #define BF_INJECTION_SCORE   5
    #define BF_PRIVILEGE_LEVEL   6
    #define BF_MEMORY_ANOMALY    7
    #define BF_TIMING_ANOMALY    8
    #define BF_NETWORK_ACTIVITY  9

    /* Initialize all behavioral features to 0 */
    for (int i = 0; i < 10; i++) {
        features[offset + i] = 0.0;
    }

    /*
     * Feature 1: Thread count anomaly
     * Malware often creates many threads for parallel operations
     */
    /* Would need to walk thread list - simplified heuristic */
    features[offset + BF_THREAD_COUNT] = 1.0; /* Default single thread */

    /*
     * Feature 2: Parent process mismatch
     * Check if parent PID makes sense (e.g., svchost should have services.exe parent)
     */
    if (proc->parent_pid > 0) {
        process_info_t parent_info;
        if (vmi_get_process_info(ctx, proc->parent_pid, &parent_info)) {
            /* Check for suspicious parent relationships */
            /* e.g., cmd.exe spawned by unusual parent */
            if (strstr(proc->name, "cmd") != NULL || strstr(proc->name, "powershell") != NULL) {
                /* Command shells spawned by non-explorer processes are suspicious */
                if (strstr(parent_info.name, "explorer") == NULL &&
                    strstr(parent_info.name, "bash") == NULL &&
                    strstr(parent_info.name, "terminal") == NULL) {
                    features[offset + BF_PARENT_MISMATCH] = 1.0;
                }
            }
        }
    }

    /*
     * Feature 3: Hidden process detection
     * Compare process list from different sources (EPROCESS list vs handle table)
     */
    /* This would require cross-referencing multiple kernel structures */
    features[offset + BF_HIDDEN_PROCESS] = 0.0;

    /*
     * Feature 4: Process hollowing indicators
     * Check for signs of hollowed process
     */
    double hollow_score = 0.0;

    /* Check if image base matches expected location */
    if (proc->image_base == 0) {
        hollow_score += 0.3;
    }

    /* Check entry point validity */
    if (proc->entry_point == 0 || proc->entry_point == 0xFFFFFFFF) {
        hollow_score += 0.3;
    }

    /* Read first bytes of image to check for valid header */
    uint8_t header[4];
    size_t bytes_read = vmi_read_process_memory(ctx, proc->pid, proc->image_base, header, 4);
    if (bytes_read >= 2) {
        /* Check for valid PE (MZ) or ELF magic */
        bool valid_header = (header[0] == 'M' && header[1] == 'Z') ||  /* PE */
                           (header[0] == 0x7f && header[1] == 'E');    /* ELF */
        if (!valid_header) {
            hollow_score += 0.4;
        }
    } else {
        hollow_score += 0.2; /* Can't read header */
    }

    features[offset + BF_HOLLOW_INDICATOR] = hollow_score;

    /*
     * Feature 5: Code injection score
     * Look for signs of injected code
     */
    double injection_score = 0.0;

    /* Get memory regions and check for suspicious patterns */
    memory_region_t regions[64];
    int num_regions = vmi_get_memory_regions(ctx, proc->pid, regions, 64);

    if (num_regions > 0) {
        int wx_regions = 0;
        int exec_regions = 0;

        for (int i = 0; i < num_regions; i++) {
            if (regions[i].is_executable) {
                exec_regions++;
                if (regions[i].is_writable) {
                    wx_regions++; /* W+X is suspicious */
                }
            }
        }

        /* Many W+X regions indicate possible injection */
        if (wx_regions > 0) {
            injection_score += 0.3 * wx_regions;
        }

        /* Too many executable regions is suspicious */
        if (exec_regions > 10) {
            injection_score += 0.2;
        }
    }

    features[offset + BF_INJECTION_SCORE] = (injection_score > 1.0) ? 1.0 : injection_score;

    /*
     * Feature 6: Privilege level
     * Check if process has elevated privileges
     */
    /* Would need to check token/capabilities - simplified */
    features[offset + BF_PRIVILEGE_LEVEL] = 0.0;

    /*
     * Feature 7: Memory anomaly score
     * Check for unusual memory patterns
     */
    double mem_anomaly = 0.0;

    /* Very large or very small image size is suspicious */
    if (proc->image_size < 4096) {
        mem_anomaly += 0.3; /* Suspiciously small */
    } else if (proc->image_size > 100 * 1024 * 1024) {
        mem_anomaly += 0.2; /* Suspiciously large (>100MB) */
    }

    features[offset + BF_MEMORY_ANOMALY] = mem_anomaly;

    /*
     * Feature 8: Timing anomaly
     * Check process start time for anomalies
     */
    /* Would compare against system boot time */
    features[offset + BF_TIMING_ANOMALY] = 0.0;

    /*
     * Feature 9: Network activity indicator
     * Would require monitoring network syscalls
     */
    features[offset + BF_NETWORK_ACTIVITY] = 0.0;

    return true;
}

/**
 * Calculate Shannon entropy
 */
double calculate_entropy(uint8_t *data, size_t size) {
    if (!data || size == 0) {
        return 0.0;
    }

    /* Count byte frequencies */
    uint64_t freq[256] = {0};
    for (size_t i = 0; i < size; i++) {
        freq[data[i]]++;
    }

    /* Calculate entropy */
    double entropy = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] > 0) {
            double p = (double)freq[i] / size;
            entropy -= p * log2(p);
        }
    }

    return entropy;
}

/**
 * Check for suspicious patterns in memory
 * Detects common shellcode, packing, and injection indicators
 */
bool has_suspicious_patterns(uint8_t *data, size_t size) {
    if (!data || size == 0) {
        return false;
    }

    int suspicious_score = 0;

    /* Pattern 1: NOP sleds (0x90 repeated) */
    int nop_count = 0;
    for (size_t i = 0; i < size && i < 2000; i++) {
        if (data[i] == 0x90) {
            nop_count++;
            if (nop_count > 30) {
                suspicious_score += 2;
                break;
            }
        } else {
            nop_count = 0;
        }
    }

    /* Pattern 2: Common x86/x64 shellcode sequences */
    for (size_t i = 0; i < size - 4; i++) {
        /* GetPC (get program counter) patterns */
        /* call $+5; pop reg - common shellcode technique */
        if (data[i] == 0xE8 && data[i+1] == 0x00 && data[i+2] == 0x00 &&
            data[i+3] == 0x00 && data[i+4] == 0x00) {
            if (i + 5 < size && (data[i+5] >= 0x58 && data[i+5] <= 0x5F)) {
                suspicious_score += 3; /* call $+5; pop */
            }
        }

        /* fstenv/fnstenv - used to get EIP in shellcode */
        if ((data[i] == 0xD9 && data[i+1] == 0x74) ||
            (data[i] == 0xD9 && data[i+1] == 0xEE)) {
            suspicious_score += 2;
        }

        /* int 0x80 (Linux syscall) */
        if (data[i] == 0xCD && data[i+1] == 0x80) {
            suspicious_score += 1;
        }

        /* syscall instruction (x64) */
        if (data[i] == 0x0F && data[i+1] == 0x05) {
            suspicious_score += 1;
        }

        /* sysenter instruction */
        if (data[i] == 0x0F && data[i+1] == 0x34) {
            suspicious_score += 1;
        }
    }

    /* Pattern 3: XOR decoder patterns */
    /* xor reg, reg followed by loop */
    for (size_t i = 0; i < size - 10; i++) {
        /* xor ecx, ecx; mov cl, XX - common decoder setup */
        if (data[i] == 0x31 && data[i+1] == 0xC9 &&
            data[i+2] == 0xB1) {
            suspicious_score += 2;
        }

        /* xor byte ptr [reg], key; inc/dec reg; loop */
        if ((data[i] == 0x80 && (data[i+1] & 0xF8) == 0x30)) {
            suspicious_score += 1;
        }
    }

    /* Pattern 4: Push/ret for indirect jumps */
    for (size_t i = 0; i < size - 5; i++) {
        /* push imm32; ret - used to jump to address */
        if (data[i] == 0x68 && data[i+5] == 0xC3) {
            suspicious_score += 2;
        }
    }

    /* Pattern 5: API hashing patterns (common in shellcode) */
    /* ror edi, 0x0D - common API hash rotation */
    for (size_t i = 0; i < size - 3; i++) {
        if (data[i] == 0xC1 && data[i+1] == 0xCF && data[i+2] == 0x0D) {
            suspicious_score += 3;
        }
    }

    /* Pattern 6: Null-free shellcode indicators */
    /* Many consecutive non-null bytes with specific patterns */
    int null_count = 0;
    for (size_t i = 0; i < size && i < 500; i++) {
        if (data[i] == 0x00) null_count++;
    }
    /* Shellcode often avoids nulls */
    if (size > 100 && null_count == 0) {
        suspicious_score += 1;
    }

    /* Pattern 7: Metasploit/Cobalt Strike signatures */
    /* MZ header at unusual offset (reflective loading) */
    for (size_t i = 0x100; i < size - 2 && i < 0x1000; i++) {
        if (data[i] == 'M' && data[i+1] == 'Z') {
            suspicious_score += 3; /* Embedded PE */
        }
    }

    return suspicious_score >= 3;
}

/**
 * Print feature vector
 */
void print_feature_vector(feature_vector_t *fv) {
    if (!fv) return;

    printf("\n=== Feature Vector ===\n");
    printf("PID: %d, Process: %s\n", fv->pid, fv->process_name);
    printf("Label: %s\n", fv->is_malicious ? "MALICIOUS" : "BENIGN");
    printf("Features (%d):\n", fv->num_features);
    
    for (int i = 0; i < fv->num_features && i < 20; i++) {  // Print first 20
        printf("  [%2d] %-25s: %.4f\n", i, 
               fv->feature_names[i][0] ? fv->feature_names[i] : "unnamed",
               fv->features[i]);
    }
    printf("...\n");
}

/**
 * Save feature vector to CSV
 */
bool save_feature_vector_csv(const char *filename, feature_vector_t *fv) {
    if (!filename || !fv) {
        return false;
    }

    FILE *fp = fopen(filename, "a");
    if (!fp) {
        fprintf(stderr, "[ERROR] Cannot open file: %s\n", filename);
        return false;
    }

    /* Write feature values */
    fprintf(fp, "%d,%s,%d", fv->pid, fv->process_name, fv->is_malicious ? 1 : 0);
    for (int i = 0; i < fv->num_features; i++) {
        fprintf(fp, ",%.6f", fv->features[i]);
    }
    fprintf(fp, "\n");

    fclose(fp);
    return true;
}
