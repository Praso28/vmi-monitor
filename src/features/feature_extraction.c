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
    strncpy(fv->process_name, proc->name, sizeof(fv->process_name) - 1);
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
        uint16_t e_type = *(uint16_t*)(header + 16);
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
 * Extract behavioral features (stub - requires event monitoring)
 */
bool extract_behavioral_features(vmi_context_t *ctx, process_info_t *proc, double *features, int offset) {
    // TODO: Implement with VMI event monitoring
    // Track: syscalls, file operations, network activity, etc.
    
    /* For now, set placeholder values */
    for (int i = 0; i < 10; i++) {
        features[offset + i] = 0.0;
    }
    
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
 * Check for suspicious patterns
 */
bool has_suspicious_patterns(uint8_t *data, size_t size) {
    if (!data || size == 0) {
        return false;
    }

    /* Look for common shellcode patterns */
    // NOP sleds (0x90 repeated)
    int nop_count = 0;
    for (size_t i = 0; i < size && i < 1000; i++) {
        if (data[i] == 0x90) {
            nop_count++;
            if (nop_count > 50) {
                return true;  // Likely NOP sled
            }
        } else {
            nop_count = 0;
        }
    }

    /* Check for common shellcode instructions */
    // TODO: Add more sophisticated pattern matching

    return false;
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
