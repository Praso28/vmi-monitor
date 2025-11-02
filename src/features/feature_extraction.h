/**
 * Feature Extraction Module
 * 
 * Extracts features from VMI observations for ML-based detection
 * Features include memory patterns, PE/ELF characteristics, behavioral metrics
 */

#ifndef FEATURE_EXTRACTION_H
#define FEATURE_EXTRACTION_H

#include "../core/vmi_engine.h"
#include <stdint.h>

/* Feature vector size */
#define FEATURE_VECTOR_SIZE 50

/* Feature categories */
typedef enum {
    FEATURE_MEMORY = 0,
    FEATURE_STRUCTURAL = 1,
    FEATURE_BEHAVIORAL = 2,
    FEATURE_STATISTICAL = 3
} feature_category_t;

/* Feature vector structure */
typedef struct feature_vector {
    double features[FEATURE_VECTOR_SIZE];
    char feature_names[FEATURE_VECTOR_SIZE][64];
    int num_features;
    vmi_pid_t pid;
    char process_name[256];
    bool is_malicious;  // Ground truth label
    time_t timestamp;
} feature_vector_t;

/* Feature extraction API */

/**
 * Extract complete feature vector for a process
 * @param ctx VMI context
 * @param proc Process information
 * @param fv Feature vector to populate
 * @return true on success
 */
bool extract_features(vmi_context_t *ctx, process_info_t *proc, feature_vector_t *fv);

/**
 * Extract memory-based features
 * Features: memory regions count, RWX regions, executable heap, etc.
 */
bool extract_memory_features(vmi_context_t *ctx, process_info_t *proc, double *features, int offset);

/**
 * Extract structural features from PE/ELF headers
 * Features: entry point, sections, imports, exports, etc.
 */
bool extract_structural_features(vmi_context_t *ctx, process_info_t *proc, double *features, int offset);

/**
 * Extract behavioral features
 * Features: syscall patterns, file operations, network activity
 */
bool extract_behavioral_features(vmi_context_t *ctx, process_info_t *proc, double *features, int offset);

/**
 * Extract statistical features
 * Features: entropy, byte distribution, code vs data ratio
 */
bool extract_statistical_features(vmi_context_t *ctx, process_info_t *proc, double *features, int offset);

/**
 * Save feature vector to CSV file
 */
bool save_feature_vector_csv(const char *filename, feature_vector_t *fv);

/**
 * Load feature vectors from CSV
 */
int load_feature_vectors_csv(const char *filename, feature_vector_t **vectors);

/**
 * Print feature vector (for debugging)
 */
void print_feature_vector(feature_vector_t *fv);

/**
 * Calculate Shannon entropy of memory region
 */
double calculate_entropy(uint8_t *data, size_t size);

/**
 * Check for suspicious memory patterns
 */
bool has_suspicious_patterns(uint8_t *data, size_t size);

#endif /* FEATURE_EXTRACTION_H */
