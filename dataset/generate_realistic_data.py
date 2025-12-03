#!/usr/bin/env python3
"""
Realistic Synthetic Data Generator for VMI Monitor
===================================================

Generates synthetic feature vectors with realistic overlap between classes,
making the classification task more challenging and representative of real-world
malware detection scenarios.

Key improvements over simple synthetic data:
1. Class overlap - some benign processes have suspicious features
2. Noise injection - realistic measurement noise
3. Feature correlations - features are not independent
4. Edge cases - borderline samples that are hard to classify
5. Realistic distributions based on published malware research

Usage:
    python dataset/generate_realistic_data.py --output dataset/realistic_data.csv
"""

import numpy as np
import pandas as pd
import argparse
from pathlib import Path

# Feature names matching our 50-feature vector
FEATURE_NAMES = [
    # Memory features (15)
    "mem_regions", "exec_regions", "wx_regions", "total_mem_mb", "image_size_mb",
    "has_wx", "many_exec", "anon_exec", "heap_exec", "stack_exec",
    "mem_f10", "mem_f11", "mem_f12", "mem_f13", "mem_f14",
    # Structural features (15)
    "file_type", "section_count", "entry_point", "no_entry", "import_count",
    "export_count", "has_tls", "has_resources", "has_debug", "has_reloc",
    "header_entropy", "struct_f11", "struct_f12", "struct_f13", "struct_f14",
    # Statistical features (10)
    "code_entropy", "high_entropy", "suspicious_patterns", "nop_sled_detected",
    "shellcode_score", "packer_detected", "stat_f6", "stat_f7", "stat_f8", "stat_f9",
    # Behavioral features (10)
    "thread_count", "handle_count", "parent_mismatch", "hidden_process",
    "hollow_indicator", "injection_score", "privilege_level",
    "memory_anomaly", "timing_anomaly", "network_activity"
]


def add_noise(values, noise_level=0.1):
    """Add Gaussian noise to values"""
    noise = np.random.normal(0, noise_level * np.std(values), len(values))
    return np.clip(values + noise, 0, None)


def generate_benign_samples(n_samples, difficulty='medium'):
    """
    Generate benign process features with realistic distributions.
    
    difficulty levels:
    - easy: Clear benign characteristics
    - medium: Some overlap with malware features
    - hard: Significant overlap (e.g., security tools, packers)
    """
    features = {}
    
    # Memory features - benign processes typically have fewer suspicious regions
    features["mem_regions"] = np.random.lognormal(3.5, 0.8, n_samples).astype(int)
    features["exec_regions"] = np.random.poisson(2, n_samples)
    features["wx_regions"] = np.random.choice([0, 0, 0, 0, 1], n_samples)  # Rare W+X
    features["total_mem_mb"] = np.random.lognormal(3, 1.2, n_samples)
    features["image_size_mb"] = np.random.lognormal(1, 1.5, n_samples)
    features["has_wx"] = (features["wx_regions"] > 0).astype(float)
    features["many_exec"] = (features["exec_regions"] > 5).astype(float)
    features["anon_exec"] = np.random.poisson(0.5, n_samples)
    features["heap_exec"] = np.random.choice([0, 0, 0, 0, 0, 1], n_samples)
    features["stack_exec"] = np.zeros(n_samples)  # Very rare in benign
    
    # Placeholder memory features
    for i in range(10, 15):
        features[f"mem_f{i}"] = np.random.uniform(0, 1, n_samples)
    
    # Structural features - benign have valid headers
    features["file_type"] = np.random.choice([1, 2], n_samples, p=[0.3, 0.7])  # PE or ELF
    features["section_count"] = np.random.poisson(5, n_samples) + 1
    features["entry_point"] = np.random.randint(0x1000, 0x50000, n_samples)
    features["no_entry"] = np.zeros(n_samples)  # Valid entry points
    features["import_count"] = np.random.lognormal(3, 0.8, n_samples).astype(int)
    features["export_count"] = np.random.poisson(5, n_samples)
    features["has_tls"] = np.random.choice([0, 1], n_samples, p=[0.7, 0.3])
    features["has_resources"] = np.random.choice([0, 1], n_samples, p=[0.3, 0.7])
    features["has_debug"] = np.random.choice([0, 1], n_samples, p=[0.4, 0.6])
    features["has_reloc"] = np.random.choice([0, 1], n_samples, p=[0.3, 0.7])
    features["header_entropy"] = np.random.uniform(3.5, 5.5, n_samples)
    
    for i in range(11, 15):
        features[f"struct_f{i}"] = np.random.uniform(0, 1, n_samples)
    
    # Statistical features - benign have lower entropy
    features["code_entropy"] = np.random.normal(5.5, 0.8, n_samples)
    features["high_entropy"] = (features["code_entropy"] > 7.0).astype(float)
    features["suspicious_patterns"] = np.random.choice([0, 0, 0, 0, 1], n_samples)
    features["nop_sled_detected"] = np.zeros(n_samples)
    features["shellcode_score"] = np.random.uniform(0, 0.2, n_samples)
    features["packer_detected"] = np.random.choice([0, 0, 0, 0, 1], n_samples)  # Some packed
    
    for i in range(6, 10):
        features[f"stat_f{i}"] = np.random.uniform(0, 1, n_samples)
    
    # Behavioral features - benign have normal behavior
    features["thread_count"] = np.random.poisson(4, n_samples) + 1
    features["handle_count"] = np.random.lognormal(3, 0.8, n_samples).astype(int)
    features["parent_mismatch"] = np.random.choice([0, 0, 0, 0, 1], n_samples)
    features["hidden_process"] = np.zeros(n_samples)
    features["hollow_indicator"] = np.random.uniform(0, 0.2, n_samples)
    features["injection_score"] = np.random.uniform(0, 0.15, n_samples)
    features["privilege_level"] = np.random.choice([0, 1, 2], n_samples, p=[0.6, 0.3, 0.1])
    features["memory_anomaly"] = np.random.uniform(0, 0.2, n_samples)
    features["timing_anomaly"] = np.random.uniform(0, 0.15, n_samples)
    features["network_activity"] = np.random.choice([0, 1], n_samples, p=[0.6, 0.4])
    
    # Add difficulty-based overlap
    if difficulty in ['medium', 'hard']:
        # Some benign processes look suspicious (security tools, debuggers)
        suspicious_idx = np.random.choice(n_samples, n_samples // 10, replace=False)
        features["code_entropy"][suspicious_idx] = np.random.uniform(6.5, 7.5, len(suspicious_idx))
        features["exec_regions"][suspicious_idx] = np.random.randint(4, 8, len(suspicious_idx))
        features["suspicious_patterns"][suspicious_idx] = 1
    
    if difficulty == 'hard':
        # More overlap - packed legitimate software
        packed_idx = np.random.choice(n_samples, n_samples // 5, replace=False)
        features["packer_detected"][packed_idx] = 1
        features["code_entropy"][packed_idx] = np.random.uniform(7.0, 7.8, len(packed_idx))
        features["high_entropy"][packed_idx] = 1
    
    return features


def generate_malware_samples(n_samples, difficulty='medium'):
    """
    Generate malware process features with realistic distributions.
    
    Includes various malware types:
    - Process hollowing
    - Code injection
    - Packed malware
    - Fileless malware
    """
    features = {}
    
    # Memory features - malware often has suspicious memory patterns
    features["mem_regions"] = np.random.lognormal(3.2, 0.6, n_samples).astype(int)
    features["exec_regions"] = np.random.poisson(5, n_samples) + 1
    features["wx_regions"] = np.random.poisson(1.5, n_samples)  # More W+X regions
    features["total_mem_mb"] = np.random.lognormal(2.5, 1.0, n_samples)
    features["image_size_mb"] = np.random.lognormal(0.5, 1.2, n_samples)  # Often smaller
    features["has_wx"] = (features["wx_regions"] > 0).astype(float)
    features["many_exec"] = (features["exec_regions"] > 5).astype(float)
    features["anon_exec"] = np.random.poisson(2, n_samples)  # Anonymous executable regions
    features["heap_exec"] = np.random.choice([0, 1], n_samples, p=[0.5, 0.5])
    features["stack_exec"] = np.random.choice([0, 1], n_samples, p=[0.8, 0.2])
    
    for i in range(10, 15):
        features[f"mem_f{i}"] = np.random.uniform(0.3, 1, n_samples)
    
    # Structural features - malware may have anomalies
    features["file_type"] = np.random.choice([1, 2], n_samples, p=[0.7, 0.3])
    features["section_count"] = np.random.poisson(4, n_samples) + 1
    features["entry_point"] = np.random.randint(0x1000, 0x100000, n_samples)
    features["no_entry"] = np.random.choice([0, 1], n_samples, p=[0.85, 0.15])
    features["import_count"] = np.random.lognormal(2.5, 1.0, n_samples).astype(int)
    features["export_count"] = np.random.poisson(2, n_samples)
    features["has_tls"] = np.random.choice([0, 1], n_samples, p=[0.6, 0.4])
    features["has_resources"] = np.random.choice([0, 1], n_samples, p=[0.5, 0.5])
    features["has_debug"] = np.random.choice([0, 1], n_samples, p=[0.8, 0.2])  # Less debug info
    features["has_reloc"] = np.random.choice([0, 1], n_samples, p=[0.5, 0.5])
    features["header_entropy"] = np.random.uniform(4.5, 6.5, n_samples)
    
    for i in range(11, 15):
        features[f"struct_f{i}"] = np.random.uniform(0.2, 1, n_samples)
    
    # Statistical features - malware often has high entropy (packed/encrypted)
    features["code_entropy"] = np.random.normal(7.0, 0.6, n_samples)
    features["high_entropy"] = (features["code_entropy"] > 7.0).astype(float)
    features["suspicious_patterns"] = np.random.choice([0, 1], n_samples, p=[0.3, 0.7])
    features["nop_sled_detected"] = np.random.choice([0, 1], n_samples, p=[0.7, 0.3])
    features["shellcode_score"] = np.random.uniform(0.3, 0.9, n_samples)
    features["packer_detected"] = np.random.choice([0, 1], n_samples, p=[0.3, 0.7])
    
    for i in range(6, 10):
        features[f"stat_f{i}"] = np.random.uniform(0.3, 1, n_samples)
    
    # Behavioral features - malware has suspicious behavior
    features["thread_count"] = np.random.poisson(6, n_samples) + 1
    features["handle_count"] = np.random.lognormal(4, 1.0, n_samples).astype(int)
    features["parent_mismatch"] = np.random.choice([0, 1], n_samples, p=[0.4, 0.6])
    features["hidden_process"] = np.random.choice([0, 1], n_samples, p=[0.7, 0.3])
    features["hollow_indicator"] = np.random.uniform(0.4, 0.9, n_samples)
    features["injection_score"] = np.random.uniform(0.3, 0.85, n_samples)
    features["privilege_level"] = np.random.choice([0, 1, 2], n_samples, p=[0.2, 0.3, 0.5])
    features["memory_anomaly"] = np.random.uniform(0.3, 0.8, n_samples)
    features["timing_anomaly"] = np.random.uniform(0.2, 0.7, n_samples)
    features["network_activity"] = np.random.choice([0, 1], n_samples, p=[0.3, 0.7])
    
    # Add difficulty-based overlap
    if difficulty in ['medium', 'hard']:
        # Some malware tries to look benign (evasion)
        evasive_idx = np.random.choice(n_samples, n_samples // 10, replace=False)
        features["code_entropy"][evasive_idx] = np.random.uniform(5.0, 6.5, len(evasive_idx))
        features["suspicious_patterns"][evasive_idx] = 0
        features["packer_detected"][evasive_idx] = 0
    
    if difficulty == 'hard':
        # More evasive malware
        stealthy_idx = np.random.choice(n_samples, n_samples // 5, replace=False)
        features["hollow_indicator"][stealthy_idx] = np.random.uniform(0.1, 0.4, len(stealthy_idx))
        features["injection_score"][stealthy_idx] = np.random.uniform(0.1, 0.3, len(stealthy_idx))
        features["wx_regions"][stealthy_idx] = 0
    
    return features


def generate_dataset(n_benign=1000, n_malware=500, difficulty='medium', seed=42):
    """Generate complete dataset with labels"""
    np.random.seed(seed)
    
    print(f"Generating {n_benign} benign and {n_malware} malware samples (difficulty: {difficulty})")
    
    benign_features = generate_benign_samples(n_benign, difficulty)
    malware_features = generate_malware_samples(n_malware, difficulty)
    
    # Combine into DataFrames
    benign_df = pd.DataFrame(benign_features)
    benign_df['label'] = 0
    benign_df['name'] = [f'benign_{i}' for i in range(n_benign)]
    
    malware_df = pd.DataFrame(malware_features)
    malware_df['label'] = 1
    malware_df['name'] = [f'malware_{i}' for i in range(n_malware)]
    
    # Combine and shuffle
    df = pd.concat([benign_df, malware_df], ignore_index=True)
    df = df.sample(frac=1, random_state=seed).reset_index(drop=True)
    
    # Reorder columns
    cols = ['name', 'label'] + FEATURE_NAMES
    df = df[cols]
    
    # Add noise to all numeric features
    for col in FEATURE_NAMES:
        if df[col].dtype in [np.float64, np.int64]:
            df[col] = add_noise(df[col].values, noise_level=0.05)
    
    return df


def main():
    parser = argparse.ArgumentParser(description="Generate realistic synthetic dataset")
    parser.add_argument("--output", default="dataset/realistic_data.csv", help="Output file")
    parser.add_argument("--benign", type=int, default=1000, help="Number of benign samples")
    parser.add_argument("--malware", type=int, default=500, help="Number of malware samples")
    parser.add_argument("--difficulty", choices=['easy', 'medium', 'hard'], default='medium')
    parser.add_argument("--seed", type=int, default=42, help="Random seed")
    
    args = parser.parse_args()
    
    df = generate_dataset(args.benign, args.malware, args.difficulty, args.seed)
    
    # Save
    output_path = Path(args.output)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(output_path, index=False)
    
    print(f"Saved {len(df)} samples to {output_path}")
    print(f"Class distribution: Benign={sum(df['label']==0)}, Malware={sum(df['label']==1)}")
    
    # Print feature statistics
    print("\nFeature statistics (mean ± std):")
    for col in ['code_entropy', 'hollow_indicator', 'injection_score', 'wx_regions']:
        benign_mean = df[df['label']==0][col].mean()
        benign_std = df[df['label']==0][col].std()
        malware_mean = df[df['label']==1][col].mean()
        malware_std = df[df['label']==1][col].std()
        print(f"  {col}: Benign={benign_mean:.2f}±{benign_std:.2f}, Malware={malware_mean:.2f}±{malware_std:.2f}")


if __name__ == "__main__":
    main()

