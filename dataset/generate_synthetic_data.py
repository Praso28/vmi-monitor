"""
Synthetic Data Generator

Generates realistic synthetic feature vectors for ML pipeline development
Use this to develop and test ML models before collecting real VMI data
"""

import numpy as np
import pandas as pd
import argparse
from pathlib import Path

def generate_malicious_features(n_samples):
    """Generate features typical of process hollowing malware"""
    
    features = {
        # Memory features (suspicious patterns)
        'memory_regions': np.random.randint(8, 25, n_samples),  # Many regions
        'exec_regions': np.random.randint(4, 12, n_samples),  # Multiple executable regions
        'writable_exec_regions': np.random.randint(1, 6, n_samples),  # W+X regions (bad!)
        'image_size_mb': np.random.uniform(0.5, 5.0, n_samples),  # Small executables
        
        # Structural features (PE/ELF anomalies)
        'has_valid_header': np.random.choice([0, 1], n_samples, p=[0.2, 0.8]),  # Some invalid
        'section_count': np.random.randint(2, 10, n_samples),
        'entry_point_addr': np.random.randint(0x1000, 0x100000, n_samples),
        'has_zero_entrypoint': np.random.choice([0, 1], n_samples, p=[0.85, 0.15]),  # Some zero
        'import_count': np.random.randint(5, 50, n_samples),
        'export_count': np.random.randint(0, 10, n_samples),
        
        # Statistical features (entropy, patterns)
        'code_entropy': np.random.uniform(7.2, 8.0, n_samples),  # High entropy (packed/encrypted)
        'data_entropy': np.random.uniform(6.5, 7.8, n_samples),
        'total_entropy': np.random.uniform(7.0, 7.9, n_samples),
        'has_nop_sled': np.random.choice([0, 1], n_samples, p=[0.7, 0.3]),  # Shellcode indicator
        'has_suspicious_patterns': np.random.choice([0, 1], n_samples, p=[0.6, 0.4]),
        
        # Behavioral features (simulated)
        'syscall_rate': np.random.uniform(50, 200, n_samples),  # High activity
        'file_operations': np.random.randint(10, 100, n_samples),
        'network_connections': np.random.randint(0, 10, n_samples),
        'registry_operations': np.random.randint(5, 50, n_samples),
        'process_creations': np.random.randint(0, 5, n_samples),
        
        # Memory mapping features
        'heap_executable': np.random.choice([0, 1], n_samples, p=[0.7, 0.3]),  # Executable heap
        'stack_executable': np.random.choice([0, 1], n_samples, p=[0.85, 0.15]),
        'anonymous_exec_regions': np.random.randint(1, 8, n_samples),
        
        # Timing features
        'startup_time_ms': np.random.uniform(10, 500, n_samples),
        'cpu_usage_percent': np.random.uniform(15, 80, n_samples),
        'memory_usage_mb': np.random.uniform(20, 200, n_samples),
        
        # Process characteristics
        'parent_pid': np.random.randint(1000, 10000, n_samples),
        'thread_count': np.random.randint(2, 20, n_samples),
        'handle_count': np.random.randint(50, 500, n_samples),
        
        # Advanced indicators
        'memory_disk_mismatch': np.random.choice([0, 1], n_samples, p=[0.4, 0.6]),  # Common in hollowing
        'modified_headers': np.random.choice([0, 1], n_samples, p=[0.5, 0.5]),
        'injected_code_detected': np.random.choice([0, 1], n_samples, p=[0.5, 0.5]),
        'remote_thread_detected': np.random.choice([0, 1], n_samples, p=[0.7, 0.3]),
        
        # Code characteristics
        'code_to_data_ratio': np.random.uniform(0.3, 0.8, n_samples),
        'api_call_density': np.random.uniform(0.05, 0.3, n_samples),
        'string_count': np.random.randint(10, 200, n_samples),
        'obfuscation_score': np.random.uniform(0.5, 1.0, n_samples),
        
        # Protection mechanisms
        'has_aslr': np.random.choice([0, 1], n_samples, p=[0.4, 0.6]),
        'has_dep': np.random.choice([0, 1], n_samples, p=[0.5, 0.5]),
        'is_signed': np.random.choice([0, 1], n_samples, p=[0.7, 0.3]),  # Many unsigned
        
        # Additional suspicious indicators
        'unusual_section_names': np.random.choice([0, 1], n_samples, p=[0.6, 0.4]),
        'suspicious_imports': np.random.choice([0, 1], n_samples, p=[0.5, 0.5]),
        'packer_detected': np.random.choice([0, 1], n_samples, p=[0.4, 0.6]),
        'anti_debug': np.random.choice([0, 1], n_samples, p=[0.6, 0.4]),
        'anti_vm': np.random.choice([0, 1], n_samples, p=[0.7, 0.3]),
        
        # Metadata
        'process_age_seconds': np.random.uniform(1, 3600, n_samples),
        'pid': np.random.randint(1000, 30000, n_samples),
    }
    
    df = pd.DataFrame(features)
    df['label'] = 1  # Malicious
    df['process_name'] = [f'malware_{i}.exe' for i in range(n_samples)]
    
    return df

def generate_benign_features(n_samples):
    """Generate features typical of legitimate processes"""
    
    features = {
        # Memory features (normal patterns)
        'memory_regions': np.random.randint(3, 12, n_samples),  # Fewer regions
        'exec_regions': np.random.randint(1, 5, n_samples),  # Few executable regions
        'writable_exec_regions': np.random.randint(0, 2, n_samples),  # Rare W+X
        'image_size_mb': np.random.uniform(0.1, 50.0, n_samples),  # Various sizes
        
        # Structural features (valid headers)
        'has_valid_header': np.ones(n_samples),  # Always valid
        'section_count': np.random.randint(3, 8, n_samples),
        'entry_point_addr': np.random.randint(0x1000, 0x50000, n_samples),
        'has_zero_entrypoint': np.zeros(n_samples),  # Never zero
        'import_count': np.random.randint(10, 100, n_samples),
        'export_count': np.random.randint(0, 50, n_samples),
        
        # Statistical features (normal entropy)
        'code_entropy': np.random.uniform(5.0, 7.0, n_samples),  # Lower entropy
        'data_entropy': np.random.uniform(4.5, 6.5, n_samples),
        'total_entropy': np.random.uniform(5.0, 6.5, n_samples),
        'has_nop_sled': np.zeros(n_samples),  # No shellcode
        'has_suspicious_patterns': np.random.choice([0, 1], n_samples, p=[0.9, 0.1]),
        
        # Behavioral features (normal activity)
        'syscall_rate': np.random.uniform(10, 80, n_samples),  # Lower activity
        'file_operations': np.random.randint(0, 50, n_samples),
        'network_connections': np.random.randint(0, 5, n_samples),
        'registry_operations': np.random.randint(0, 20, n_samples),
        'process_creations': np.random.randint(0, 3, n_samples),
        
        # Memory mapping features
        'heap_executable': np.random.choice([0, 1], n_samples, p=[0.95, 0.05]),  # Rare
        'stack_executable': np.random.choice([0, 1], n_samples, p=[0.98, 0.02]),
        'anonymous_exec_regions': np.random.randint(0, 2, n_samples),
        
        # Timing features
        'startup_time_ms': np.random.uniform(50, 2000, n_samples),
        'cpu_usage_percent': np.random.uniform(1, 30, n_samples),
        'memory_usage_mb': np.random.uniform(10, 500, n_samples),
        
        # Process characteristics
        'parent_pid': np.random.randint(1, 10000, n_samples),
        'thread_count': np.random.randint(1, 15, n_samples),
        'handle_count': np.random.randint(20, 300, n_samples),
        
        # Advanced indicators
        'memory_disk_mismatch': np.random.choice([0, 1], n_samples, p=[0.95, 0.05]),  # Rare
        'modified_headers': np.zeros(n_samples),  # Never modified
        'injected_code_detected': np.zeros(n_samples),
        'remote_thread_detected': np.random.choice([0, 1], n_samples, p=[0.95, 0.05]),
        
        # Code characteristics
        'code_to_data_ratio': np.random.uniform(0.2, 0.6, n_samples),
        'api_call_density': np.random.uniform(0.02, 0.15, n_samples),
        'string_count': np.random.randint(50, 500, n_samples),
        'obfuscation_score': np.random.uniform(0.0, 0.3, n_samples),
        
        # Protection mechanisms
        'has_aslr': np.random.choice([0, 1], n_samples, p=[0.2, 0.8]),  # Usually enabled
        'has_dep': np.random.choice([0, 1], n_samples, p=[0.1, 0.9]),
        'is_signed': np.random.choice([0, 1], n_samples, p=[0.3, 0.7]),  # Usually signed
        
        # Additional indicators
        'unusual_section_names': np.random.choice([0, 1], n_samples, p=[0.9, 0.1]),
        'suspicious_imports': np.random.choice([0, 1], n_samples, p=[0.9, 0.1]),
        'packer_detected': np.random.choice([0, 1], n_samples, p=[0.95, 0.05]),
        'anti_debug': np.zeros(n_samples),
        'anti_vm': np.zeros(n_samples),
        
        # Metadata
        'process_age_seconds': np.random.uniform(10, 86400, n_samples),  # Up to 24h
        'pid': np.random.randint(1000, 30000, n_samples),
    }
    
    df = pd.DataFrame(features)
    df['label'] = 0  # Benign
    
    # Common benign process names
    common_names = ['chrome.exe', 'firefox.exe', 'explorer.exe', 'svchost.exe',
                   'python.exe', 'code.exe', 'notepad.exe', 'cmd.exe']
    df['process_name'] = np.random.choice(common_names, n_samples)
    
    return df

def main():
    parser = argparse.ArgumentParser(description='Generate synthetic training data')
    parser.add_argument('--malicious', type=int, default=500, help='Number of malicious samples')
    parser.add_argument('--benign', type=int, default=1000, help='Number of benign samples')
    parser.add_argument('--output', default='synthetic_data.csv', help='Output CSV file')
    parser.add_argument('--seed', type=int, default=42, help='Random seed')
    args = parser.parse_args()
    
    # Set random seed for reproducibility
    np.random.seed(args.seed)
    
    print(f"Generating {args.malicious} malicious samples...")
    malicious_df = generate_malicious_features(args.malicious)
    
    print(f"Generating {args.benign} benign samples...")
    benign_df = generate_benign_features(args.benign)
    
    # Combine and shuffle
    df = pd.concat([malicious_df, benign_df], ignore_index=True)
    df = df.sample(frac=1, random_state=args.seed).reset_index(drop=True)
    
    # Save
    output_path = Path(args.output)
    df.to_csv(output_path, index=False)
    
    print(f"\n=== Dataset Generated ===")
    print(f"Total samples: {len(df)}")
    print(f"Malicious: {(df['label'] == 1).sum()}")
    print(f"Benign: {(df['label'] == 0).sum()}")
    print(f"Features: {len(df.columns) - 3}")  # Exclude label, process_name, pid
    print(f"Output: {output_path.absolute()}")
    print(f"\nClass distribution:")
    print(df['label'].value_counts())
    print(f"\nFirst few rows:")
    print(df.head())
    
    # Save feature names
    feature_names = [col for col in df.columns if col not in ['label', 'process_name', 'pid']]
    features_path = output_path.parent / 'feature_names.txt'
    with open(features_path, 'w') as f:
        f.write('\n'.join(feature_names))
    print(f"\nFeature names saved to: {features_path}")

if __name__ == '__main__':
    main()
