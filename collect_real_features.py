#!/usr/bin/env python3
"""
Real Feature Collector - Extract features from running processes
Works without VMI - uses /proc filesystem and system tools
"""

import os
import psutil
import struct
import math
from collections import Counter
import json
import csv
import argparse
from pathlib import Path

# Feature vector size matches our ML model
FEATURE_COUNT = 50

def calculate_entropy(data):
    """Calculate Shannon entropy of byte sequence"""
    if not data:
        return 0.0
    
    counter = Counter(data)
    length = len(data)
    entropy = 0.0
    
    for count in counter.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    
    return entropy

def extract_memory_features(pid):
    """Extract memory-related features"""
    features = {}
    
    try:
        proc = psutil.Process(pid)
        mem_info = proc.memory_info()
        mem_maps = proc.memory_maps(grouped=False)
        
        # Basic memory stats
        features['rss_mb'] = mem_info.rss / (1024 * 1024)
        features['vms_mb'] = mem_info.vms / (1024 * 1024)
        features['memory_regions'] = len(mem_maps)
        
        # Executable regions
        exec_regions = [m for m in mem_maps if 'x' in m.perms]
        features['exec_regions'] = len(exec_regions)
        
        # Writable + Executable regions (suspicious!)
        wx_regions = [m for m in mem_maps if 'w' in m.perms and 'x' in m.perms]
        features['writable_exec_regions'] = len(wx_regions)
        
        # Shared vs private memory
        shared_regions = [m for m in mem_maps if m.path and m.path.startswith('[')]
        features['shared_regions'] = len(shared_regions)
        
        # Anonymous executable (very suspicious!)
        anon_exec = [m for m in mem_maps if 'x' in m.perms and (not m.path or m.path == '[anon]')]
        features['anonymous_exec_regions'] = len(anon_exec)
        
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        # Fill with defaults if can't access
        features = {
            'rss_mb': 0, 'vms_mb': 0, 'memory_regions': 0,
            'exec_regions': 0, 'writable_exec_regions': 0,
            'shared_regions': 0, 'anonymous_exec_regions': 0
        }
    
    return features

def extract_process_features(pid):
    """Extract process-level features"""
    features = {}
    
    try:
        proc = psutil.Process(pid)
        
        features['num_threads'] = proc.num_threads()
        features['num_fds'] = proc.num_fds() if hasattr(proc, 'num_fds') else 0
        features['num_connections'] = len(proc.connections())
        features['cpu_percent'] = proc.cpu_percent(interval=0.1)
        
        # Process age
        create_time = proc.create_time()
        features['age_seconds'] = psutil.time.time() - create_time
        
        # Parent-child relationship
        try:
            parent = proc.parent()
            features['has_parent'] = 1 if parent else 0
            features['parent_pid'] = parent.pid if parent else 0
        except:
            features['has_parent'] = 0
            features['parent_pid'] = 0
        
        # Number of children
        children = proc.children()
        features['num_children'] = len(children)
        
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        features = {
            'num_threads': 0, 'num_fds': 0, 'num_connections': 0,
            'cpu_percent': 0, 'age_seconds': 0, 'has_parent': 0,
            'parent_pid': 0, 'num_children': 0
        }
    
    return features

def extract_binary_features(pid):
    """Extract features from the executable binary"""
    features = {}
    
    try:
        proc = psutil.Process(pid)
        exe_path = proc.exe()
        
        if not os.path.exists(exe_path):
            raise FileNotFoundError
        
        # File size
        file_size = os.path.getsize(exe_path)
        features['image_size_mb'] = file_size / (1024 * 1024)
        
        # Read first 4KB for header analysis
        with open(exe_path, 'rb') as f:
            header = f.read(4096)
            
            # Check for ELF header
            if header.startswith(b'\\x7fELF'):
                features['is_elf'] = 1
                features['is_pe'] = 0
                
                # Parse basic ELF info
                e_type = struct.unpack('<H', header[16:18])[0]
                features['entry_point'] = struct.unpack('<Q', header[24:32])[0] if len(header) >= 32 else 0
                
            # Check for PE header (MZ)
            elif header.startswith(b'MZ'):
                features['is_elf'] = 0
                features['is_pe'] = 1
                features['entry_point'] = 0  # Would need PE parsing
            else:
                features['is_elf'] = 0
                features['is_pe'] = 0
                features['entry_point'] = 0
            
            # Calculate entropy of header
            features['header_entropy'] = calculate_entropy(header)
            
            # Read more for overall entropy
            f.seek(0)
            sample = f.read(min(file_size, 1024 * 1024))  # First 1MB
            features['binary_entropy'] = calculate_entropy(sample)
            
            # Check for common suspicious patterns
            features['has_nop_sled'] = 1 if b'\\x90' * 100 in sample else 0
            features['has_shellcode_patterns'] = int(
                b'\\xeb\\xfe' in sample or  # jmp $-2
                b'\\x31\\xc0' in sample or  # xor eax, eax
                b'\\x50\\x68' in sample      # push/push pattern
            )
        
    except (psutil.NoSuchProcess, psutil.AccessDenied, FileNotFoundError, PermissionError):
        features = {
            'image_size_mb': 0, 'is_elf': 0, 'is_pe': 0,
            'entry_point': 0, 'header_entropy': 0,
            'binary_entropy': 0, 'has_nop_sled': 0,
            'has_shellcode_patterns': 0
        }
    
    return features

def extract_behavioral_features(pid):
    """Extract behavioral features over a short time window"""
    features = {}
    
    try:
        proc = psutil.Process(pid)
        
        # I/O counters
        io = proc.io_counters()
        features['read_bytes'] = io.read_bytes
        features['write_bytes'] = io.write_bytes
        features['read_count'] = io.read_count
        features['write_count'] = io.write_count
        
        # Context switches (indicates system call activity)
        ctx_switches = proc.num_ctx_switches()
        features['voluntary_ctx_switches'] = ctx_switches.voluntary
        features['involuntary_ctx_switches'] = ctx_switches.involuntary
        
        # Open files
        open_files = proc.open_files()
        features['num_open_files'] = len(open_files)
        
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        features = {
            'read_bytes': 0, 'write_bytes': 0,
            'read_count': 0, 'write_count': 0,
            'voluntary_ctx_switches': 0,
            'involuntary_ctx_switches': 0,
            'num_open_files': 0
        }
    
    return features

def extract_all_features(pid, label='unknown', malware_type='none'):
    """Extract complete feature vector for a process"""
    
    try:
        proc = psutil.Process(pid)
        process_name = proc.name()
    except:
        process_name = f"pid_{pid}"
    
    # Collect all feature categories
    features = {}
    features['pid'] = pid
    features['process_name'] = process_name
    features['label'] = label
    features['malware_type'] = malware_type
    
    # Extract feature categories
    features.update(extract_memory_features(pid))
    features.update(extract_process_features(pid))
    features.update(extract_binary_features(pid))
    features.update(extract_behavioral_features(pid))
    
    return features

def save_features_csv(features_list, output_file):
    """Save features to CSV file"""
    
    if not features_list:
        print("No features to save")
        return
    
    # Get all possible keys
    all_keys = set()
    for f in features_list:
        all_keys.update(f.keys())
    
    # Sort keys for consistent column order
    fieldnames = ['pid', 'process_name', 'label', 'malware_type'] + sorted(all_keys - {'pid', 'process_name', 'label', 'malware_type'})
    
    # Write CSV
    file_exists = os.path.exists(output_file)
    mode = 'a' if file_exists else 'w'
    
    with open(output_file, mode, newline='') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        
        if not file_exists:
            writer.writeheader()
        
        for features in features_list:
            writer.writerow(features)
    
    print(f"[+] Saved {len(features_list)} feature vectors to {output_file}")

def main():
    parser = argparse.ArgumentParser(description='Extract features from running processes')
    parser.add_argument('--pid', type=int, help='Process ID to analyze')
    parser.add_argument('--name', help='Process name pattern to find')
    parser.add_argument('--label', default='unknown', choices=['benign', 'malicious', 'unknown'],
                       help='Ground truth label')
    parser.add_argument('--type', default='none', help='Malware type (if malicious)')
    parser.add_argument('--output', default='collected_features.csv', help='Output CSV file')
    parser.add_argument('--all-benign', action='store_true', help='Collect features from all running processes (label as benign)')
    
    args = parser.parse_args()
    
    features_list = []
    
    if args.all_benign:
        print("[*] Collecting features from all running processes...")
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                pid = proc.info['pid']
                if pid > 1:  # Skip kernel processes
                    print(f"[*] Processing PID {pid} ({proc.info['name']})...")
                    features = extract_all_features(pid, label='benign', malware_type='none')
                    features_list.append(features)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
    
    elif args.pid:
        print(f"[*] Extracting features from PID {args.pid}...")
        features = extract_all_features(args.pid, label=args.label, malware_type=args.type)
        features_list.append(features)
    
    elif args.name:
        print(f"[*] Finding processes matching '{args.name}'...")
        found = False
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                if args.name.lower() in proc.info['name'].lower():
                    pid = proc.info['pid']
                    print(f"[*] Found PID {pid} ({proc.info['name']})")
                    features = extract_all_features(pid, label=args.label, malware_type=args.type)
                    features_list.append(features)
                    found = True
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        if not found:
            print(f"[-] No processes found matching '{args.name}'")
            return
    
    else:
        parser.print_help()
        return
    
    # Save features
    if features_list:
        save_features_csv(features_list, args.output)
        print(f"\\n[+] Feature extraction complete!")
        print(f"[+] Total samples: {len(features_list)}")
        print(f"[+] Output: {args.output}")
    else:
        print("[-] No features extracted")

if __name__ == '__main__':
    main()
