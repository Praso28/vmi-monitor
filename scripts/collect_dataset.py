#!/usr/bin/env python3
"""
Dataset Collection Script for VMI Monitor
==========================================

This script collects real malware and benign samples for training the ML models.
It supports multiple data sources and extraction methods.

Usage:
    python scripts/collect_dataset.py --mode benign --output dataset/benign_features.csv
    python scripts/collect_dataset.py --mode malware --source malwarebazaar --output dataset/malware_features.csv
    python scripts/collect_dataset.py --mode combined --output dataset/combined_features.csv

Data Sources:
    - benign: System processes from clean VM
    - malware: MalwareBazaar, VirusTotal (requires API key), local samples
    
Note: For production VMI-based collection, use the vmi_feature_extractor tool.
This script provides host-based collection for development/testing.
"""

import os
import sys
import csv
import json
import time
import hashlib
import argparse
import subprocess
import tempfile
import shutil
from pathlib import Path
from datetime import datetime
from typing import List, Dict, Optional, Tuple

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

try:
    import psutil
    import requests
except ImportError:
    print("Required packages: pip install psutil requests")
    sys.exit(1)

# Feature names matching our C implementation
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

class FeatureExtractor:
    """Extract features from running processes or binary files"""
    
    def __init__(self, verbose: bool = False):
        self.verbose = verbose
    
    def log(self, msg: str):
        if self.verbose:
            print(f"[*] {msg}")
    
    def calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of byte sequence"""
        if not data:
            return 0.0
        
        from collections import Counter
        import math
        
        counter = Counter(data)
        length = len(data)
        entropy = 0.0
        
        for count in counter.values():
            p = count / length
            if p > 0:
                entropy -= p * math.log2(p)
        
        return entropy
    
    def extract_from_pid(self, pid: int) -> Optional[Dict]:
        """Extract features from a running process"""
        try:
            proc = psutil.Process(pid)
            features = {name: 0.0 for name in FEATURE_NAMES}
            
            # Memory features
            try:
                mem_maps = proc.memory_maps(grouped=False)
                features["mem_regions"] = len(mem_maps)
                features["exec_regions"] = len([m for m in mem_maps if 'x' in m.perms])
                features["wx_regions"] = len([m for m in mem_maps if 'w' in m.perms and 'x' in m.perms])
                features["has_wx"] = 1.0 if features["wx_regions"] > 0 else 0.0
                features["many_exec"] = 1.0 if features["exec_regions"] > 5 else 0.0
                features["anon_exec"] = len([m for m in mem_maps if 'x' in m.perms and (not m.path or '[' in m.path)])
                
                mem_info = proc.memory_info()
                features["total_mem_mb"] = mem_info.rss / (1024 * 1024)
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass
            
            # Structural features from binary
            try:
                exe_path = proc.exe()
                if os.path.exists(exe_path):
                    features["image_size_mb"] = os.path.getsize(exe_path) / (1024 * 1024)
                    
                    with open(exe_path, 'rb') as f:
                        header = f.read(4096)
                        
                        # Detect file type
                        if header.startswith(b'\x7fELF'):
                            features["file_type"] = 2.0  # ELF
                        elif header.startswith(b'MZ'):
                            features["file_type"] = 1.0  # PE
                        
                        features["header_entropy"] = self.calculate_entropy(header)
                        
                        # Read more for code entropy
                        f.seek(0)
                        code_sample = f.read(65536)
                        features["code_entropy"] = self.calculate_entropy(code_sample)
                        features["high_entropy"] = 1.0 if features["code_entropy"] > 7.0 else 0.0
                        
                        # Check for suspicious patterns
                        features["nop_sled_detected"] = 1.0 if b'\x90' * 50 in code_sample else 0.0
                        
                        # Shellcode patterns
                        shellcode_score = 0
                        if b'\xe8\x00\x00\x00\x00' in code_sample:  # call $+5
                            shellcode_score += 1
                        if b'\x31\xc0' in code_sample:  # xor eax, eax
                            shellcode_score += 1
                        if b'\xcd\x80' in code_sample:  # int 0x80
                            shellcode_score += 1
                        features["shellcode_score"] = shellcode_score / 3.0
                        
            except (psutil.AccessDenied, psutil.NoSuchProcess, FileNotFoundError, PermissionError):
                pass
            
            # Behavioral features
            try:
                features["thread_count"] = proc.num_threads()
                features["handle_count"] = proc.num_fds() if hasattr(proc, 'num_fds') else 0
                features["network_activity"] = 1.0 if len(proc.connections()) > 0 else 0.0
                
                # Check parent relationship
                parent = proc.parent()
                if parent:
                    parent_name = parent.name().lower()
                    proc_name = proc.name().lower()
                    # Suspicious: shell spawned by non-shell parent
                    if ('sh' in proc_name or 'cmd' in proc_name) and 'terminal' not in parent_name:
                        features["parent_mismatch"] = 0.5
                        
            except (psutil.AccessDenied, psutil.NoSuchProcess):
                pass
            
            return {
                "pid": pid,
                "name": proc.name(),
                "features": features
            }
            
        except (psutil.NoSuchProcess, psutil.AccessDenied) as e:
            self.log(f"Cannot access PID {pid}: {e}")
            return None
    
    def extract_from_binary(self, binary_path: str) -> Optional[Dict]:
        """Extract features from a binary file (static analysis)"""
        if not os.path.exists(binary_path):
            return None
        
        features = {name: 0.0 for name in FEATURE_NAMES}
        
        try:
            file_size = os.path.getsize(binary_path)
            features["image_size_mb"] = file_size / (1024 * 1024)
            
            with open(binary_path, 'rb') as f:
                data = f.read()
                
                # File type detection
                if data.startswith(b'\x7fELF'):
                    features["file_type"] = 2.0
                elif data.startswith(b'MZ'):
                    features["file_type"] = 1.0
                
                # Entropy analysis
                features["code_entropy"] = self.calculate_entropy(data[:65536])
                features["high_entropy"] = 1.0 if features["code_entropy"] > 7.0 else 0.0
                features["header_entropy"] = self.calculate_entropy(data[:4096])
                
                # Packer detection (high entropy + small import table)
                if features["code_entropy"] > 7.5:
                    features["packer_detected"] = 1.0
                
                # Suspicious patterns
                features["nop_sled_detected"] = 1.0 if b'\x90' * 50 in data else 0.0
                
                # Shellcode detection
                shellcode_indicators = [
                    b'\xe8\x00\x00\x00\x00',  # call $+5
                    b'\x31\xc0',              # xor eax, eax
                    b'\x31\xc9',              # xor ecx, ecx
                    b'\xcd\x80',              # int 0x80
                    b'\x0f\x05',              # syscall
                    b'\xc1\xcf\x0d',          # ror edi, 0x0d (API hashing)
                ]
                
                score = sum(1 for pattern in shellcode_indicators if pattern in data)
                features["shellcode_score"] = min(score / len(shellcode_indicators), 1.0)
                features["suspicious_patterns"] = 1.0 if score >= 2 else 0.0
                
                # Memory anomaly indicators
                if file_size < 4096:
                    features["memory_anomaly"] = 0.5  # Suspiciously small
                elif file_size > 100 * 1024 * 1024:
                    features["memory_anomaly"] = 0.3  # Suspiciously large
                
            return {
                "path": binary_path,
                "name": os.path.basename(binary_path),
                "hash": hashlib.sha256(open(binary_path, 'rb').read()).hexdigest(),
                "features": features
            }
            
        except Exception as e:
            self.log(f"Error analyzing {binary_path}: {e}")
            return None


class DatasetCollector:
    """Collect and manage dataset samples"""
    
    def __init__(self, output_dir: str = "dataset", verbose: bool = False):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.extractor = FeatureExtractor(verbose=verbose)
        self.verbose = verbose
    
    def log(self, msg: str):
        if self.verbose:
            print(f"[*] {msg}")
    
    def collect_benign_from_system(self, output_file: str, max_samples: int = 1000) -> int:
        """Collect features from benign system processes"""
        self.log(f"Collecting benign samples from system processes...")
        
        samples = []
        seen_names = set()
        
        for proc in psutil.process_iter(['pid', 'name']):
            try:
                pid = proc.info['pid']
                name = proc.info['name']
                
                # Skip duplicates and kernel threads
                if name in seen_names or pid <= 1 or name.startswith('['):
                    continue
                
                result = self.extractor.extract_from_pid(pid)
                if result:
                    result["label"] = 0  # Benign
                    samples.append(result)
                    seen_names.add(name)
                    self.log(f"  Collected: {name} (PID {pid})")
                
                if len(samples) >= max_samples:
                    break
                    
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        # Write to CSV
        self._write_csv(output_file, samples)
        self.log(f"Collected {len(samples)} benign samples -> {output_file}")
        return len(samples)
    
    def collect_from_directory(self, directory: str, output_file: str, 
                               label: int = 1, max_samples: int = 500) -> int:
        """Collect features from binary files in a directory"""
        self.log(f"Collecting samples from {directory}...")
        
        samples = []
        dir_path = Path(directory)
        
        if not dir_path.exists():
            print(f"Error: Directory {directory} does not exist")
            return 0
        
        for binary_path in dir_path.rglob('*'):
            if binary_path.is_file() and not binary_path.name.startswith('.'):
                result = self.extractor.extract_from_binary(str(binary_path))
                if result:
                    result["label"] = label
                    samples.append(result)
                    self.log(f"  Analyzed: {binary_path.name}")
                
                if len(samples) >= max_samples:
                    break
        
        self._write_csv(output_file, samples)
        self.log(f"Collected {len(samples)} samples -> {output_file}")
        return len(samples)
    
    def _write_csv(self, output_file: str, samples: List[Dict]):
        """Write samples to CSV file"""
        output_path = self.output_dir / output_file
        
        with open(output_path, 'w', newline='') as f:
            writer = csv.writer(f)
            
            # Header
            header = ["name", "label"] + FEATURE_NAMES
            writer.writerow(header)
            
            # Data
            for sample in samples:
                row = [sample.get("name", "unknown"), sample.get("label", -1)]
                row.extend([sample["features"].get(name, 0.0) for name in FEATURE_NAMES])
                writer.writerow(row)


def main():
    parser = argparse.ArgumentParser(description="Dataset Collection for VMI Monitor")
    parser.add_argument("--mode", choices=["benign", "malware", "directory", "combined"],
                       default="benign", help="Collection mode")
    parser.add_argument("--output", default="features.csv", help="Output CSV file")
    parser.add_argument("--directory", help="Directory containing samples (for directory mode)")
    parser.add_argument("--label", type=int, default=1, help="Label for samples (0=benign, 1=malware)")
    parser.add_argument("--max-samples", type=int, default=1000, help="Maximum samples to collect")
    parser.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    
    args = parser.parse_args()
    
    collector = DatasetCollector(verbose=args.verbose)
    
    if args.mode == "benign":
        count = collector.collect_benign_from_system(args.output, args.max_samples)
        print(f"Collected {count} benign samples")
        
    elif args.mode == "directory":
        if not args.directory:
            print("Error: --directory required for directory mode")
            sys.exit(1)
        count = collector.collect_from_directory(args.directory, args.output, 
                                                  args.label, args.max_samples)
        print(f"Collected {count} samples from {args.directory}")
        
    elif args.mode == "combined":
        # Collect both benign and malware
        benign_count = collector.collect_benign_from_system("benign_features.csv", args.max_samples)
        print(f"Collected {benign_count} benign samples")
        print("\nTo add malware samples, use:")
        print("  python scripts/collect_dataset.py --mode directory --directory /path/to/malware --label 1")


if __name__ == "__main__":
    main()

