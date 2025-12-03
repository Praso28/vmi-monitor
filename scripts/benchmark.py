#!/usr/bin/env python3
"""
Performance Benchmarking Script for VMI Monitor
================================================

Measures CPU, memory, and latency overhead of the VMI monitoring system.

Usage:
    python scripts/benchmark.py --mode baseline
    python scripts/benchmark.py --mode monitoring --duration 60
    python scripts/benchmark.py --mode full --output results/benchmark.json
"""

import os
import sys
import json
import time
import argparse
import subprocess
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Optional

try:
    import psutil
except ImportError:
    print("Required: pip install psutil")
    sys.exit(1)


class PerformanceBenchmark:
    """Measure system performance metrics"""
    
    def __init__(self, output_dir: str = "results"):
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.results = {}
    
    def measure_baseline(self, duration: int = 30) -> Dict:
        """Measure baseline system performance without monitoring"""
        print(f"Measuring baseline performance for {duration} seconds...")
        
        cpu_samples = []
        mem_samples = []
        
        start_time = time.time()
        while time.time() - start_time < duration:
            cpu_samples.append(psutil.cpu_percent(interval=1))
            mem_samples.append(psutil.virtual_memory().percent)
        
        return {
            "cpu_mean": sum(cpu_samples) / len(cpu_samples),
            "cpu_max": max(cpu_samples),
            "cpu_min": min(cpu_samples),
            "cpu_std": self._std(cpu_samples),
            "memory_mean": sum(mem_samples) / len(mem_samples),
            "memory_max": max(mem_samples),
            "samples": len(cpu_samples)
        }
    
    def measure_ml_inference(self, model_path: str = "models/random_forest.pkl",
                             n_iterations: int = 1000) -> Dict:
        """Measure ML model inference latency"""
        print(f"Measuring ML inference latency ({n_iterations} iterations)...")

        try:
            import joblib
            import numpy as np

            model = joblib.load(model_path)
            scaler = joblib.load("models/scaler.pkl")

            # Generate random feature vectors
            features = np.random.randn(n_iterations, 50)
            features_scaled = scaler.transform(features)

            # Measure batch inference time (realistic for monitoring)
            batch_size = 100
            batch_times = []

            for i in range(0, n_iterations, batch_size):
                batch = features_scaled[i:i+batch_size]
                start = time.perf_counter()
                model.predict(batch)
                end = time.perf_counter()
                batch_times.append((end - start) * 1000 / len(batch))  # ms per sample

            mean_per_sample = sum(batch_times) / len(batch_times)

            return {
                "per_sample_ms": mean_per_sample,
                "samples_per_second": 1000 / mean_per_sample,
                "batch_size": batch_size,
                "iterations": n_iterations
            }

        except Exception as e:
            print(f"Error measuring ML inference: {e}")
            return {"error": str(e)}
    
    def measure_feature_extraction(self, n_processes: int = 100) -> Dict:
        """Measure feature extraction time (host-based simulation)"""
        print(f"Measuring feature extraction time...")
        
        times = []
        
        for proc in list(psutil.process_iter())[:n_processes]:
            try:
                start = time.perf_counter()
                
                # Simulate feature extraction
                try:
                    proc.memory_maps(grouped=False)
                except:
                    pass
                proc.memory_info()
                proc.num_threads()
                try:
                    proc.net_connections()
                except:
                    pass
                
                end = time.perf_counter()
                times.append((end - start) * 1000)  # ms
                
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        
        if not times:
            return {"error": "No processes accessible"}
        
        return {
            "mean_ms": sum(times) / len(times),
            "max_ms": max(times),
            "min_ms": min(times),
            "std_ms": self._std(times),
            "processes_measured": len(times)
        }
    
    def measure_scan_throughput(self, duration: int = 10) -> Dict:
        """Measure how many processes can be scanned per second"""
        print(f"Measuring scan throughput for {duration} seconds...")
        
        scans = 0
        start_time = time.time()
        
        while time.time() - start_time < duration:
            for proc in psutil.process_iter():
                try:
                    proc.memory_info()
                    proc.num_threads()
                    scans += 1
                except:
                    pass
        
        elapsed = time.time() - start_time
        
        return {
            "total_scans": scans,
            "scans_per_second": scans / elapsed,
            "duration_seconds": elapsed
        }
    
    def run_full_benchmark(self, duration: int = 30) -> Dict:
        """Run complete benchmark suite"""
        print("=" * 60)
        print("VMI Monitor Performance Benchmark")
        print("=" * 60)
        print(f"Started at: {datetime.now().isoformat()}")
        print()
        
        results = {
            "timestamp": datetime.now().isoformat(),
            "system": {
                "cpu_count": psutil.cpu_count(),
                "memory_total_gb": psutil.virtual_memory().total / (1024**3),
                "platform": sys.platform
            }
        }
        
        # Baseline
        print("\n[1/4] Baseline Performance")
        results["baseline"] = self.measure_baseline(duration)
        print(f"  CPU: {results['baseline']['cpu_mean']:.1f}% (±{results['baseline']['cpu_std']:.1f}%)")
        print(f"  Memory: {results['baseline']['memory_mean']:.1f}%")
        
        # ML Inference
        print("\n[2/4] ML Inference Latency")
        results["ml_inference"] = self.measure_ml_inference()
        if "per_sample_ms" in results["ml_inference"]:
            print(f"  Per-sample: {results['ml_inference']['per_sample_ms']:.3f} ms")
            print(f"  Throughput: {results['ml_inference']['samples_per_second']:.0f} samples/sec")
        
        # Feature Extraction
        print("\n[3/4] Feature Extraction")
        results["feature_extraction"] = self.measure_feature_extraction()
        if "mean_ms" in results["feature_extraction"]:
            print(f"  Mean time: {results['feature_extraction']['mean_ms']:.2f} ms")
            print(f"  Max time: {results['feature_extraction']['max_ms']:.2f} ms")
        
        # Scan Throughput
        print("\n[4/4] Scan Throughput")
        results["scan_throughput"] = self.measure_scan_throughput(10)
        print(f"  Throughput: {results['scan_throughput']['scans_per_second']:.0f} scans/sec")
        
        # Summary
        print("\n" + "=" * 60)
        print("Summary")
        print("=" * 60)
        
        # Estimate monitoring overhead
        if "per_sample_ms" in results["ml_inference"] and "mean_ms" in results["feature_extraction"]:
            total_per_process = results["ml_inference"]["per_sample_ms"] + results["feature_extraction"]["mean_ms"]
            print(f"Estimated per-process overhead: {total_per_process:.2f} ms")

            # Estimate CPU overhead for different scenarios
            scenarios = [
                (50, 1000, "Light (50 processes, 1s interval)"),
                (100, 500, "Medium (100 processes, 500ms interval)"),
                (200, 100, "Heavy (200 processes, 100ms interval)")
            ]

            print("\nEstimated CPU overhead:")
            for processes, interval_ms, desc in scenarios:
                # Time to scan all processes
                scan_time_ms = total_per_process * processes
                # Overhead as percentage of interval
                overhead_pct = (scan_time_ms / interval_ms) * 100
                print(f"  {desc}: {min(overhead_pct, 100):.1f}%")

            # Use medium scenario for summary
            results["estimated_overhead"] = {
                "per_process_ms": total_per_process,
                "light_overhead_percent": (total_per_process * 50 / 1000) * 100,
                "medium_overhead_percent": (total_per_process * 100 / 500) * 100,
                "heavy_overhead_percent": min((total_per_process * 200 / 100) * 100, 100)
            }
        
        return results
    
    def _std(self, values: List[float]) -> float:
        """Calculate standard deviation"""
        if len(values) < 2:
            return 0.0
        mean = sum(values) / len(values)
        variance = sum((x - mean) ** 2 for x in values) / (len(values) - 1)
        return variance ** 0.5
    
    def save_results(self, results: Dict, filename: str = "benchmark.json"):
        """Save results to JSON file"""
        output_path = self.output_dir / filename
        with open(output_path, 'w') as f:
            json.dump(results, f, indent=2)
        print(f"\nResults saved to: {output_path}")


def main():
    parser = argparse.ArgumentParser(description="VMI Monitor Performance Benchmark")
    parser.add_argument("--mode", choices=["baseline", "ml", "extraction", "throughput", "full"],
                       default="full", help="Benchmark mode")
    parser.add_argument("--duration", type=int, default=30, help="Measurement duration (seconds)")
    parser.add_argument("--output", default="results/benchmark.json", help="Output file")
    
    args = parser.parse_args()
    
    benchmark = PerformanceBenchmark()
    
    if args.mode == "baseline":
        results = benchmark.measure_baseline(args.duration)
    elif args.mode == "ml":
        results = benchmark.measure_ml_inference()
    elif args.mode == "extraction":
        results = benchmark.measure_feature_extraction()
    elif args.mode == "throughput":
        results = benchmark.measure_scan_throughput(args.duration)
    else:
        results = benchmark.run_full_benchmark(args.duration)
    
    benchmark.save_results(results, Path(args.output).name)
    
    print("\nBenchmark complete!")


if __name__ == "__main__":
    main()

