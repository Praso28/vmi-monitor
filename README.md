# VMI Monitor - Virtual Machine Introspection Malware Detector

A hypervisor-level malware detection system using LibVMI for real-time VM memory introspection, with machine learning-based classification.

**Research Paper**: See `paper/` directory for IEEE conference submission.

## Quick Start

```bash
# Install dependencies
sudo apt install libvmi-dev cmake build-essential python3-pip
pip3 install scikit-learn pandas numpy matplotlib seaborn

# Build
mkdir build && cd build && cmake .. && make -j$(nproc)

# Run experiments (generates all figures and metrics)
./scripts/run_experiments.sh --quick

# Run on target VM (requires KVMI-enabled QEMU)
sudo ./build/vmi_monitor <vm_name> --all
```

## Features

- **Process Monitor**: Enumerates and tracks processes via kernel task list traversal
- **Syscall Monitor**: Validates system call table integrity and detects hooks
- **Rootkit Detector**: Identifies DKOM attacks and hidden processes
- **Process Hollowing Detector**: Detects code injection and memory manipulation
- **ML Classification**: 4 models (Random Forest, Gradient Boosting, SVM, Neural Network)
- **50-Feature Extraction**: Memory, structural, statistical, and behavioral features
- **Real-time Monitoring**: Continuous scanning with configurable intervals

## Architecture

```
Host System
    └── VMI Monitor (this program)
         ├── VMI Engine (LibVMI interface)
         ├── Feature Extractor (50 features)
         └── ML Classifier (trained models)
              └── LibVMI
                   └── KVM/QEMU Hypervisor
                        └── Target VM (inspected from outside)
```

No agent needed inside the VM. Malware cannot detect the monitoring.

## Usage

```bash
# Basic scan
sudo ./build/vmi_monitor ubuntu-vm --all

# Continuous monitoring
sudo ./build/vmi_monitor ubuntu-vm --monitor --all

# Feature extraction to CSV
sudo ./build/vmi_feature_extractor ubuntu-vm -o features.csv

# Train ML models
python3 ml/train.py --data dataset/features.csv --model-dir models

# Verbose output
sudo ./build/vmi_monitor ubuntu-vm --all --verbose
```

## Malware Simulator

Test detection capabilities:

```bash
./tests/malware_simulator hollowing    # Process hollowing
./tests/malware_simulator rootkit      # Rootkit behavior
./tests/malware_simulator injection    # Code injection
./tests/malware_simulator patching     # Memory patching
./tests/malware_simulator syscalls     # Syscall hooking
```

## Requirements

- LibVMI 0.15+
- QEMU/KVM with libvirt
- Running target VM
- Root privileges

## Project Structure

```
├── src/
│   ├── vmi_monitor.c              # Main program
│   ├── core/
│   │   └── vmi_engine.c           # VMI interface
│   ├── features/
│   │   └── feature_extraction.c   # 50-feature extraction
│   ├── process_monitor.c          # Process detection
│   ├── syscall_monitor.c          # Syscall integrity
│   ├── rootkit_detector.c         # Rootkit detection
│   └── process_hollowing_detector.c # Hollowing detection
├── ml/
│   └── train.py                   # ML training pipeline
├── dataset/
│   ├── generate_realistic_data.py # Synthetic data generator
│   └── realistic_data.csv         # Training data
├── scripts/
│   ├── run_experiments.sh         # Experiment runner
│   ├── collect_dataset.py         # Feature collection
│   └── download_malware_samples.py # Malware downloader
├── models/
│   └── *.pkl                      # Trained models
├── paper/
│   ├── ieee_paper.tex             # Main paper
│   └── sections/                  # Paper sections
└── build/
    └── vmi_monitor                # Compiled binary
```

## How It Works

1. Connects to target VM via LibVMI/KVM interface
2. Reads VM memory from hypervisor level
3. Traverses kernel data structures (task_struct, sys_call_table)
4. Extracts 50 features from each process
5. Classifies using trained ML models
6. Reports findings with confidence scores

## Reproducing Experiments

```bash
# Quick test (smaller dataset)
./scripts/run_experiments.sh --quick

# Full experiments (publication-ready)
./scripts/run_experiments.sh --full

# Results are saved to:
# - results/experiment_summary.json
# - paper/figures/*.png
# - paper/tables/*.tex
```

## Requirements

- LibVMI 0.15+ (with KVM driver)
- QEMU/KVM with libvirt
- Python 3.8+ with scikit-learn, pandas, numpy
- CMake 3.10+
- For full VMI: KVMI-enabled QEMU (optional)

## Implementation Details

- **Language**: C (VMI), Python (ML)
- **Lines of Code**: ~4,000
- **Features**: 50 (memory, structural, statistical, behavioral)
- **ML Models**: Random Forest, Gradient Boosting, SVM, Neural Network
- **API**: LibVMI 0.15
- **Kernel Support**: Linux (Windows in progress)

## Citation

If you use this work, please cite:
```bibtex
@inproceedings{vmimonitor2024,
  title={VMI-based Process Hollowing Detection: A Machine Learning Approach},
  author={Author Name},
  booktitle={Proceedings of ...},
  year={2024}
}
```

## License

MIT License - See LICENSE file for details.
