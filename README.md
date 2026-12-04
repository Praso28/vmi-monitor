# VMI Monitor - Virtual Machine Introspection Malware Detector

![C](https://img.shields.io/badge/C-A8B9CC?logo=c&logoColor=black) ![LibVMI](https://img.shields.io/badge/LibVMI-introspection-informational) ![KVM](https://img.shields.io/badge/KVM%2FQEMU-hypervisor-orange)

![Architecture](latex/architecture.png)

A hypervisor-level malware detection system using LibVMI for real-time VM memory introspection.

## Quick Start

```bash
# Build
make

# Run on target VM
sudo ./build/vmi_monitor <vm_name> --all

# Build and run the malware simulator (inside the target VM)
gcc -o tests/malware_simulator tests/malware_simulator.c
./tests/malware_simulator hollowing
```

## Features

- **Process Monitor**: Enumerates and tracks processes via kernel task list traversal
- **Syscall Monitor**: Validates system call table integrity and detects hooks
- **Rootkit Detector**: Identifies DKOM attacks and hidden processes
- **Process Hollowing Detector**: Detects code injection and memory manipulation
- **Real-time Monitoring**: Continuous scanning with configurable intervals

## Architecture

```
Host System
    └── VMI Monitor (this program)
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

# Specific detections
sudo ./build/vmi_monitor ubuntu-vm --rootkit
sudo ./build/vmi_monitor ubuntu-vm --hollowing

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
│   ├── process_monitor.c          # Process detection
│   ├── syscall_monitor.c          # Syscall integrity
│   ├── rootkit_detector.c         # Rootkit detection
│   └── process_hollowing_detector.c # Hollowing detection
├── tests/
│   └── malware_simulator.c        # Attack simulator
├── build/
│   └── vmi_monitor                # Compiled binary
└── Makefile                       # Build configuration
```

## How It Works

1. Connects to target VM via LibVMI/KVM interface
2. Reads VM memory from hypervisor level
3. Traverses kernel data structures (task_struct, sys_call_table)
4. Analyzes process memory for malicious patterns
5. Detects anomalies and reports findings

## Implementation Details

- **Language**: C
- **Lines of Code**: ~1100
- **Detection Methods**: 5 modules
- **API**: LibVMI 0.15
- **Kernel Support**: Linux (extensible to Windows)

## Notes

Requires kernel symbol configuration for full process enumeration. See LibVMI documentation for creating kernel profiles.

## Slides

The project presentation for Operating Systems (CS363) is in [`latex/main.pdf`](latex/main.pdf), with its source in [`latex/main.tex`](latex/main.tex).
