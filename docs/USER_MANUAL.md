# VMI Monitor User Manual

## Table of Contents
1. [Introduction](#introduction)
2. [Installation](#installation)
3. [Quick Start](#quick-start)
4. [Command Reference](#command-reference)
5. [Configuration](#configuration)
6. [Monitoring Modes](#monitoring-modes)
7. [Understanding Output](#understanding-output)
8. [Troubleshooting](#troubleshooting)
9. [Best Practices](#best-practices)

## Introduction

VMI Monitor is a Virtual Machine Introspection tool designed to detect malware, particularly process hollowing attacks, by monitoring virtual machines from the hypervisor level. This manual provides comprehensive guidance for using the system effectively.

### Key Features
- **Process Hollowing Detection**: Advanced algorithms to detect process manipulation
- **Real-time Monitoring**: Continuous monitoring with configurable intervals
- **Multiple Detection Methods**: Rootkit detection, syscall monitoring, and memory analysis
- **Comprehensive Logging**: Detailed logs for forensic analysis
- **Configurable Thresholds**: Adaptable sensitivity settings

## Installation

### Prerequisites
- Ubuntu 20.04+ or compatible Linux distribution
- KVM/QEMU virtualization support
- LibVMI library
- CMake and build tools

### Build Instructions
```bash
# Clone the repository
git clone <repository-url>
cd vmi-monitor

# Create build directory
mkdir build && cd build

# Configure and build
cmake ..
make

# Install (optional)
sudo make install
```

### Verify Installation
```bash
./vmi_monitor --help
```

## Quick Start

### 1. Start Your Target VM
```bash
# Start the VM you want to monitor
virsh start monitor-target
```

### 2. Basic Process Monitoring
```bash
# List all processes in the target VM
./vmi_monitor monitor-target
```

### 3. Run Process Hollowing Detection
```bash
# Detect process hollowing attacks
./vmi_monitor monitor-target --hollowing
```

### 4. Comprehensive Analysis
```bash
# Run all detection methods
./vmi_monitor monitor-target --all
```

## Command Reference

### Basic Syntax
```
vmi_monitor <vm_name> [options]
```

### Options

| Option | Description |
|--------|-------------|
| `--monitor` | Enable continuous monitoring mode |
| `--syscalls` | Show syscall table analysis |
| `--rootkit` | Run rootkit detection |
| `--hollowing` | Run process hollowing detection |
| `--all` | Run all detection methods |
| `--config <file>` | Use custom configuration file |
| `--output <file>` | Save results to file |
| `--verbose` | Enable verbose output |
| `--json` | Output results in JSON format |
| `--help` | Show help message |

### Examples

#### Single Process Scan
```bash
# Basic process listing
./vmi_monitor windows-vm

# Process hollowing detection only
./vmi_monitor windows-vm --hollowing
```

#### Continuous Monitoring
```bash
# Monitor with all detection methods
./vmi_monitor windows-vm --monitor --all

# Monitor with custom interval (requires config file)
./vmi_monitor windows-vm --monitor --config custom.conf
```

#### Output Formats
```bash
# Save results to file
./vmi_monitor windows-vm --all --output results.txt

# JSON output for automated processing
./vmi_monitor windows-vm --all --json --output results.json
```

## Configuration

### Configuration File Format
Create a configuration file (e.g., `vmi_config.conf`):

```ini
# Monitoring Settings
monitor_interval=5
max_processes=100
enable_logging=1
log_file=vmi_monitor.log

# Detection Thresholds (0-100)
hollowing_threshold_high=50
hollowing_threshold_med=25
hollowing_threshold_low=10

# Output Settings
verbose_output=1
json_output=0
xml_output=0
output_file=vmi_results.txt

# Performance Settings
memory_chunk_size=4096
max_memory_regions=50

# Security Settings
strict_system_processes=1
enable_checksums=1
```

### Configuration Options

#### Monitoring Settings
- `monitor_interval`: Seconds between monitoring cycles (default: 5)
- `max_processes`: Maximum processes to analyze (default: 100)
- `enable_logging`: Enable file logging (1=yes, 0=no)
- `log_file`: Path to log file

#### Detection Thresholds
- `hollowing_threshold_high`: High probability threshold (default: 50)
- `hollowing_threshold_med`: Medium probability threshold (default: 25)
- `hollowing_threshold_low`: Low probability threshold (default: 10)

#### Performance Settings
- `memory_chunk_size`: Memory reading chunk size in bytes (default: 4096)
- `max_memory_regions`: Maximum memory regions to analyze (default: 50)

### Using Configuration Files
```bash
# Use custom configuration
./vmi_monitor windows-vm --config /path/to/config.conf --all

# Generate default configuration
./vmi_monitor --generate-config default.conf
```

## Monitoring Modes

### Single Scan Mode
Performs one-time analysis and exits:
```bash
./vmi_monitor target-vm --hollowing
```

### Continuous Monitoring Mode
Runs continuously until stopped (Ctrl+C):
```bash
./vmi_monitor target-vm --monitor --all
```

### Scheduled Monitoring
Use with cron for scheduled scans:
```bash
# Add to crontab for hourly scans
0 * * * * /path/to/vmi_monitor target-vm --all --output /var/log/vmi_scan.log
```

## Understanding Output

### Process Hollowing Detection Output

```
=== PROCESS HOLLOWING DETECTION ===
Scanning all processes for hollowing indicators...

--- Analyzing Process: notepad.exe (PID: 1234) ---
  Memory checksum: 0x12345678
  Memory-disk integrity: 85%
  Analyzing memory regions for PID 1234 (notepad.exe):

  === ASSESSMENT ===
  Suspicious Score: 15/100
  [INFO] LOW PROBABILITY of suspicious activity
  Recommended action: Routine monitoring
```

### Threat Levels

| Score Range | Threat Level | Action Required |
|-------------|--------------|-----------------|
| 50-100 | **HIGH** | Immediate investigation |
| 25-49 | **MEDIUM** | Enhanced monitoring |
| 10-24 | **LOW** | Routine monitoring |
| 0-9 | **NORMAL** | No action required |

### Log File Format
```
[2024-01-15 14:30:25] [INFO] VMI Monitor started
[2024-01-15 14:30:26] [WARNING] High memory-disk difference: 150 bytes (15.0%)
[2024-01-15 14:30:27] [ALERT] HIGH PROBABILITY of process hollowing detected!
```

## Troubleshooting

### Common Issues

#### VMI Initialization Failed
```
Error: Failed to init VMI for VM: target-vm
```
**Solutions:**
1. Verify VM is running: `virsh list`
2. Check KVMI configuration in VM XML
3. Ensure user has libvirt permissions
4. Verify LibVMI installation

#### Permission Denied
```
Error: Permission denied accessing VM
```
**Solutions:**
1. Add user to libvirt group: `sudo usermod -aG libvirt $USER`
2. Restart session or run `newgrp libvirt`
3. Check VM ownership: `virsh list --all`

#### High False Positive Rate
**Solutions:**
1. Adjust detection thresholds in configuration
2. Enable strict mode for system processes only
3. Whitelist known legitimate processes
4. Increase monitoring interval to reduce noise

#### Performance Issues
**Solutions:**
1. Reduce `memory_chunk_size` in configuration
2. Limit `max_memory_regions` to analyze
3. Increase `monitor_interval` for less frequent scans
4. Use single-scan mode instead of continuous monitoring

### Debug Mode
Enable debug output for troubleshooting:
```bash
export LIBVMI_DEBUG=1
./vmi_monitor target-vm --verbose --all
```

### Log Analysis
Check log files for detailed information:
```bash
# View recent log entries
tail -f vmi_monitor.log

# Search for specific events
grep "ALERT" vmi_monitor.log
grep "ERROR" vmi_monitor.log
```

## Best Practices

### Security Recommendations

1. **Regular Monitoring**: Run continuous monitoring on critical systems
2. **Threshold Tuning**: Adjust thresholds based on your environment
3. **Log Retention**: Maintain logs for forensic analysis
4. **Baseline Establishment**: Create baselines for normal system behavior

### Performance Optimization

1. **Resource Allocation**: Ensure adequate host system resources
2. **Monitoring Intervals**: Balance detection speed with performance impact
3. **Selective Monitoring**: Focus on high-risk processes and systems
4. **Batch Processing**: Use scheduled scans for non-critical systems

### Operational Guidelines

1. **Documentation**: Maintain records of configuration changes
2. **Testing**: Validate detection capabilities with known samples
3. **Integration**: Integrate with existing security infrastructure
4. **Training**: Ensure operators understand output interpretation

### Incident Response

When high-probability threats are detected:

1. **Immediate Actions**:
   - Isolate affected VM from network
   - Create VM snapshot for analysis
   - Document all findings

2. **Investigation**:
   - Analyze detailed logs
   - Compare with baseline behavior
   - Correlate with other security events

3. **Remediation**:
   - Remove or quarantine malicious processes
   - Restore from clean backup if necessary
   - Update detection rules based on findings

## Support and Resources

### Documentation
- Academic Report: `docs/ACADEMIC_REPORT.md`
- Installation Guide: `GUIDE.md`
- Troubleshooting: `TROUBLESHOOTING.md`

### Testing
- Test Suite: `tests/test_runner.sh`
- Malware Simulator: `tests/malware_simulator.c`

### Configuration
- Default Config: Generated with `--generate-config`
- Example Configs: `examples/` directory

For additional support, consult the project documentation or contact the development team.
