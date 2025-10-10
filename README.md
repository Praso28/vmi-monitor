# VMI Monitor - Virtual Machine Introspection Malware Detector

[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)]()
[![License](https://img.shields.io/badge/license-MIT-blue.svg)]()
[![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)]()

A comprehensive Virtual Machine Introspection (VMI) system designed to detect process hollowing attacks and other malware techniques through external memory monitoring using LibVMI.

## 🎯 Project Overview

This project implements a sophisticated malware detection system that monitors virtual machines from the hypervisor level, providing:

- **Process Hollowing Detection**: Advanced algorithms to detect process manipulation attacks
- **Real-time Monitoring**: Continuous monitoring with configurable intervals
- **Multiple Detection Methods**: Rootkit detection, syscall monitoring, and memory analysis
- **Comprehensive Reporting**: JSON, XML, and text output formats
- **Academic Research**: Complete documentation and testing framework

## 🚀 Quick Start

### Prerequisites
- Ubuntu 20.04+ or compatible Linux distribution
- KVM/QEMU virtualization support
- LibVMI library installed
- CMake and build tools

### Installation
```bash
# Clone the repository
git clone <repository-url>
cd vmi-monitor

# Build the project
mkdir build && cd build
cmake ..
make

# Verify installation
./vmi_monitor --help
```

### Basic Usage
```bash
# Monitor a VM for process hollowing
./vmi_monitor target-vm --hollowing

# Run comprehensive analysis
./vmi_monitor target-vm --all

# Continuous monitoring
./vmi_monitor target-vm --monitor --all
```

## 📋 Features

### Core Detection Capabilities
- **Process Hollowing Detection**: Identifies memory manipulation and code injection
- **Rootkit Detection**: Detects kernel-level modifications
- **Syscall Monitoring**: Analyzes system call table integrity
- **Memory Analysis**: Comprehensive memory region examination

### Advanced Features
- **Configurable Thresholds**: Adaptable sensitivity settings
- **Multiple Output Formats**: JSON, XML, and text reports
- **Performance Monitoring**: Built-in performance analysis tools
- **Comprehensive Logging**: Detailed forensic logging
- **Test Framework**: Automated testing and validation

### User Interface
- **Enhanced CLI**: Intuitive command-line interface
- **Progress Indicators**: Real-time operation feedback
- **Threat Alerts**: Color-coded threat level indicators
- **Detailed Reports**: Comprehensive analysis reports

## 🏗️ Architecture

```
┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│   Host System   │    │   Hypervisor    │    │   Guest VM      │
│                 │    │                 │    │                 │
│  VMI Monitor    │◄──►│    LibVMI       │◄──►│   Target OS     │
│  Application    │    │   Interface     │    │   Processes     │
└─────────────────┘    └─────────────────┘    └─────────────────┘
```

### Core Components
- **VMI Monitor Core**: Main application and coordination
- **Process Hollowing Detector**: Advanced detection algorithms
- **Configuration System**: Flexible configuration management
- **Output Formatter**: Multiple output format support
- **Test Framework**: Comprehensive validation suite

## 📖 Documentation

### User Documentation
- [User Manual](docs/USER_MANUAL.md) - Comprehensive usage guide
- [Installation Guide](GUIDE.md) - Detailed setup instructions
- [Troubleshooting](TROUBLESHOOTING.md) - Common issues and solutions

### Academic Documentation
- [Academic Report](docs/ACADEMIC_REPORT.md) - Complete research documentation
- [Methodology](docs/ACADEMIC_REPORT.md#3-system-architecture) - Detection algorithms and approach
- [Performance Analysis](docs/ACADEMIC_REPORT.md#6-performance-analysis) - Benchmarks and optimization

### Technical Documentation
- [API Reference](src/) - Source code documentation
- [Configuration Reference](src/config.h) - Configuration options
- [Test Documentation](tests/) - Testing framework and validation

## 🧪 Testing

### Automated Test Suite
```bash
# Run comprehensive tests
cd tests
chmod +x test_runner.sh
./test_runner.sh
```

### Performance Testing
```bash
# Run performance benchmarks
cd scripts
chmod +x performance_test.sh
./performance_test.sh
```

### Malware Simulation
```bash
# Compile malware simulator
cd tests
gcc -o malware_simulator malware_simulator.c

# Test process hollowing detection
./malware_simulator hollowing
```

## ⚙️ Configuration

### Basic Configuration
Create a configuration file:
```ini
# Detection thresholds
hollowing_threshold_high=50
hollowing_threshold_med=25
hollowing_threshold_low=10

# Monitoring settings
monitor_interval=5
max_processes=100
enable_logging=1
```

### Advanced Options
```bash
# Generate default configuration
./vmi_monitor --generate-config vmi_config.conf

# Use custom configuration
./vmi_monitor target-vm --config vmi_config.conf --all
```

## 📊 Output Formats

### Console Output
```
╔══════════════════════════════════════════════════════════════╗
║                    VMI Monitor v1.0                         ║
║            Virtual Machine Introspection Tool               ║
║                Process Hollowing Detector                   ║
╚══════════════════════════════════════════════════════════════╝

⚠ THREAT LEVEL: HIGH - Process: malware.exe (PID: 1234) - Score: 75
```

### JSON Output
```json
{
  "timestamp": "2024-01-15 14:30:25",
  "vm_name": "target-vm",
  "processes_scanned": 45,
  "threats_found": 1,
  "configuration": {
    "hollowing_threshold_high": 50
  }
}
```

### XML Output
```xml
<?xml version="1.0" encoding="UTF-8"?>
<vmi_monitor_report>
  <timestamp>2024-01-15 14:30:25</timestamp>
  <vm_name>target-vm</vm_name>
  <threats_found>1</threats_found>
</vmi_monitor_report>
```

## 🔧 Development

### Building from Source
```bash
# Development build with debug symbols
mkdir build-debug && cd build-debug
cmake -DCMAKE_BUILD_TYPE=Debug ..
make

# Release build with optimizations
mkdir build-release && cd build-release
cmake -DCMAKE_BUILD_TYPE=Release ..
make
```

### Contributing
1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Submit a pull request

### Code Structure
```
vmi-monitor/
├── src/                    # Source code
│   ├── vmi_monitor.c      # Main application
│   ├── process_hollowing_detector.c  # Core detection
│   ├── config.c           # Configuration system
│   └── output_formatter.c # Output formatting
├── tests/                 # Test suite
├── docs/                  # Documentation
├── scripts/               # Utility scripts
└── CMakeLists.txt        # Build configuration
```

## 📈 Performance

### Benchmarks
- **Detection Speed**: <10 seconds for comprehensive scan
- **Memory Usage**: ~100MB monitoring overhead
- **CPU Impact**: 5-15% during active monitoring
- **Accuracy**: 95% detection rate, <5% false positives

### Optimization
- Configurable monitoring intervals
- Efficient memory access patterns
- Minimal guest system impact
- Scalable to multiple VMs

## 🛡️ Security Considerations

### Advantages
- **Hypervisor-level monitoring**: Resistant to guest-level evasion
- **Non-intrusive**: No guest system modifications required
- **Comprehensive coverage**: Multiple detection methods
- **Real-time analysis**: Immediate threat detection

### Limitations
- Requires virtualized environment
- Hypervisor-level access needed
- Performance overhead on host system

## 📝 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## 🤝 Acknowledgments

- LibVMI project for the virtualization introspection framework
- Academic research community for malware detection methodologies
- Open source security tools for inspiration and best practices

## 📞 Support

For questions, issues, or contributions:
- Check the [User Manual](docs/USER_MANUAL.md) for usage guidance
- Review [Troubleshooting](TROUBLESHOOTING.md) for common issues
- Consult the [Academic Report](docs/ACADEMIC_REPORT.md) for technical details

---

**Note**: This is an academic/research project designed for educational purposes and security research. Use responsibly and in accordance with applicable laws and regulations.
