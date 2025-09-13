# Complete VMI Project Guide - From USB to Implementation

## Phase 1: USB Ubuntu Setup

### Requirements
- 64GB USB drive
- Ubuntu 24.04 ISO
- Rufus software
- Host PC with:
  - VT-x/AMD-V support
  - USB 3.0+ port
  - 4GB+ RAM

### 1.1. Create Bootable USB
1. Download Rufus from https://rufus.ie/
2. Insert 64GB USB
3. Rufus settings:
   - Device: Your 64GB USB
   - Boot selection: Ubuntu 24.04 ISO
   - Partition scheme: GPT
   - Target system: UEFI
   - Persistent partition: 56GB
   - File system: FAT32

### 1.2. BIOS Setup
1. Enter BIOS (usually F2, F12, or Del)
2. Enable:
   - Virtualization Technology (VT-x/AMD-V)
   - VT-d if available
   - USB Boot
3. Disable:
   - Secure Boot
4. Set USB as first boot device

### 1.3. First Boot
1. Boot from USB
2. Choose "Try Ubuntu"
3. Connect to internet
4. Open terminal

## Phase 2: Project Setup

### 2.1. Initial System Setup
```bash
# Update system
sudo apt update && sudo apt upgrade -y

# Install git and build tools
sudo apt install -y git build-essential cmake pkg-config

# Clone project repository
git clone https://github.com/your-username/vmi-project
cd vmi-project

# Make scripts executable
chmod +x scripts/*.sh
```

### 2.2. Run Setup Script
```bash
./scripts/setup.sh
# This installs:
# - KVM/QEMU
# - LibVMI and dependencies
# - Development tools
```

### 2.3. Verify Installation
```bash
# Check KVM
kvm-ok
# Should show: "KVM acceleration can be used"

# Check virtualization
egrep --color 'vmx|svm' /proc/cpuinfo
# Should show CPU flags

# Verify groups
groups
# Should include: libvirt, kvm
```

## Phase 3: Build Project

### 3.1. Compile Code
```bash
mkdir build && cd build
cmake ..
make
```

### 3.2. Test Build
```bash
./vmi_monitor --help
# Should show usage instructions
```

## Phase 4: Guest VM Setup

### 4.1. Create Test VM
1. Open virt-manager:
```bash
virt-manager
```

2. Create new VM:
   - Name: monitor-target
   - RAM: 2048 MB
   - CPU: 1
   - Disk: 10GB
   - OS: Ubuntu 24.04 minimal

3. Enable KVMI:
```bash
# Edit VM configuration
virsh edit monitor-target

# Add before </domain>:
<qemu:commandline>
  <qemu:arg value='-chardev'/>
  <qemu:arg value='socket,id=chardev0,path=/var/lib/libvirt/qemu/monitor-target.sock,server=on,wait=off'/>
  <qemu:arg value='-mon'/>
  <qemu:arg value='chardev=chardev0,mode=control'/>
</qemu:commandline>
```

### 4.2. Start Monitoring
```bash
# Basic monitoring
./vmi_monitor monitor-target

# Full monitoring
./vmi_monitor monitor-target --monitor --syscalls --rootkit
```

## Phase 5: Testing Features

### 5.1. Process Monitoring
```bash
# In guest VM
top
stress-ng --cpu 2

# In VMI monitor
./vmi_monitor monitor-target --monitor
# Should show new processes
```

### 5.2. Syscall Analysis
```bash
# Run syscall monitoring
./vmi_monitor monitor-target --syscalls
# Check syscall table entries
```

### 5.3. Rootkit Detection
```bash
# Run detection
./vmi_monitor monitor-target --rootkit
# Should show clean system
```

## Phase 6: Simulated Malware Detection

### 6.1. Create Test Kernel Module
```bash
# In guest VM
cd ~/kernel-module
make
sudo insmod hidden_process.ko

# In VMI monitor
./vmi_monitor monitor-target --monitor --rootkit
# Should detect modifications
```

## Troubleshooting Guide

### Common Issues

1. **KVM not available**
```bash
# Check KVM module
lsmod | grep kvm
# Load if needed:
sudo modprobe kvm
sudo modprobe kvm_intel  # or kvm_amd
```

2. **Permission Issues**
```bash
# Fix libvirt permissions
sudo usermod -aG libvirt $USER
sudo usermod -aG kvm $USER
# Log out and back in
```

3. **KVMI Socket Issues**
```bash
# Check socket
ls -l /var/lib/libvirt/qemu/monitor-target.sock
# Fix permissions if needed:
sudo chmod 666 /var/lib/libvirt/qemu/monitor-target.sock
```

### Performance Optimization

1. **USB Performance**
```bash
# Check USB device speed
lsusb -t
# Should show: "480M" or "5000M"
```

2. **VM Performance**
```bash
# Monitor VM stats
virt-top
```

### Debugging Tools
```bash
# LibVMI debug mode
export LIBVMI_DEBUG=1
./vmi_monitor monitor-target

# System logs
journalctl -f
```

## Project Completion Checklist

- [ ] Successfully boot from USB
- [ ] KVM/QEMU installed and working
- [ ] LibVMI built and installed
- [ ] Project code compiled
- [ ] Guest VM running with KVMI
- [ ] Process monitoring working
- [ ] Syscall analysis functioning
- [ ] Rootkit detection operational
- [ ] Malware simulation tested
- [ ] Documentation reviewed

## Resource Usage

- USB Drive: ~56GB used
  - Ubuntu system: ~20GB
  - Project files: ~2GB
  - VM images: ~10GB
  - Free space: ~24GB

- RAM Usage:
  - Host Ubuntu: 4GB
  - Guest VM: 2GB
  - VMI Monitor: ~100MB

- CPU Usage:
  - VMI monitoring: 5-15%
  - Guest VM: 10-30%

## Backup Strategy

1. Project files:
```bash
# Backup to USB
rsync -av --progress ~/vmi-project/ /media/ubuntu/backup/vmi-project/
```

2. VM images:
```bash
# Export VM
sudo virt-clone --original monitor-target --name backup-vm --file /media/ubuntu/backup/backup-vm.qcow2
```

## Next Steps

1. Experiment with:
   - Different guest OS versions
   - Various monitoring intervals
   - Custom malware signatures
   - Performance optimization

2. Advanced features:
   - Memory dump analysis
   - Network traffic monitoring
   - Automated response actions

## Security Notes

1. USB security:
   - Use encryption if storing sensitive data
   - Regular backups recommended
   - Keep USB in secure location

2. VM security:
   - Regular snapshots
   - Network isolation
   - Update guest OS regularly