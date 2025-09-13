# Setting up the Project in Ubuntu

## Common Issues and Solutions

### 1. USB Boot Issues
- If USB not detected: Try different USB ports
- If boot fails: Update USB with different Rufus settings
  - Try DD mode instead of ISO mode
  - Try different partition scheme

### 2. KVM Issues
```bash
# If KVM acceleration not available:
sudo rmmod kvm_intel
sudo modprobe kvm_intel nested=1

# Check nested virtualization:
cat /sys/module/kvm_intel/parameters/nested
# Should show: Y
```

### 3. LibVMI Build Issues
```bash
# If CMake fails:
sudo apt install -y libfuse-dev libpcre3-dev

# If build fails:
export CFLAGS="-g -O0"
make clean
make
```

### 4. Guest VM Issues
```bash
# If KVMI socket not created:
sudo chmod 777 /var/lib/libvirt/qemu/
sudo chown -R $USER:$USER /var/lib/libvirt/qemu/

# If VM won't start:
virsh destroy monitor-target
virsh start monitor-target
```

## Performance Tips

### 1. USB Performance
- Use USB 3.0 port (blue port)
- Keep USB drive clean and defragmented
- Use high-quality USB drive (Samsung/SanDisk recommended)

### 2. VM Performance
```bash
# Optimize VM memory:
virsh setmem monitor-target 2G
virsh setmaxmem monitor-target 4G

# CPU optimization:
virsh vcpupin monitor-target 0 0
```

### 3. Monitoring Performance
```bash
# Reduce monitoring overhead:
./vmi_monitor monitor-target --monitor --interval 10

# Profile CPU usage:
top -p $(pgrep vmi_monitor)
```

## Quick Reference Commands

### System Setup
```bash
# Check system requirements
lscpu | grep -E "vmx|svm"
free -h
df -h

# Setup environment
sudo apt update
sudo apt install -y git build-essential cmake
```

### Project Management
```bash
# Quick rebuild
cd build
make clean && make

# Run tests
./vmi_monitor monitor-target --test

# Debug mode
export LIBVMI_DEBUG=1
./vmi_monitor monitor-target
```

### VM Management
```bash
# List VMs
virsh list --all

# VM operations
virsh start monitor-target
virsh shutdown monitor-target
virsh snapshot-create-as monitor-target clean-state
```