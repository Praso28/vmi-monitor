#!/bin/bash

# LibVMI KVM Setup Script
# This script configures LibVMI to work with KVM/QEMU VMs

set -e

VM_NAME="${1:-ubuntu-vmi-demo}"

echo "=========================================="
echo "LibVMI KVM Configuration Script"
echo "=========================================="

# Check if VM is running
if ! virsh list --all | grep -q "$VM_NAME.*running"; then
    echo "ERROR: VM '$VM_NAME' is not running"
    exit 1
fi

echo "[+] VM '$VM_NAME' is running"

# Method 1: Try using file-based mode (memory dump)
echo ""
echo "[*] Method 1: Creating memory dump for file-based introspection..."
DUMP_FILE="/tmp/${VM_NAME}_mem.dump"

if [ -f "$DUMP_FILE" ]; then
    echo "[!] Removing old dump file..."
    sudo rm -f "$DUMP_FILE"
fi

echo "[*] Dumping VM memory (this may take a minute)..."
if sudo virsh qemu-monitor-command "$VM_NAME" --hmp "pmemsave 0 2G $DUMP_FILE" 2>&1; then
    echo "[+] Memory dump created: $DUMP_FILE"
    sudo chmod 644 "$DUMP_FILE"
    
    # Test with file mode
    echo "[*] Testing LibVMI in file mode..."
    if sudo timeout 10 vmi-process-list file://"$DUMP_FILE" 2>&1 | head -20; then
        echo "[+] File mode works!"
    else
        echo "[-] File mode also failed"
    fi
else
    echo "[-] Memory dump failed"
fi

# Method 2: Try KVM native mode with proper permissions
echo ""
echo "[*] Method 2: Checking KVM native support..."

# Add user to libvirt group
if ! groups | grep -q libvirt; then
    echo "[*] Adding $USER to libvirt group..."
    sudo usermod -a -G libvirt $USER
    echo "[!] You'll need to log out and back in for group changes to take effect"
fi

# Check if /dev/kvm has proper permissions
echo "[*] Checking /dev/kvm permissions..."
ls -l /dev/kvm

# Try to enable KVM introspection interface
echo ""
echo "[*] Method 3: Enabling KVM introspection via QEMU..."

# Get QEMU monitor socket
MONITOR_SOCK=$(sudo virsh qemu-monitor-command "$VM_NAME" --hmp "info status" 2>&1 | grep -o "/var/run/.*monitor" | head -1)

if [ -n "$MONITOR_SOCK" ]; then
    echo "[+] QEMU monitor found"
else
    echo "[!] Could not find QEMU monitor socket"
fi

# Method 4: Use memory mapping
echo ""
echo "[*] Method 4: Checking memory backing file..."

VM_XML="/tmp/${VM_NAME}.xml"
virsh dumpxml "$VM_NAME" > "$VM_XML"

if grep -q "memoryBacking" "$VM_XML"; then
    echo "[+] Memory backing is configured"
else
    echo "[-] No memory backing configured"
    echo "[*] Adding memory backing configuration..."
    
    # Stop VM
    read -p "Need to restart VM to add memory backing. Continue? (y/n) " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        virsh shutdown "$VM_NAME"
        sleep 5
        
        # Edit XML to add memory backing
        # This is complex, so we'll document it instead
        echo "[!] Manual step required:"
        echo "    Edit VM XML: virsh edit $VM_NAME"
        echo "    Add inside <domain>:"
        echo "      <memoryBacking>"
        echo "        <access mode='shared'/>"
        echo "      </memoryBacking>"
    fi
fi

rm -f "$VM_XML"

# Method 5: Check if we need to rebuild LibVMI
echo ""
echo "[*] Method 5: Checking LibVMI build configuration..."

if pkg-config --exists libvmi; then
    echo "[+] LibVMI is installed"
    
    echo "[*] LibVMI version:"
    pkg-config --modversion libvmi
    
    echo "[*] LibVMI compile flags:"
    pkg-config --cflags libvmi
    
    echo "[*] LibVMI link flags:"
    pkg-config --libs libvmi
else
    echo "[-] LibVMI not found via pkg-config"
fi

# Check if libvmi was built with KVM support
echo ""
echo "[*] Checking for KVM driver support..."
if ldd /usr/local/lib/libvmi.so* 2>/dev/null | grep -q kvm; then
    echo "[+] KVM driver detected in LibVMI"
else
    echo "[-] KVM driver NOT found in LibVMI"
    echo "[!] LibVMI may need to be rebuilt with KVM support"
    echo ""
    echo "To rebuild LibVMI with full KVM support:"
    echo "  cd /tmp"
    echo "  git clone https://github.com/libvmi/libvmi.git"
    echo "  cd libvmi"
    echo "  mkdir build && cd build"
    echo "  cmake .. -DENABLE_KVM=ON -DENABLE_FILE=ON -DENABLE_BAREFLANK=OFF"
    echo "  make"
    echo "  sudo make install"
    echo "  sudo ldconfig"
fi

echo ""
echo "=========================================="
echo "Configuration Status Summary"
echo "=========================================="
echo "Config file: /etc/libvmi.conf"
echo "Memory dump: $DUMP_FILE"
echo ""
echo "Try these tests:"
echo "  1. File mode: sudo vmi-process-list file://$DUMP_FILE"
echo "  2. KVM mode:  sudo vmi-process-list $VM_NAME"
echo "  3. Our tool:  sudo ./build/vmi_monitor $VM_NAME --all"
echo ""
