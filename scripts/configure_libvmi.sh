#!/bin/bash
# Fix LibVMI Configuration - Step by Step Guide

set -e

echo "==========================================="
echo "LibVMI Configuration and VMI Setup"
echo "==========================================="
echo ""

# Colors
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

print_status() { echo -e "${GREEN}[+]${NC} $1"; }
print_error() { echo -e "${RED}[-]${NC} $1"; }
print_warning() { echo -e "${YELLOW}[!]${NC} $1"; }

# Step 1: Check VM is running
print_status "Step 1: Checking VM status..."
VM_NAME="ubuntu-vmi-demo"

if ! virsh list | grep -q "$VM_NAME"; then
    print_error "VM $VM_NAME is not running"
    echo "Start it with: sudo virsh start $VM_NAME"
    exit 1
fi
print_status "VM is running"

# Step 2: Get VM information
print_status "Step 2: Gathering VM information..."

VM_ID=$(virsh domid $VM_NAME)
VM_UUID=$(virsh domuuid $VM_NAME)

print_status "VM ID: $VM_ID"
print_status "VM UUID: $VM_UUID"

# Step 3: Determine guest OS
print_status "Step 3: Detecting guest OS..."

# Try to determine OS from VM
echo ""
echo "We need to know the guest OS and kernel version."
echo "Options:"
echo "  1. Linux (Ubuntu/Debian)"
echo "  2. Linux (CentOS/RHEL)"
echo "  3. Windows"
echo ""
read -p "Select guest OS [1]: " OS_CHOICE
OS_CHOICE=${OS_CHOICE:-1}

case $OS_CHOICE in
    1) GUEST_OS="linux-ubuntu" ;;
    2) GUEST_OS="linux-centos" ;;
    3) GUEST_OS="windows" ;;
    *) GUEST_OS="linux-ubuntu" ;;
esac

print_status "Guest OS: $GUEST_OS"

# Step 4: Get kernel version from guest
print_status "Step 4: Getting guest kernel information..."

echo ""
echo "We need the guest kernel version and System.map"
echo ""
echo "In the VM, run these commands:"
echo "  uname -r                    # Get kernel version"
echo "  ls /boot/System.map-*       # Find System.map"
echo ""
read -p "Enter guest kernel version (e.g., 5.4.0-42-generic): " KERNEL_VERSION

if [ -z "$KERNEL_VERSION" ]; then
    print_error "Kernel version required"
    exit 1
fi

print_status "Kernel version: $KERNEL_VERSION"

# Step 5: Get or generate Rekall profile
print_status "Step 5: Creating Rekall profile..."

PROFILE_DIR="/etc/libvmi"
sudo mkdir -p "$PROFILE_DIR"

echo ""
echo "For LibVMI to work, we need kernel symbol information."
echo ""
echo "Option 1: Extract System.map from guest"
echo "  - SSH into guest"
echo "  - Copy /boot/System.map-$KERNEL_VERSION to host"
echo "  - Save as $PROFILE_DIR/$VM_NAME.system.map"
echo ""
echo "Option 2: Generate Rekall profile (better)"
echo "  - Requires dwarf2json tool"
echo "  - Extracts symbols from vmlinux"
echo ""

read -p "Do you have System.map from guest? [y/N]: " HAS_SYSTEMMAP

if [ "$HAS_SYSTEMMAP" = "y" ] || [ "$HAS_SYSTEMMAP" = "Y" ]; then
    read -p "Enter path to System.map file: " SYSTEMMAP_PATH
    
    if [ -f "$SYSTEMMAP_PATH" ]; then
        sudo cp "$SYSTEMMAP_PATH" "$PROFILE_DIR/$VM_NAME.system.map"
        print_status "Copied System.map to $PROFILE_DIR"
    else
        print_error "System.map file not found: $SYSTEMMAP_PATH"
        exit 1
    fi
else
    print_warning "Without System.map or Rekall profile, VMI will have limited functionality"
    print_warning "You can add it later to $PROFILE_DIR/$VM_NAME.system.map"
fi

# Step 6: Create LibVMI config
print_status "Step 6: Creating LibVMI configuration..."

CONFIG_FILE="/etc/libvmi.conf"

sudo tee "$CONFIG_FILE" > /dev/null <<EOF
# LibVMI Configuration
# Generated: $(date)

$VM_NAME {
    ostype = "Linux";
    sysmap = "$PROFILE_DIR/$VM_NAME.system.map";
    linux_name = 0x2e0;
    linux_tasks = 0x2f8;
    linux_mm = 0x380;
    linux_pid = 0x3a4;
    linux_pgd = 0x40;
}

# Alternative: Use by VM ID
$VM_ID {
    ostype = "Linux";
    sysmap = "$PROFILE_DIR/$VM_NAME.system.map";
}
EOF

print_status "Created $CONFIG_FILE"

# Step 7: Set permissions
print_status "Step 7: Setting permissions..."

sudo chmod 644 "$CONFIG_FILE"
sudo chown root:root "$CONFIG_FILE"

if [ -f "$PROFILE_DIR/$VM_NAME.system.map" ]; then
    sudo chmod 644 "$PROFILE_DIR/$VM_NAME.system.map"
fi

# Step 8: Test LibVMI connection
print_status "Step 8: Testing LibVMI connection..."

echo ""
echo "Testing with vmi-process-list (if available)..."

if command -v vmi-process-list &> /dev/null; then
    echo ""
    sudo vmi-process-list $VM_NAME || true
    echo ""
else
    print_warning "vmi-process-list not found. Install libvmi-bin package."
fi

# Step 9: Test our VMI monitor
print_status "Step 9: Testing VMI Monitor..."

MONITOR_BIN="./build/vmi_monitor"

if [ -f "$MONITOR_BIN" ]; then
    echo ""
    print_status "Attempting to connect..."
    sudo $MONITOR_BIN $VM_NAME --all || true
    echo ""
else
    print_warning "VMI monitor binary not found at $MONITOR_BIN"
fi

# Step 10: Troubleshooting info
echo ""
print_status "Configuration complete!"
echo ""
echo "Configuration files:"
echo "  - LibVMI config: $CONFIG_FILE"
echo "  - System.map: $PROFILE_DIR/$VM_NAME.system.map"
echo ""
echo "If VMI still fails, check:"
echo "  1. Guest OS is actually running"
echo "  2. System.map matches guest kernel exactly"
echo "  3. Kernel offsets in config are correct"
echo ""
echo "To get correct offsets, in guest run:"
echo "  sudo grep -E 'init_task|sys_call_table' /boot/System.map-\$(uname -r)"
echo ""
echo "For debugging, enable LibVMI debug:"
echo "  export VMI_DEBUG=1"
echo "  sudo -E $MONITOR_BIN $VM_NAME --all"
echo ""

# Additional help
echo "==========================================="
echo "Next Steps:"
echo "==========================================="
echo ""
echo "1. If connection fails, get exact kernel offsets:"
echo "   - In guest: cat /proc/kallsyms | grep task_struct"
echo "   - Or use: https://github.com/volatilityfoundation/volatility"
echo ""
echo "2. Alternative: Use JSON config format"
echo "   - LibVMI supports JSON for complex configs"
echo "   - See: https://libvmi.com/docs/gcode-install.html"
echo ""
echo "3. For Windows guests:"
echo "   - Need Rekall profiles from volatility"
echo "   - Download from: https://github.com/google/rekall-profiles"
echo ""
echo "4. Test with vmi-examples:"
echo "   - Clone: https://github.com/libvmi/libvmi-examples"
echo "   - Build and test basic memory reading"
echo ""

print_status "Setup script complete!"
