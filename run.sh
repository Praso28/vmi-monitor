#!/bin/bash
# VMI Monitor - Quick Run Script

if [ -z "$1" ]; then
    echo "Usage: $0 <vm_name> [options]"
    echo ""
    echo "Examples:"
    echo "  $0 ubuntu-vmi-demo --all"
    echo "  $0 my-vm --rootkit --verbose"
    exit 1
fi

VM="$1"
shift

# Check VM is running
if ! virsh list | grep -q "$VM"; then
    echo "Error: VM '$VM' is not running"
    echo ""
    echo "Start it with: virsh start $VM"
    exit 1
fi

# Run VMI monitor
sudo ./build/vmi_monitor "$VM" "$@"
