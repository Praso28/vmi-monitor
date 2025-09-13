#!/bin/bash

# Demo script for VMI monitor
VM_NAME="monitor-target"
MONITOR_BINARY="./vmi_monitor"

echo "=== VMI Demo Script ==="
echo "Target VM: $VM_NAME"

# Check if VM is running
if ! virsh list --state-running | grep -q "$VM_NAME"; then
    echo "Starting VM: $VM_NAME"
    virsh start "$VM_NAME"
    sleep 10  # Wait for VM to boot
fi

# Check if KVMI socket exists
if [ ! -S "/var/lib/libvirt/qemu/$VM_NAME.sock" ]; then
    echo "Warning: KVMI socket not found. Make sure VM XML is configured correctly."
fi

# Run VMI monitor with different options
echo "=== Basic Process List ==="
$MONITOR_BINARY "$VM_NAME"
echo

echo "=== Syscall Analysis ==="
$MONITOR_BINARY "$VM_NAME" --syscalls
echo

echo "=== Rootkit Detection ==="
$MONITOR_BINARY "$VM_NAME" --rootkit
echo

echo "=== Continuous Monitoring ==="
echo "Press Ctrl+C to stop"
$MONITOR_BINARY "$VM_NAME" --monitor --syscalls --rootkit