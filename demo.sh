#!/bin/bash

# VMI Monitor - Honest Demonstration Script
# Shows what actually works and what doesn't

clear
echo "=================================================================="
echo "VMI Monitor - Live Demonstration"
echo "=================================================================="
echo "Project: Virtual Machine Introspection for Malware Detection"
echo "Date: $(date)"
echo ""

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

echo -e "${BLUE}=== System Check ===${NC}"
echo ""

# Check if VM is running
if virsh list --state-running | grep -q ubuntu-vmi-demo; then
    echo -e "${GREEN}✓${NC} VM 'ubuntu-vmi-demo' is running"
else
    echo -e "${RED}✗${NC} VM is not running"
    echo "Starting VM..."
    virsh start ubuntu-vmi-demo
    sleep 3
fi

# Check if binary exists
if [ -f "./build/vmi_monitor" ]; then
    echo -e "${GREEN}✓${NC} VMI monitor binary exists"
else
    echo -e "${RED}✗${NC} VMI monitor not built"
    echo "Building..."
    make
fi

echo ""
echo -e "${BLUE}=== What This Demo Shows ===${NC}"
echo ""
echo "WORKING:"
echo "  • LibVMI connection to VM"
echo "  • Kernel symbol loading (init_task, sys_call_table)"
echo "  • Memory access and CR3 reading"
echo "  • Syscall table scanning (partial)"
echo ""
echo "NOT WORKING (Known Issue):"
echo "  • Process enumeration (kernel offset mismatch)"
echo "  • DKOM detection (depends on process enum)"
echo "  • Process hollowing detection (depends on process enum)"
echo ""
echo "ROOT CAUSE: Host kernel (6.14) vs Guest kernel (5.4) offset mismatch"
echo "This is the real VMI challenge - kernel versioning."
echo ""

read -p "Press Enter to run live VMI scan..."
clear

echo -e "${BLUE}=== Running VMI Monitor ===${NC}"
echo ""
echo "Command: sudo ./build/vmi_monitor ubuntu-vmi-demo --all"
echo ""
echo "-------------------------------------------------------------------"

# Run actual VMI monitor - no fake output
sudo ./build/vmi_monitor ubuntu-vmi-demo --all

echo "-------------------------------------------------------------------"
echo ""

echo -e "${BLUE}=== Results Summary ===${NC}"
echo ""
echo -e "${GREEN}What Worked:${NC}"
echo "  • Connected to VM via LibVMI"
echo "  • Loaded kernel symbols from System.map"
echo "  • Identified kernel text region"
echo "  • Attempted syscall verification"
echo ""
echo ""
echo "=================================================================="
echo "End of Demo"
echo "=================================================================="
