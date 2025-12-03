#!/bin/bash
# Quick setup verification script

echo "==================================="
echo "VMI Monitor Setup Verification"
echo "==================================="
echo ""

# Check binaries
echo "[1/6] Checking compiled binaries..."
if [ -f "build/vmi_monitor" ]; then
    echo "  ✓ VMI Monitor binary exists"
else
    echo "  ✗ VMI Monitor binary missing"
    exit 1
fi

if [ -f "tests/malware_simulator" ]; then
    echo "  ✓ Malware simulator exists"
else
    echo "  ✗ Malware simulator missing"
fi

echo ""

# Check LibVMI
echo "[2/6] Checking LibVMI..."
if ldconfig -p | grep -q libvmi; then
    echo "  ✓ LibVMI installed"
else
    echo "  ✗ LibVMI not found"
    exit 1
fi

echo ""

# Check Python environment
echo "[3/6] Checking Python environment..."
if [ -d "venv" ]; then
    echo "  ✓ Virtual environment exists"
    source venv/bin/activate
    if python -c "import numpy, pandas, sklearn" 2>/dev/null; then
        echo "  ✓ ML packages installed"
    else
        echo "  ✗ ML packages missing"
    fi
    deactivate
else
    echo "  ✗ Virtual environment missing"
fi

echo ""

# Check VM
echo "[4/6] Checking virtual machines..."
if virsh list --all | grep -q "ubuntu-vmi-demo"; then
    echo "  ✓ Target VM found: ubuntu-vmi-demo"
else
    echo "  ⚠ No target VM found (you can create one later)"
fi

echo ""

# Check groups
echo "[5/6] Checking user permissions..."
if groups | grep -q "libvirt"; then
    echo "  ✓ User in libvirt group"
else
    echo "  ⚠ User not in libvirt group (may need: sudo usermod -aG libvirt $USER)"
fi

if groups | grep -q "kvm"; then
    echo "  ✓ User in kvm group"
else
    echo "  ⚠ User not in kvm group (may need: sudo usermod -aG kvm $USER)"
fi

echo ""

# Check help output
echo "[6/6] Testing VMI Monitor..."
if ./build/vmi_monitor --help > /dev/null 2>&1; then
    echo "  ✓ VMI Monitor runs successfully"
else
    echo "  ✗ VMI Monitor failed to run"
fi

echo ""
echo "==================================="
echo "Setup verification complete!"
echo "==================================="
echo ""
echo "Next steps:"
echo "  1. Start VM: sudo virsh start ubuntu-vmi-demo"
echo "  2. Run scan: sudo ./build/vmi_monitor ubuntu-vmi-demo --all"
echo "  3. Activate Python: source venv/bin/activate"
echo "  4. See SETUP_COMPLETE.md for full guide"
echo ""
