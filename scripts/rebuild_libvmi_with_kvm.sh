#!/bin/bash
#
# Rebuild LibVMI with full KVM support
# This is REQUIRED for proper VMI operation with QEMU/KVM VMs
#

set -e

echo "=========================================="
echo "Rebuilding LibVMI with KVM Support"
echo "=========================================="

# Install build dependencies
echo "[*] Installing build dependencies..."
sudo apt-get update
sudo apt-get install -y \
    cmake \
    build-essential \
    git \
    libvirt-dev \
    flex \
    bison \
    libglib2.0-dev \
    libjson-c-dev \
    libxen-dev \
    check \
    autoconf-archive \
    autoconf \
    automake \
    libtool \
    pkg-config

# Remove old LibVMI
echo ""
echo "[*] Removing old LibVMI installation..."
sudo rm -f /usr/local/lib/libvmi.*
sudo rm -f /usr/local/bin/vmi-*
sudo rm -rf /usr/local/include/libvmi

# Clone LibVMI
echo ""
echo "[*] Cloning LibVMI source..."
cd /tmp
if [ -d "libvmi" ]; then
    rm -rf libvmi
fi

git clone https://github.com/libvmi/libvmi.git
cd libvmi

echo "[+] Cloned LibVMI repository"

# Configure with KVM support
echo ""
echo "[*] Configuring LibVMI with KVM and File support..."
mkdir -p build
cd build

# Use cmake with KVM explicitly enabled
cmake .. \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_INSTALL_PREFIX=/usr/local \
    -DENABLE_KVM=ON \
    -DENABLE_FILE=ON \
    -DENABLE_XEN=OFF \
    -DENABLE_BAREFLANK=OFF \
    -DENABLE_SAFETY_CHECKS=ON \
    -DENABLE_CONFIGFILE=ON \
    -DENABLE_ADDRESS_CACHE=ON \
    -DENABLE_PAGE_CACHE=ON \
    -DBUILD_EXAMPLES=ON

echo "[+] Configuration complete"
echo ""
echo "[*] Building LibVMI (this will take a few minutes)..."

# Build
make -j$(nproc)

echo "[+] Build complete"

# Install
echo ""
echo "[*] Installing LibVMI..."
sudo make install

# Update library cache
sudo ldconfig

echo "[+] Installation complete"

# Verify installation
echo ""
echo "[*] Verifying installation..."
pkg-config --modversion libvmi
echo ""

# Check for KVM support
echo "[*] Checking for KVM driver support..."
if nm -D /usr/local/lib/libvmi.so.0 | grep -q "kvm"; then
    echo "[+] SUCCESS: KVM driver is now available!"
else
    echo "[-] WARNING: KVM driver still not found"
    echo "[!] Checking what was built..."
    ls -la /usr/local/lib/libvmi*
fi

# Check for File support
echo ""
echo "[*] Checking for File driver support..."
if nm -D /usr/local/lib/libvmi.so.0 | grep -q "file_init"; then
    echo "[+] SUCCESS: File driver is available!"
else
    echo "[-] WARNING: File driver not found"
fi

echo ""
echo "=========================================="
echo "LibVMI Rebuild Complete!"
echo "=========================================="
echo ""
echo "Next steps:"
echo "  1. Rebuild vmi_monitor: cd /home/pranay/Desktop/OS/Paperwork/vmi-monitor && ./build.sh"
echo "  2. Test connection: sudo ./build/vmi_monitor ubuntu-vmi-demo --all"
echo ""
