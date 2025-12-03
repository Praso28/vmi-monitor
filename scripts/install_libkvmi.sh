#!/bin/bash
# Install libkvmi - Required for LibVMI KVM support
# libkvmi provides the userspace library for KVM introspection

set -e

echo "=========================================="
echo "Installing libkvmi for KVM Introspection"
echo "=========================================="

# Install dependencies
echo "[*] Installing build dependencies..."
sudo apt-get install -y cmake build-essential pkg-config

# Clone libkvmi
echo "[*] Cloning libkvmi..."
cd /tmp
if [ -d "libkvmi" ]; then
    rm -rf libkvmi
fi

git clone https://github.com/bitdefender/libkvmi.git
cd libkvmi

echo "[*] Building libkvmi..."
mkdir -p build
cd build
cmake .. -DCMAKE_INSTALL_PREFIX=/usr/local
make -j$(nproc)

echo "[*] Installing libkvmi..."
sudo make install
sudo ldconfig

# Verify
echo "[*] Verifying installation..."
pkg-config --modversion libkvmi && echo "[+] libkvmi installed successfully!" || echo "[-] libkvmi installation failed"

echo ""
echo "Next: Rebuild LibVMI with KVM support using scripts/rebuild_libvmi_with_kvm.sh"

