#!/bin/bash

# Setup script for VMI project
# Run this after booting into Ubuntu

echo "=== Updating System ==="
sudo apt update && sudo apt upgrade -y

echo "=== Installing KVM and Libvirt ==="
sudo apt install -y qemu-kvm libvirt-daemon-system virt-manager

echo "=== Installing LibVMI Dependencies ==="
sudo apt install -y build-essential pkg-config libglib2.0-dev libjson-c-dev git cmake

echo "=== Adding user to libvirt and kvm groups ==="
sudo usermod -aG libvirt $USER
sudo usermod -aG kvm $USER

echo "=== Creating project directory ==="
mkdir -p ~/vmi-project
cd ~/vmi-project

echo "=== Cloning LibVMI ==="
git clone https://github.com/libvmi/libvmi.git
cd libvmi
mkdir build && cd build
cmake ..
make -j$(nproc)
sudo make install

echo "=== Setting up LibVMI configuration ==="
sudo ldconfig

echo "=== Setup Complete ==="
echo "Please log out and log back in for group changes to take effect"
echo "Then run: virt-manager to create your guest VM"