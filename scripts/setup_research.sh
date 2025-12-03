#!/bin/bash
# VMI Monitor Setup Script - Research-Grade Implementation
# Sets up development environment for publication-quality work

set -e

echo "==================================="
echo "VMI Monitor Setup - Research Grade"
echo "==================================="

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

print_status() {
    echo -e "${GREEN}[+]${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}[!]${NC} $1"
}

print_error() {
    echo -e "${RED}[-]${NC} $1"
}

# Check if running on Linux
if [[ "$(uname)" != "Linux" ]]; then
    print_error "This script must be run on Linux"
    exit 1
fi

# Check for sudo
if ! command -v sudo &> /dev/null; then
    print_error "sudo is required"
    exit 1
fi

print_status "Updating system packages..."
sudo apt update

print_status "Installing KVM and QEMU..."
sudo apt install -y qemu-kvm libvirt-daemon-system libvirt-clients bridge-utils virt-manager

print_status "Installing LibVMI dependencies..."
sudo apt install -y \
    build-essential \
    cmake \
    pkg-config \
    libglib2.0-dev \
    libjson-c-dev \
    libyajl-dev \
    libvirt-dev \
    flex \
    bison \
    git

print_status "Installing Python and ML dependencies..."
sudo apt install -y python3 python3-pip python3-venv

# Create Python virtual environment
print_status "Creating Python virtual environment..."
python3 -m venv venv
source venv/bin/activate

print_status "Installing Python packages..."
pip install --upgrade pip
pip install numpy pandas scikit-learn matplotlib seaborn requests joblib tqdm

# Install LibVMI from source
print_status "Installing LibVMI from source..."
cd /tmp
if [ -d "libvmi" ]; then
    rm -rf libvmi
fi

git clone https://github.com/libvmi/libvmi.git
cd libvmi

mkdir -p build
cd build
cmake .. -DCMAKE_INSTALL_PREFIX=/usr/local -DENABLE_KVM=ON
make -j$(nproc)
sudo make install
sudo ldconfig

print_status "Verifying LibVMI installation..."
if ldconfig -p | grep -q libvmi; then
    print_status "LibVMI installed successfully"
else
    print_error "LibVMI installation failed"
    exit 1
fi

# Set up user permissions
print_status "Setting up user permissions..."
sudo usermod -aG libvirt $USER
sudo usermod -aG kvm $USER

# Create necessary directories
print_status "Creating project directories..."
cd $HOME
PROJECT_DIR="$HOME/vmi-monitor-research"

if [ ! -d "$PROJECT_DIR" ]; then
    mkdir -p "$PROJECT_DIR"/{dataset,models,results,logs}
fi

# Download and configure guest VMs (instructions)
print_status "Creating VM setup guide..."
cat > "$PROJECT_DIR/vm_setup_guide.txt" << 'EOF'
VM SETUP GUIDE
==============

1. Create Ubuntu Guest VM:
   virt-manager &
   - Create new VM
   - Name: ubuntu-target
   - Install Ubuntu 22.04
   - 2GB RAM, 2 CPUs, 20GB disk
   - Start VM

2. Enable KVM Introspection:
   - Edit VM XML configuration
   - Add introspection socket
   - Restart VM

3. Create LibVMI config:
   sudo nano /etc/libvmi.conf
   
   Add:
   ubuntu-target {
       ostype = "Linux";
       sysmap = "/boot/System.map-$(uname -r)";
   }

4. Test VMI access:
   vmi-process-list ubuntu-target

For detailed instructions, see: docs/VM_SETUP.md
EOF

print_status "Creating requirements.txt..."
cat > "$PROJECT_DIR/requirements.txt" << 'EOF'
numpy>=1.21.0
pandas>=1.3.0
scikit-learn>=1.0.0
matplotlib>=3.4.0
seaborn>=0.11.0
requests>=2.26.0
joblib>=1.0.0
tqdm>=4.62.0
jupyter>=1.0.0
EOF

# LaTeX for paper writing
print_status "Installing LaTeX..."
sudo apt install -y texlive-full texlive-latex-extra texlive-publishers

print_status "Installation complete!"
echo ""
echo "==================================="
echo "NEXT STEPS:"
echo "==================================="
echo "1. Log out and log back in (for group permissions)"
echo "2. Create guest VMs using virt-manager"
echo "3. Configure LibVMI (/etc/libvmi.conf)"
echo "4. Build the project: ./build.sh"
echo "5. Collect dataset: python3 dataset/collect.py"
echo "6. Start research!"
echo ""
print_warning "Remember: Handle malware samples in isolated environment!"

