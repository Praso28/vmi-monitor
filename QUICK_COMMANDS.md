# VMI Monitor - Quick Command Reference

## 🚀 Daily Usage Commands

### Python Environment
```bash
# Activate
source venv/bin/activate

# Deactivate
deactivate
```

### VM Management
```bash
# List all VMs
virsh list --all

# Start VM
sudo virsh start ubuntu-vmi-demo

# Stop VM
sudo virsh shutdown ubuntu-vmi-demo

# Force stop
sudo virsh destroy ubuntu-vmi-demo

# VM info
virsh dominfo ubuntu-vmi-demo

# Create snapshot
virsh snapshot-create-as ubuntu-vmi-demo snapshot-name

# Restore snapshot
virsh snapshot-revert ubuntu-vmi-demo snapshot-name

# List snapshots
virsh snapshot-list ubuntu-vmi-demo
```

### VMI Monitor Commands
```bash
# Basic scan (requires VM to be running)
sudo ./build/vmi_monitor ubuntu-vmi-demo --all

# Continuous monitoring
sudo ./build/vmi_monitor ubuntu-vmi-demo --monitor --all

# Verbose output
sudo ./build/vmi_monitor ubuntu-vmi-demo --all --verbose

# JSON output
sudo ./build/vmi_monitor ubuntu-vmi-demo --all --json --output results.json

# Specific detection types
sudo ./build/vmi_monitor ubuntu-vmi-demo --rootkit
sudo ./build/vmi_monitor ubuntu-vmi-demo --hollowing
sudo ./build/vmi_monitor ubuntu-vmi-demo --syscalls

# Use custom config
sudo ./build/vmi_monitor ubuntu-vmi-demo --config custom.conf --all

# Generate default config
./build/vmi_monitor --generate-config default.conf
```

### Building & Testing
```bash
# Rebuild everything
cd build && make clean && cmake .. && make -j$(nproc)

# Rebuild only
cd build && make -j$(nproc)

# Run verification
./verify_setup.sh

# Run test suite
cd tests && ./test_runner.sh
```

### Malware Simulators (Safe Testing)
```bash
# Run inside VM or isolated environment
cd tests/

# Basic simulator
./malware_simulator hollowing
./malware_simulator rootkit
./malware_simulator injection
./malware_simulator patching
./malware_simulator syscalls

# Advanced simulator
./advanced_malware_simulator
```

### ML Pipeline
```bash
source venv/bin/activate

# Generate synthetic data
cd dataset/
python generate_synthetic_data.py --samples 1000 --output synthetic_data.csv

# Collect real samples (careful with API keys!)
python collect.py --source malwarebazaar --samples 100

# Extract features
python collect.py --extract-features --input data/ --output features.csv

# Train models
cd ../ml/
python train.py
python train.py --model rf  # Random Forest only
python train.py --model all --evaluate --save-models
```

### Paper/LaTeX
```bash
cd paper/

# Compile paper
pdflatex ieee_paper.tex
bibtex ieee_paper
pdflatex ieee_paper.tex
pdflatex ieee_paper.tex

# Quick compile
pdflatex ieee_paper.tex

# View PDF
xdg-open ieee_paper.pdf
```

### Presentation
```bash
cd latex/

# Compile presentation
pdflatex main.tex
pdflatex main.tex

# View
xdg-open main.pdf
```

## 🔧 Development Commands

### Git Workflow
```bash
# Check status
git status

# Create feature branch
git checkout -b feature/new-detection

# Commit changes
git add .
git commit -m "Add new detection algorithm"

# Push to remote
git push origin feature/new-detection

# Switch branches
git checkout latex
git checkout main
```

### Debugging
```bash
# Run with GDB
sudo gdb ./build/vmi_monitor
> run ubuntu-vmi-demo --all

# Valgrind memory check
sudo valgrind --leak-check=full ./build/vmi_monitor ubuntu-vmi-demo --all

# Check library dependencies
ldd ./build/vmi_monitor

# Verbose LibVMI
export LIBVMI_DEBUG=1
sudo ./build/vmi_monitor ubuntu-vmi-demo --all
```

### System Checks
```bash
# Check LibVMI
ldconfig -p | grep libvmi
vmi-win-guid --help

# Check virtualization support
egrep -c '(vmx|svm)' /proc/cpuinfo
kvm-ok

# Check libvirt
systemctl status libvirtd
virsh version

# Check groups
groups
id

# Add to groups (requires logout/login)
sudo usermod -aG libvirt,kvm $USER
newgrp libvirt
```

## 📊 Data Collection Workflow

### Safe Malware Testing Procedure
```bash
# 1. Create clean snapshot
sudo virsh start ubuntu-vmi-demo
virsh snapshot-create-as ubuntu-vmi-demo clean-state

# 2. Run baseline scan
sudo ./build/vmi_monitor ubuntu-vmi-demo --all --json --output baseline.json

# 3. (Inside VM) Run malware simulator
# SSH into VM first
./malware_simulator hollowing

# 4. Scan during infection
sudo ./build/vmi_monitor ubuntu-vmi-demo --all --json --output infected.json

# 5. Restore clean state
virsh snapshot-revert ubuntu-vmi-demo clean-state

# 6. Compare results
diff baseline.json infected.json
```

### Feature Collection Loop
```bash
#!/bin/bash
source venv/bin/activate

for i in {1..100}; do
    echo "Collecting sample $i..."
    
    # Restore clean state
    virsh snapshot-revert ubuntu-vmi-demo clean-state
    
    # Run random simulator
    TYPES=("hollowing" "rootkit" "injection" "patching")
    TYPE=${TYPES[$RANDOM % ${#TYPES[@]}]}
    
    # Trigger in VM and scan
    sudo ./build/vmi_monitor ubuntu-vmi-demo --all --json --output "data/sample_${i}.json"
    
    sleep 5
done
```

## 🎯 Research Tasks

### Baseline Experiments
```bash
# 1. Collect benign samples
sudo virsh start ubuntu-vmi-demo
# Let VM run normally
sudo ./build/vmi_monitor ubuntu-vmi-demo --all --json --output benign_1.json
# Repeat 100 times

# 2. Collect malicious samples
# Run each simulator type 25 times
# Collect VMI data each time

# 3. Extract features
source venv/bin/activate
cd dataset/
python collect.py --extract-features --input ../data/ --output features.csv

# 4. Train models
cd ../ml/
python train.py --model all --evaluate --save-models

# 5. Analyze results
python analyze_results.py
```

### Performance Benchmarking
```bash
# Time scanning
time sudo ./build/vmi_monitor ubuntu-vmi-demo --all

# Resource usage
sudo perf stat ./build/vmi_monitor ubuntu-vmi-demo --all

# VM overhead
# Run benchmark in VM before and during monitoring
```

## 📝 Writing Workflow

### Daily Research Log
```bash
# Create log entry
echo "## $(date '+%Y-%m-%d')" >> research_log.md
echo "- Completed: ..." >> research_log.md
echo "- Found: ..." >> research_log.md
echo "- Next: ..." >> research_log.md
```

### Paper Updates
```bash
cd paper/

# Edit sections
nano sections/introduction.tex
nano sections/methodology.tex
nano sections/evaluation.tex

# Compile and review
pdflatex ieee_paper.tex && bibtex ieee_paper && pdflatex ieee_paper.tex && pdflatex ieee_paper.tex
xdg-open ieee_paper.pdf
```

## 🆘 Common Issues

### "Cannot connect to VM"
```bash
# Check if VM is running
virsh list --all

# Start it
sudo virsh start ubuntu-vmi-demo

# Check LibVMI config
ls -la /etc/libvmi.conf
```

### "Permission denied"
```bash
# Run as root
sudo ./build/vmi_monitor ubuntu-vmi-demo --all

# Or fix permissions
sudo usermod -aG libvirt,kvm $USER
# Logout and login
```

### "Module not found" (Python)
```bash
# Activate venv
source venv/bin/activate

# Reinstall packages
pip install --upgrade numpy pandas scikit-learn
```

### "VM not responding"
```bash
# Force stop
sudo virsh destroy ubuntu-vmi-demo

# Restore snapshot
virsh snapshot-revert ubuntu-vmi-demo clean-state

# Start fresh
sudo virsh start ubuntu-vmi-demo
```

---

## 💡 Pro Tips

1. **Always snapshot before malware testing**
2. **Use `--verbose` when debugging**
3. **Keep research log updated daily**
4. **Activate venv before Python work**
5. **Commit code frequently**
6. **Document experiments immediately**
7. **Back up data regularly**
8. **Test on clean VM snapshots**
9. **Monitor VM resources**
10. **Read paper daily to stay focused**

---

**Quick verification:** `./verify_setup.sh`
**Full guide:** See `SETUP_COMPLETE.md`
**Project docs:** See `README.md` and `QUICK_START.md`
