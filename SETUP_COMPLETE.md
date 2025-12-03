# VMI Monitor - Setup Complete ✅

**Date:** November 2, 2025  
**System:** Ubuntu 24.04 (Linux F.R.I.D.A.Y 6.14.0-33-generic)  
**Status:** Fully Initialized & Ready for Research

---

## ✅ Setup Summary

### 1. **Development Environment** ✓
- ✅ Ubuntu 24.04 with KVM/QEMU support
- ✅ LibVMI 0.15.0 installed and verified
- ✅ CMake, GCC, Make, Git all configured
- ✅ User added to `libvirt` and `kvm` groups

### 2. **Python ML Pipeline** ✓
- ✅ Python 3.12.3 installed
- ✅ Virtual environment created: `venv/`
- ✅ ML packages installed:
  - numpy 2.3.4
  - pandas 2.3.3
  - scikit-learn 1.7.2
  - matplotlib 3.10.7
  - seaborn 0.13.2
  - scipy 1.16.3
  - requests, tqdm, joblib

### 3. **C Project Built** ✓
- ✅ VMI Monitor compiled: `build/vmi_monitor` (56KB)
- ✅ Malware simulator: `tests/malware_simulator` (17KB)
- ✅ Advanced simulator: `tests/advanced_malware_simulator` (22KB)
- ✅ All binaries linked with LibVMI successfully

### 4. **VM Infrastructure** ✓
- ✅ Libvirt daemon running
- ✅ VM detected: `ubuntu-vmi-demo` (currently shut off)
- ✅ Ready for introspection testing

---

## 🚀 Quick Start Commands

### Activate Python Environment
```bash
cd /home/pranay/Desktop/OS/Paperwork/vmi-monitor
source venv/bin/activate
```

### Run VMI Monitor
```bash
# Start the target VM first
sudo virsh start ubuntu-vmi-demo

# Run basic scan
sudo ./build/vmi_monitor ubuntu-vmi-demo --all

# Continuous monitoring
sudo ./build/vmi_monitor ubuntu-vmi-demo --monitor --all --verbose

# Specific detection
sudo ./build/vmi_monitor ubuntu-vmi-demo --rootkit
sudo ./build/vmi_monitor ubuntu-vmi-demo --hollowing
```

### Test Malware Detection (Inside Target VM)
```bash
# SSH into the VM and run simulators
./malware_simulator hollowing
./malware_simulator rootkit
./advanced_malware_simulator
```

### Run ML Training
```bash
source venv/bin/activate
cd ml/
python train.py
```

### Collect Dataset
```bash
source venv/bin/activate
cd dataset/
python collect.py --source malwarebazaar --samples 100
```

---

## 🔬 Research Workflow

### Phase 1: Data Collection
1. Start target VM: `sudo virsh start ubuntu-vmi-demo`
2. Run malware simulators inside VM
3. Collect VMI data: `sudo ./build/vmi_monitor ubuntu-vmi-demo --all --json --output data.json`

### Phase 2: Feature Extraction
```bash
cd dataset/
python collect.py --extract-features
```

### Phase 3: Model Training
```bash
cd ml/
python train.py --model all --evaluate
```

### Phase 4: Paper Writing
```bash
cd paper/
pdflatex ieee_paper.tex
bibtex ieee_paper
pdflatex ieee_paper.tex
```

---

## 🛡️ Safety Measures for Malware Handling

### Built-in Safety Features:
1. **VM Isolation**: Malware runs inside isolated VMs, not on host
2. **Hypervisor-level monitoring**: Detection happens from outside VM
3. **Test simulators only**: Current simulators just mimic behaviors (not real malware)
4. **No network access**: VMs can be configured with no internet access
5. **Snapshots**: Take VM snapshots before any malware testing

### When Working with Real Malware (Future):
```bash
# 1. Use isolated VM with no network
virsh net-destroy default

# 2. Take snapshot before infection
virsh snapshot-create-as ubuntu-vmi-demo clean-state

# 3. Run detection
sudo ./build/vmi_monitor ubuntu-vmi-demo --all

# 4. Restore clean state
virsh snapshot-revert ubuntu-vmi-demo clean-state
```

### Additional Security:
- Keep VM network-isolated: Edit libvirt network config
- Use separate disk images for malware testing
- Never mount shared folders when testing malware
- Keep host system fully updated
- Use AppArmor/SELinux for additional isolation

---

## 📂 Project Structure

```
vmi-monitor/
├── build/
│   └── vmi_monitor              # Main binary (VMI detector)
├── src/                         # C source code
│   ├── vmi_monitor.c           # Main entry point
│   ├── process_monitor.c       # Process enumeration
│   ├── syscall_monitor.c       # Syscall integrity
│   ├── rootkit_detector.c      # Rootkit detection
│   └── process_hollowing_detector.c
├── tests/
│   ├── malware_simulator       # Basic test simulator
│   └── advanced_malware_simulator
├── ml/
│   └── train.py                # ML training pipeline
├── dataset/
│   ├── collect.py              # Dataset collection
│   └── generate_synthetic_data.py
├── paper/
│   └── ieee_paper.tex          # Research paper
├── venv/                       # Python virtual environment
└── vm_images/                  # VM configurations
```

---

## 🐛 Troubleshooting

### VMI Monitor doesn't start
```bash
# Check if VM is running
virsh list --all

# Start VM if needed
sudo virsh start ubuntu-vmi-demo

# Verify LibVMI
ldconfig -p | grep libvmi
```

### Permission denied errors
```bash
# Add user to groups
sudo usermod -aG libvirt,kvm $USER

# Logout and login, or use:
newgrp libvirt
```

### Python package issues
```bash
source venv/bin/activate
pip install --upgrade pip
pip install -r requirements.txt  # if you create one
```

### LibVMI connection errors
```bash
# Check VM configuration
virsh dumpxml ubuntu-vmi-demo

# Ensure VM is using KVM
virsh dominfo ubuntu-vmi-demo | grep Hypervisor
```

---

## 📊 Next Steps for Research

### Immediate (This Week):
1. ✅ **Setup complete** - Done!
2. 📝 **Run baseline tests**: Test current detection on simulators
3. 📊 **Generate synthetic data**: Use `dataset/generate_synthetic_data.py`
4. 📖 **Start paper introduction**: Edit `paper/sections/introduction.tex`

### Short-term (Next 2 Weeks):
1. 🔬 **Improve detection algorithms**: Enhance feature extraction
2. 📦 **Collect real samples**: Use MalwareBazaar API
3. 🤖 **Train initial models**: Random Forest, SVM baselines
4. 📝 **Write methodology section**: Document approach

### Medium-term (Next Month):
1. 🧪 **Comprehensive evaluation**: Test on diverse malware set
2. 📊 **Performance analysis**: Measure precision/recall/F1
3. 📈 **Compare with baselines**: ClamAV, YARA, etc.
4. 📄 **Complete paper draft**: All sections written

### Publication Ready (2-3 Months):
1. 📐 **Rigorous experiments**: Statistical significance tests
2. 🔍 **Peer review internally**: Get feedback from advisors
3. 📝 **Polish paper**: Professional writing
4. 🚀 **Submit to conference**: IEEE S&P, CCS, USENIX, etc.

---

## 🎯 Research Contribution Goals

### Novel Aspects:
1. **ML-based process hollowing detection** using VMI observations
2. **Comprehensive evaluation** of VMI effectiveness vs traditional AV
3. **Open-source framework** for reproducible research
4. **Performance analysis** of hypervisor-level monitoring

### Expected Metrics:
- Detection accuracy: Target >95% with <1% false positives
- Performance overhead: Target <5% VM slowdown
- Dataset size: 1000+ labeled samples (malware + benign)
- Models: RF, SVM, Neural Network, Gradient Boosting

---

## 📚 Resources & Documentation

- **LibVMI Docs**: https://libvmi.com/docs/
- **KVM/QEMU Guide**: https://www.linux-kvm.org/
- **MalwareBazaar**: https://bazaar.abuse.ch/
- **IEEE Paper Template**: Already in `paper/ieee_paper.tex`
- **Project Docs**: See `README.md`, `QUICK_START.md`, `PROJECT_RESTRUCTURE.md`

---

## ✨ Ready to Start!

Your research environment is fully initialized and ready for:
- ✅ VMI-based malware detection experiments
- ✅ Machine learning model development
- ✅ Dataset collection and feature extraction
- ✅ Safe malware simulation and testing
- ✅ Research paper writing

**All systems are GO! 🚀**

---

## 📧 Support

For issues or questions:
1. Check documentation in project root
2. Review LibVMI documentation
3. Test with simulators before real malware
4. Always work in VM isolation for safety

**Happy researching! 🔬**
