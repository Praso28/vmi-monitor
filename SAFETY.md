# ⚠️ MALWARE SAFETY GUIDELINES ⚠️

## 🛡️ Safety Architecture

This project is designed with **multiple layers of isolation** to handle malware safely:

### Layer 1: VM Isolation
- Malware runs **INSIDE virtual machines** (ubuntu-vmi-demo)
- VMs are isolated from the host system via KVM hypervisor
- No direct access to host files, network, or hardware

### Layer 2: Hypervisor-Level Monitoring
- VMI Monitor runs **OUTSIDE the VM** on the host
- Uses LibVMI to inspect VM memory from hypervisor level
- Malware cannot detect or evade the monitoring

### Layer 3: Snapshot Protection
- Take VM snapshots before any malware testing
- Instant restoration to clean state
- No persistent infection possible

## ✅ Current Safety Status

### Test Simulators (Safe)
The current malware simulators are **educational tools only**:
- `tests/malware_simulator` - Simulates malware behaviors
- `tests/advanced_malware_simulator` - Advanced behavior simulation
- **They do NOT contain real malware**
- Safe to run for testing detection algorithms

### Real Malware (Future Work - Use Caution!)
When working with actual malware samples:

#### Before Download:
```bash
# 1. Create isolated VM network (no internet)
virsh net-destroy default

# 2. Create dedicated malware VM (not your main VM)
# Use separate disk images for malware testing

# 3. Take snapshot before any infection
virsh snapshot-create-as malware-test-vm clean-baseline
```

#### During Testing:
```bash
# 1. Verify VM network is isolated
virsh domiflist malware-test-vm

# 2. NO shared folders or clipboard
# 3. Monitor from host only
sudo ./build/vmi_monitor malware-test-vm --all --json --output results.json

# 4. Never connect to malware VM via GUI
# Use serial console if needed: virsh console malware-test-vm
```

#### After Testing:
```bash
# 1. Immediately restore snapshot
virsh snapshot-revert malware-test-vm clean-baseline

# 2. Verify restoration
virsh snapshot-current malware-test-vm

# 3. Store results safely on host
# 4. Keep VM powered off when not testing
virsh destroy malware-test-vm
```

## 🚨 NEVER DO THIS:

❌ **DO NOT** run real malware on your main VM (ubuntu-vmi-demo)
❌ **DO NOT** run real malware on host system
❌ **DO NOT** give VMs internet access during malware testing
❌ **DO NOT** mount host folders inside infected VMs
❌ **DO NOT** copy files from infected VM to host (except via VMI)
❌ **DO NOT** disable antivirus on host system
❌ **DO NOT** run unknown executables outside VM
❌ **DO NOT** share malware samples without encryption

## ✅ ALWAYS DO THIS:

✅ **ALWAYS** test in isolated VMs
✅ **ALWAYS** take snapshots before infection
✅ **ALWAYS** monitor from hypervisor level (VMI)
✅ **ALWAYS** verify VM network is isolated
✅ **ALWAYS** restore to clean snapshot after testing
✅ **ALWAYS** keep host system updated
✅ **ALWAYS** use encrypted storage for malware samples
✅ **ALWAYS** document your safety procedures

## 📋 Safe Testing Checklist

Before any malware testing session:

```
□ VM snapshot created? (virsh snapshot-create-as ...)
□ VM network isolated? (virsh net-list)
□ No shared folders? (virsh domfslist VM_NAME shows empty)
□ Monitoring ready? (./build/vmi_monitor --help works)
□ Backup of important data?
□ Host antivirus active?
□ Emergency restore plan ready?
□ Documentation of what you're testing?
```

## 🔧 Emergency Procedures

### If VM Becomes Unresponsive:
```bash
# Force stop VM
sudo virsh destroy ubuntu-vmi-demo

# Restore snapshot
virsh snapshot-revert ubuntu-vmi-demo clean-state

# Restart
sudo virsh start ubuntu-vmi-demo
```

### If You Suspect Host Compromise:
```bash
# 1. Disconnect network immediately
sudo systemctl stop NetworkManager

# 2. Stop all VMs
virsh list --all | grep running | awk '{print $2}' | xargs -I {} virsh destroy {}

# 3. Run host antivirus scan
sudo clamscan -r /home/

# 4. Check running processes
ps aux | grep -v "\[" | less

# 5. Check network connections
sudo netstat -tupn

# 6. Consider full system restore from backup
```

### If Malware Escapes VM (Very Unlikely):
```bash
# This is extremely rare with KVM, but if you suspect it:

# 1. Immediately disconnect network
sudo ip link set <interface> down

# 2. Stop libvirt
sudo systemctl stop libvirtd

# 3. Kill suspicious processes
sudo pkill -9 <process>

# 4. Boot from live USB and scan system
# 5. Restore system from backup if needed
```

## 📊 Dataset Safety

### When Collecting Real Malware:
```python
# Use encrypted archives
import pyzipper

# Store with password
with pyzipper.AESZipFile('malware_samples.zip', 'w', encryption=pyzipper.WZ_AES) as zf:
    zf.setpassword(b'infected')
    zf.write('sample.exe')

# Standard password for malware archives: "infected"
```

### Storage Guidelines:
- Store malware in encrypted ZIP files
- Password: "infected" (industry standard)
- Keep in dedicated directory: `~/malware_samples/` (not in project)
- Never upload to public repositories
- Use secure deletion when removing: `shred -u file`

## 🎓 Educational Use

This project is for **research and education** purposes:
- Understanding malware detection techniques
- Developing VMI-based security tools
- Publishing academic research
- **NOT for creating or distributing malware**

## 📚 Additional Resources

- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)
- [SANS Malware Analysis](https://www.sans.org/blog/malware-analysis-tools/)
- [Cuckoo Sandbox Documentation](https://cuckoo.sh/)
- [LibVMI Documentation](https://libvmi.com/)

## ⚖️ Legal Notice

- Only analyze malware you have legal permission to study
- Follow your institution's security policies
- Respect responsible disclosure practices
- Do not use for illegal purposes
- Comply with computer security laws in your jurisdiction

## 🆘 Support

If you're unsure about safety procedures:
1. Consult with your advisor/supervisor
2. Review institutional security policies
3. Start with simulators only (current setup)
4. Graduate to real samples only when confident

---

**Remember: This laptop is dedicated to this project, but safety is still paramount!**

**When in doubt, use snapshots and ask for help.**

🛡️ **Stay Safe, Research Responsibly!** 🛡️
