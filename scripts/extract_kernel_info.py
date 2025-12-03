#!/usr/bin/env python3
"""
Extract kernel information from running VM to create LibVMI config
Uses LibVMI's auto-detection when possible, falls back to manual extraction
"""

import subprocess
import sys
import re
import json
from pathlib import Path

def run_cmd(cmd, sudo=False):
    """Run shell command and return output"""
    if sudo:
        cmd = ["sudo"] + cmd if isinstance(cmd, list) else f"sudo {cmd}"
    
    try:
        result = subprocess.run(
            cmd if isinstance(cmd, list) else cmd.split(),
            capture_output=True,
            text=True,
            timeout=10
        )
        return result.stdout.strip(), result.returncode
    except Exception as e:
        return f"Error: {e}", 1

def get_vm_info(vm_name):
    """Get VM basic information"""
    print(f"[*] Getting info for VM: {vm_name}")
    
    # Check if VM is running
    out, code = run_cmd(["virsh", "domstate", vm_name])
    if code != 0 or "running" not in out.lower():
        print(f"[!] VM '{vm_name}' is not running")
        return None
    
    # Get VM UUID
    out, code = run_cmd(["virsh", "domuuid", vm_name])
    if code != 0:
        print("[!] Could not get VM UUID")
        return None
    
    uuid = out.strip()
    
    # Get OS type from XML
    out, code = run_cmd(["virsh", "dumpxml", vm_name])
    if code != 0:
        print("[!] Could not get VM XML")
        return None
    
    # Parse OS type
    os_type = "linux"  # default
    if "<os>" in out:
        if "linux" in out.lower():
            os_type = "linux"
        elif "windows" in out.lower():
            os_type = "windows"
    
    return {
        "name": vm_name,
        "uuid": uuid,
        "ostype": os_type,
        "state": "running"
    }

def try_libvmi_auto_detect(vm_name):
    """Try to use LibVMI's auto-detection"""
    print("[*] Attempting LibVMI auto-detection...")
    
    # Try using vmi-win-guid (it can auto-detect some OSes)
    test_cmd = f"sudo timeout 5 vmi-process-list {vm_name}"
    out, code = run_cmd(test_cmd, sudo=False)
    
    if code == 0 and "Failed" not in out:
        print("[+] LibVMI auto-detection might work!")
        return True
    
    print("[-] Auto-detection failed, will need manual config")
    return False

def create_basic_config(vm_name, vm_info):
    """Create a basic LibVMI configuration file"""
    print("[*] Creating basic LibVMI configuration...")
    
    config = f"""{vm_name} {{
    ostype = "{vm_info['ostype']}";
    sysmap = "/boot/System.map";
    
    # Linux kernel offsets (common defaults)
    linux_name = 0x618;
    linux_tasks = 0x520;
    linux_mm = 0x548;
    linux_pid = 0x5e0;
    linux_pgd = 0x50;
}}
"""
    
    config_path = "/etc/libvmi.conf"
    
    # Write config
    try:
        # Write to temp file first
        temp_path = "/tmp/libvmi.conf.tmp"
        with open(temp_path, 'w') as f:
            f.write(config)
        
        # Move to /etc with sudo
        cmd = f"sudo mv {temp_path} {config_path}"
        out, code = run_cmd(cmd)
        
        if code == 0:
            print(f"[+] Created {config_path}")
            
            # Set permissions
            run_cmd(f"sudo chmod 644 {config_path}")
            
            return True
        else:
            print(f"[!] Failed to create config: {out}")
            return False
            
    except Exception as e:
        print(f"[!] Error creating config: {e}")
        return False

def test_vmi_connection(vm_name):
    """Test if VMI can now connect"""
    print(f"[*] Testing VMI connection to {vm_name}...")
    
    # Try our vmi_monitor tool
    test_cmd = f"sudo timeout 10 ./build/vmi_monitor {vm_name} --all"
    out, code = run_cmd(test_cmd)
    
    if code == 0 and "VMI_ERROR" not in out:
        print("[+] VMI connection successful!")
        print(out[:500])
        return True
    else:
        print("[-] VMI connection failed:")
        print(out[:500])
        return False

def get_kernel_offsets_from_vm(vm_ip):
    """Try to get kernel offsets from VM via network"""
    print(f"[*] Attempting to get kernel info from VM at {vm_ip}...")
    
    # This would require SSH access which we don't have
    # Will need to use a different method
    return None

def main():
    if len(sys.argv) < 2:
        print("Usage: extract_kernel_info.py <vm_name>")
        sys.exit(1)
    
    vm_name = sys.argv[1]
    
    print("=" * 60)
    print("LibVMI Configuration Helper")
    print("=" * 60)
    
    # Step 1: Get VM info
    vm_info = get_vm_info(vm_name)
    if not vm_info:
        print("[!] Failed to get VM information")
        sys.exit(1)
    
    print(f"[+] VM Name: {vm_info['name']}")
    print(f"[+] VM UUID: {vm_info['uuid']}")
    print(f"[+] OS Type: {vm_info['ostype']}")
    
    # Step 2: Check if config already exists
    if Path("/etc/libvmi.conf").exists():
        print("[!] /etc/libvmi.conf already exists")
        response = input("Overwrite? (y/n): ")
        if response.lower() != 'y':
            print("Exiting...")
            sys.exit(0)
    
    # Step 3: Try auto-detection
    if try_libvmi_auto_detect(vm_name):
        print("[+] Auto-detection may work, but creating config anyway...")
    
    # Step 4: Create basic config
    if not create_basic_config(vm_name, vm_info):
        print("[!] Failed to create configuration")
        sys.exit(1)
    
    # Step 5: Test connection
    print("\n" + "=" * 60)
    if test_vmi_connection(vm_name):
        print("[+] SUCCESS! LibVMI is now configured and working!")
    else:
        print("[-] Configuration created but connection still failing")
        print("\nTroubleshooting steps:")
        print("1. The VM guest may need kernel debug symbols")
        print("2. Try: sudo apt-get install linux-image-$(uname -r)-dbg (in guest)")
        print("3. The offsets in config may need adjustment")
        print("4. Check: export VMI_DEBUG=1 && sudo ./build/vmi_monitor")
    
    print("=" * 60)

if __name__ == "__main__":
    main()
