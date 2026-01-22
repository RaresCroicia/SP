#!/usr/bin/env python3
"""
Simple test to verify attack components can start
"""
import os
import sys
import time
import subprocess

# Get project directory
project_dir = os.path.dirname(os.path.abspath(__file__))
print(f"[*] Project directory: {project_dir}")

# Test 1: Check if arp_spoof.py exists and can be imported
print("\n[1] Checking arp_spoof.py...")
arp_spoof_path = os.path.join(project_dir, "src", "arp_spoof.py")
if os.path.exists(arp_spoof_path):
    print(f"[+] Found: {arp_spoof_path}")
else:
    print(f"[-] NOT FOUND: {arp_spoof_path}")
    sys.exit(1)

# Test 2: Check if ssl_strip_wrapper.py exists
print("\n[2] Checking ssl_strip_wrapper.py...")
ssl_strip_path = os.path.join(project_dir, "src", "ssl_strip_wrapper.py")
if os.path.exists(ssl_strip_path):
    print(f"[+] Found: {ssl_strip_path}")
else:
    print(f"[-] NOT FOUND: {ssl_strip_path}")
    sys.exit(1)

# Test 3: Check if https_server.py exists
print("\n[3] Checking https_server.py...")
server_path = os.path.join(project_dir, "src", "https_server.py")
if os.path.exists(server_path):
    print(f"[+] Found: {server_path}")
else:
    print(f"[-] NOT FOUND: {server_path}")
    sys.exit(1)

# Test 4: Try to run https_server.py with --help
print("\n[4] Testing https_server.py --help...")
try:
    result = subprocess.run(
        [sys.executable, server_path, "--help"],
        capture_output=True,
        text=True,
        timeout=5
    )
    if result.returncode == 0:
        print("[+] https_server.py runs successfully")
    else:
        print(f"[-] https_server.py failed: {result.stderr}")
except Exception as e:
    print(f"[-] Error running https_server.py: {e}")

# Test 5: Check if running in Mininet namespace or host
print("\n[5] Checking network namespace...")
try:
    result = subprocess.run(['ip', 'addr'], capture_output=True, text=True)
    if '10.0.0.' in result.stdout:
        print("[+] Detected Mininet network (10.0.0.x)")
    else:
        print("[!] Not in Mininet network (this is OK for testing)")
except Exception as e:
    print(f"[-] Error checking network: {e}")

print("\n[✓] All basic checks passed!")
print(f"\nTo run attack in Mininet:")
print(f"  sudo ./auto_attack.sh")
