### Scanner to find IoCs related to Axios Supply Chain Compromise on March 30 2026
### https://www.stepsecurity.io/blog/axios-compromised-on-npm-malicious-versions-drop-remote-access-trojan
### Author: Elias Ibrahim
### Date: March 31 2026

import os
import argparse
import platform
import sys

# Known malicious indicators
IOC_VERSIONS = ["1.14.1", "0.30.4"]
IOC_DEPS = ["plain-crypto-js"]

def scan_file(file_path):
    """Checks a specific manifest or lockfile for IoCs."""
    found = 0
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            # Check for the hijacked axios versions
            for ver in IOC_VERSIONS:
                if f"axios" in content and ver in content:
                    print(f"[!] DANGER: Malicious axios@{ver} found in: {file_path}")
                    found += 1
            # Check for the malicious dependency 'plain-crypto-js'
            for dep in IOC_DEPS:
                if dep in content:
                    print(f"[!] DANGER: Malicious dependency '{dep}' found in: {file_path}")
                    found += 1
    except Exception:
        pass # Skip files that can't be read
    return found

def run_scanner(search_path):
    if not os.path.exists(search_path):
        print(f"[-] Error: Path '{search_path}' does not exist.")
        sys.exit(1)

    print(f"[*] Scanning directory: {os.path.abspath(search_path)}")
    total_incidents = 0

    for root, dirs, files in os.walk(search_path):
        # Prune node_modules to avoid scanning millions of files; 
        # we only care about the manifests/lockfiles that define them.
        if 'node_modules' in dirs:
            dirs.remove('node_modules')
        
        target_files = ["package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb"]
        for file in files:
            if file in target_files:
                total_incidents += scan_file(os.path.join(root, file))

    return total_incidents

def check_system_artifacts():
    """Checks OS-specific locations for RAT artifacts."""
    print("[*] Checking system for known RAT artifacts...")
    artifacts = {
        "Darwin": ["/Library/Caches/com.apple.act.mond"],
        "Windows": [
            os.path.join(os.environ.get("PROGRAMDATA", "C:\\ProgramData"), "wt.exe"),
            os.path.join(os.environ.get("TEMP", ""), "6202033.vbs"),
            os.path.join(os.environ.get("TEMP", ""), "6202033.ps1")
        ],
        "Linux": ["/tmp/ld.py"]
    }
    
    current_os = platform.system()
    targets = artifacts.get(current_os, [])
    found_artifact = False
    
    for path in targets:
        if os.path.exists(path):
            print(f"[!!] SYSTEM COMPROMISED: Found RAT artifact at {path}")
            found_artifact = True
    
    if not found_artifact:
        print("[+] No known system-level artifacts found.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Scan repositories for Axios Supply Chain IoCs.")
    parser.add_argument("path", help="The root directory to scan (e.g., ~/projects)")
    parser.add_argument("--skip-system", action="store_true", help="Skip checking system-level malware artifacts")
    
    args = parser.parse_args()

    print("="*50)
    print("AXIOS SUPPLY CHAIN ATTACK SCANNER (v1.14.1 / 0.30.4)")
    print("="*50)

    if not args.skip_system:
        check_system_artifacts()
        print("-" * 50)

    incidents = run_scanner(args.path)

    print("-" * 50)
    if incidents == 0:
        print("[+] Scan complete. No IoCs detected in the provided path.")
    else:
        print(f"[!] TOTAL INCIDENTS FOUND: {incidents}")
        print("[!] IMMEDIATE ACTION: Isolate the machine and rotate all secrets/keys.")