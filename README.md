# **Axios Supply Chain IoC Scanner**

A high-performance, recursive CLI tool designed to detect Indicators of Compromise (IoC) associated with the malicious supply chain attack affecting axios versions **1.14.1** and **0.30.4**.

In late March 2026, these versions were identified as being hijacked to include a malicious dependency, plain-crypto-js, which functions as a cross-platform Remote Access Trojan (RAT). This scanner hunts for these versions in project manifests and checks the local filesystem for known malware artifacts.

## **✨ Features**

* **Recursive Workspace Scanning:** Provide a root directory (e.g., \~/projects), and the tool will audit every project found.  
* **Deep Dependency Inspection:** Scans package.json, package-lock.json, yarn.lock, pnpm-lock.yaml, and bun.lockb.  
* **Transitive Risk Detection:** Identifies malicious versions even if they are sub-dependencies of other packages.  
* **RAT Artifact Hunting:** Searches for OS-specific persistence files (Windows, macOS, Linux) used by the plain-crypto-js payload.  
* **Optimized Performance:** Automatically skips node\_modules folders to ensure rapid scanning across large development environments.

## **🚀 Usage**

### **Prerequisites**

* Python 3.6 or higher

### **Installation**

Clone this repository or simply download the axios\_ioc\_scanner.py script.

### **Running the Scan**

Provide the path you wish to scan as a command-line argument.

#### **🪟 Windows (Command Prompt or PowerShell)**

\# Scan current directory  
python axios\_ioc\_scanner.py .

\# Scan a specific folder  
python axios\_ioc\_scanner.py C:\\Users\\Name\\Documents\\Projects

\# Scan an entire disk recursively  
python axios\_ioc\_scanner.py D:\\

\# Scan entire user profile (Skip system artifacts)  
python axios\_ioc\_scanner.py %USERPROFILE% \--skip-system

#### **🍎 macOS (Terminal)**

\# Scan current directory  
python3 axios\_ioc\_scanner.py .

\# Scan a specific folder  
python3 axios\_ioc\_scanner.py \~/Documents/dev

\# Scan an entire disk recursively  
python axios\_ioc\_scanner.py /

\# Scan home directory (Skip system artifacts)  
python3 axios\_ioc\_scanner.py \~/ \--skip-system

#### **🐧 Linux (Bash)**

\# Scan current directory  
python3 axios\_ioc\_scanner.py .

\# Scan a specific folder  
python3 axios\_ioc\_scanner.py /home/user/projects

\# Scan an entire disk recursively  
python axios\_ioc\_scanner.py /

\# Scan home directory (Skip system artifacts)  
python3 axios\_ioc\_scanner.py \~/ \--skip-system

## **🔍 Indicators of Compromise (IoCs)**

The tool cross-references findings against the following confirmed markers:

| Category | Indicator |
| :---- | :---- |
| **NPM Versions** | axios@1.14.1, axios@0.30.4, plain-crypto-js@4.2.1 |
| **macOS Files** | /Library/Caches/com.apple.act.mond |
| **Windows Files** | %PROGRAMDATA%\\wt.exe, %TEMP%\\6202033.vbs, %TEMP%\\6202033.ps1 |
| **Linux Files** | /tmp/ld.py |
| **Generic** | $TMPDIR/6202033 |

## **⚠️ Remediation Protocol**

If a positive match is detected, follow these steps immediately:

1. **Network Isolation:** Disconnect the machine from the internet. The malware beacons to a C2 server approximately every 60 seconds.  
2. **Credential Rotation:** Assume all secrets accessible from this machine are compromised. Rotate:  
   * NPM, GitHub, and Cloud provider tokens.  
   * SSH private keys and GPG keys.  
   * Environment variables (.env) and database credentials.  
3. **System Rebuild:** Because the RAT is capable of downloading secondary, polymorphic payloads, a clean operating system reinstallation is the only guaranteed path to recovery.  
4. **CI/CD Audit:** If the malicious version was pulled during a build process, audit your pipeline secrets and runner environments.

## **⚖️ Disclaimer**

*This tool is provided for rapid incident response. It detects known static indicators of the Axios compromise. It is not a replacement for a comprehensive security audit or professional Endpoint Detection and Response (EDR) software.*