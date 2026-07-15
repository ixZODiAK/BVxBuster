# bvxbuster - Advanced Bug Bounty & CTF Fuzzing Tool

<div align="center">

![bvxbuster](https://img.shields.io/badge/bvxbuster-v3.5-blue)
![Python](https://img.shields.io/badge/Python-3.8+-green)
![License](https://img.shields.io/badge/License-MIT-yellow)
![Bug Bounty](https://img.shields.io/badge/Bug%20Bounty-Ready-red)
![OWASP](https://img.shields.io/badge/OWASP-Top%2010-orange)

</div>

## 🚀 Overview

**bvxbuster** is an all-in-one web fuzzing tool designed for **Bug Bounty** and **CTF** competitions. It combines subdomain, directory, and parameter fuzzing with advanced **OWASP Top 10** vulnerability detection.

### ✨ Key Features

- 🔍 **Subdomain/VHost Fuzzing** - Discover hidden subdomains and virtual hosts
- 📁 **Directory Fuzzing** - Find hidden directories and files with extension support
- 🔑 **Parameter Fuzzing** - Discover URL parameters with smart detection
- 🛡️ **OWASP Top 10 Detection** - Automatic vulnerability scanning (SQLi, XSS, LFI, RCE, SSRF, etc.)
- 🎯 **12+ Vulnerability Types** - Comprehensive security checks
- 🚀 **High Performance** - Multi-threaded with parallel scanning
- 🧹 **Deduplication** - No duplicate results in reports
- 📊 **Clean Organized Reports** - Detailed output with severity sorting
- 🔗 **Auto-Chaining** - Automatically scans discovered subdomains

## 📋 Vulnerability Detection

| Vulnerability | Severity | Patterns |
|--------------|----------|----------|
| SQL Injection | Critical | 20+ patterns |
| XSS | High | 15+ patterns |
| LFI/RFI | High | 17+ patterns |
| RCE | Critical | 11+ patterns |
| Command Injection | Critical | 15+ patterns |
| SSRF | High | 12+ patterns |
| NoSQL Injection | High | 8+ patterns |
| Sensitive Data Exposure | Critical | 14+ patterns |
| XXE | High | 6+ patterns |
| Open Redirect | Medium | 7+ patterns |
| Directory Traversal | Medium | 8+ patterns |
| Insecure Cookies | Low | Auto-detected |
| CORS Misconfiguration | Medium | Auto-detected |
| Missing Security Headers | Low | 7+ headers |

## 📸 Screenshots

<img width="1900" height="306" alt="Image" src="https://github.com/user-attachments/assets/00d661a2-0317-4000-a55a-fad7b0871286" />

<img width="940" height="195" alt="Image" src="https://github.com/user-attachments/assets/2f5b6278-cca6-43c3-affe-7b1a4a7d4e81" />

<img width="1003" height="137" alt="Image" src="https://github.com/user-attachments/assets/de06962d-fc6f-4d05-811c-62224d8e767d" />

<img width="903" height="78" alt="Image" src="https://github.com/user-attachments/assets/f8948a91-c3b6-433f-bf1b-b72d00578fab" />

<img width="1908" height="591" alt="Image" src="https://github.com/user-attachments/assets/6faf2274-158f-4419-bda3-5b4e1bdff03d" />

<img width="918" height="376" alt="Image" src="https://github.com/user-attachments/assets/012f18c8-c999-4f22-bfee-a9c80927db81" />

<img width="522" height="146" alt="Image" src="https://github.com/user-attachments/assets/b1c190bd-3ff9-4aaf-99aa-43ab87f2f70e" />

<img width="1594" height="615" alt="Image" src="https://github.com/user-attachments/assets/da2ecf73-b03a-47de-b54b-8e71b341a3e5" />

<img width="1252" height="616" alt="Image" src="https://github.com/user-attachments/assets/bf09db1b-e395-40bc-8cf5-93faab8c9090" />

<img width="1661" height="881" alt="Image" src="https://github.com/user-attachments/assets/fd62b8ff-426e-4e2e-801f-fbf66f52ce56" />


## 🛠️ Installation

### Quick Install (Recommended)

```bash
# Clone the repository
git clone https://github.com/ixZODiAK/BVxBuster.git
cd bvxbuster

# Run setup script
chmod +x setup.sh
./setup.sh

# Now you can use bvxbuster from anywhere!
bvxbuster -h
