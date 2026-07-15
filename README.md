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

## 🛠️ Installation

### Quick Install (Recommended)

```bash
# Clone the repository
git clone https://github.com/yourusername/bvxbuster.git
cd bvxbuster

# Run setup script
chmod +x setup.sh
./setup.sh

# Now you can use bvxbuster from anywhere!
bvxbuster -h
