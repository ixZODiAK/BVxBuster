#!/bin/bash

# bvxbuster - Setup Script
# Advanced Bug Bounty & CTF Fuzzing Tool

set -e

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}========================================${NC}"
echo -e "${CYAN}    bvxbuster Installation Script     ${NC}"
echo -e "${CYAN}========================================${NC}"
echo ""

# Fix line endings if needed
echo -e "${YELLOW}[*] Fixing file formats...${NC}"
if [ -f "bvxbuster.py" ]; then
    # Remove \r characters if present
    sed -i 's/\r$//' bvxbuster.py 2>/dev/null || true
    chmod +x bvxbuster.py
    echo -e "${GREEN}[+] Fixed bvxbuster.py${NC}"
fi

# Check Python3
echo -e "${YELLOW}[*] Checking Python3 installation...${NC}"
if ! command -v python3 &> /dev/null; then
    echo -e "${RED}[!] Python3 is not installed. Please install Python3.${NC}"
    exit 1
fi
PYTHON_VERSION=$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')
echo -e "${GREEN}[+] Python3 found (version $PYTHON_VERSION)${NC}"

# Check pip3
echo -e "\n${YELLOW}[*] Checking pip3...${NC}"
if ! command -v pip3 &> /dev/null; then
    echo -e "${YELLOW}[!] pip3 not found. Installing pip...${NC}"
    python3 -m ensurepip --upgrade
fi
echo -e "${GREEN}[+] pip3 found${NC}"

# Check requirements.txt
echo -e "\n${YELLOW}[*] Checking requirements.txt...${NC}"
if [ ! -f "requirements.txt" ]; then
    echo -e "${RED}[!] requirements.txt not found!${NC}"
    exit 1
fi
echo -e "${GREEN}[+] requirements.txt found${NC}"

# Install dependencies (handle different pip versions)
echo -e "\n${YELLOW}[*] Installing dependencies...${NC}"
if pip3 install -r requirements.txt --quiet 2>/dev/null; then
    echo -e "${GREEN}[+] Dependencies installed successfully${NC}"
elif pip3 install -r requirements.txt --quiet --break-system-packages 2>/dev/null; then
    echo -e "${GREEN}[+] Dependencies installed successfully (--break-system-packages)${NC}"
elif pip install -r requirements.txt --quiet 2>/dev/null; then
    echo -e "${GREEN}[+] Dependencies installed successfully${NC}"
else
    echo -e "${YELLOW}[!] Trying with --break-system-packages...${NC}"
    pip3 install -r requirements.txt --break-system-packages
    if [ $? -eq 0 ]; then
        echo -e "${GREEN}[+] Dependencies installed successfully${NC}"
    else
        echo -e "${RED}[!] Failed to install dependencies${NC}"
        echo -e "${YELLOW}[!] Try manually: pip3 install -r requirements.txt${NC}"
        exit 1
    fi
fi

# Check main script
echo -e "\n${YELLOW}[*] Checking bvxbuster.py...${NC}"
if [ ! -f "bvxbuster.py" ]; then
    echo -e "${RED}[!] bvxbuster.py not found!${NC}"
    exit 1
fi
echo -e "${GREEN}[+] bvxbuster.py found${NC}"

# Make executable
chmod +x bvxbuster.py
echo -e "${GREEN}[+] Made bvxbuster.py executable${NC}"

# Fix shebang line if needed
echo -e "\n${YELLOW}[*] Fixing shebang line...${NC}"
if [ -f "bvxbuster.py" ]; then
    # Ensure first line is correct shebang
    FIRST_LINE=$(head -1 bvxbuster.py)
    if [[ "$FIRST_LINE" != "#!/usr/bin/env python3" ]]; then
        sed -i '1i#!/usr/bin/env python3' bvxbuster.py 2>/dev/null || true
        echo -e "${GREEN}[+] Fixed shebang line${NC}"
    else
        echo -e "${GREEN}[+] Shebang line OK${NC}"
    fi
fi

# Install to /usr/local/bin
echo -e "\n${YELLOW}[*] Installing to /usr/local/bin...${NC}"
if [ -f "/usr/local/bin/bvxbuster" ]; then
    echo -e "${YELLOW}[!] bvxbuster already exists in /usr/local/bin${NC}"
    read -p "Overwrite? (y/n): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        echo -e "${YELLOW}[!] Skipping installation to /usr/local/bin${NC}"
    else
        sudo cp bvxbuster.py /usr/local/bin/bvxbuster
        sudo chmod +x /usr/local/bin/bvxbuster
        echo -e "${GREEN}[+] Installed to /usr/local/bin/bvxbuster${NC}"
    fi
else
    sudo cp bvxbuster.py /usr/local/bin/bvxbuster
    sudo chmod +x /usr/local/bin/bvxbuster
    echo -e "${GREEN}[+] Installed to /usr/local/bin/bvxbuster${NC}"
fi

# Create symlink
echo -e "\n${YELLOW}[*] Creating symlink...${NC}"
sudo ln -sf /usr/local/bin/bvxbuster /usr/bin/bvxbuster 2>/dev/null
if [ $? -eq 0 ]; then
    echo -e "${GREEN}[+] Symlink created in /usr/bin${NC}"
fi

# Create config directory
echo -e "\n${YELLOW}[*] Creating config directory...${NC}"
mkdir -p ~/.bvxbuster
mkdir -p ~/.bvxbuster/wordlists
mkdir -p ~/.bvxbuster/results
echo -e "${GREEN}[+] Created ~/.bvxbuster/ directory${NC}"

# Create sample wordlist link if SecLists exists
echo -e "\n${YELLOW}[*] Checking for wordlists...${NC}"
if [ -d "/usr/share/seclists" ]; then
    ln -sf /usr/share/seclists ~/.bvxbuster/wordlists/seclists 2>/dev/null
    echo -e "${GREEN}[+] Linked SecLists from /usr/share/seclists${NC}"
elif [ -d "/usr/share/wordlists" ]; then
    ln -sf /usr/share/wordlists ~/.bvxbuster/wordlists/wordlists 2>/dev/null
    echo -e "${GREEN}[+] Linked wordlists from /usr/share/wordlists${NC}"
else
    echo -e "${YELLOW}[!] No wordlists found. Download SecLists:${NC}"
    echo -e "    git clone https://github.com/danielmiessler/SecLists.git ~/.bvxbuster/wordlists/seclists"
fi

# Test installation
echo -e "\n${YELLOW}[*] Testing installation...${NC}"
if command -v bvxbuster &> /dev/null; then
    echo -e "${GREEN}[+] bvxbuster is now available system-wide!${NC}"
    echo -e "${GREEN}[+] Try: bvxbuster -h${NC}"
    echo ""
    # Test run
    bvxbuster -h 2>/dev/null | head -10 || true
else
    echo -e "${YELLOW}[!] bvxbuster not in PATH. You can run it with:${NC}"
    echo -e "    python3 $(pwd)/bvxbuster.py"
    echo -e "    Or add $(pwd) to your PATH: export PATH=\$PATH:$(pwd)"
fi

# Show version
echo -e "\n${CYAN}========================================${NC}"
echo -e "${GREEN}[+] Installation Complete!${NC}"
echo -e "${CYAN}========================================${NC}"
echo -e "\n${BLUE}Version:${NC} 1.0"
echo -e "${BLUE}Author:${NC} ZODiAK"
echo -e "${BLUE}Status:${NC} Ready for Bug Bounty & CTF!"
echo -e "\n${YELLOW}Quick Usage:${NC}"
echo -e "  ${CYAN}bvxbuster -u https://target.com -w directory-wordlist.txt -s subdomain-wordlist.txt -p parameter-wordlits.txt -e php txt html --status 200 301 -o output.txt${NC}"
echo -e "  ${CYAN}bvxbuster -h${NC}  # For help"
echo -e "\n${CYAN}========================================${NC}"
echo -e "${GREEN}Happy Hacking! 🚀${NC}"
echo -e "${CYAN}========================================${NC}"
