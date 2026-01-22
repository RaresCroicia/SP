#!/bin/bash
#
# Setup script for SSL Stripping attack demonstration environment
# Installs all required dependencies and configures the system
#

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}"
echo "=========================================================================="
echo "SSL Stripping Attack - Environment Setup"
echo "=========================================================================="
echo -e "${NC}"

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}[!] This script must be run as root (use sudo)${NC}"
    exit 1
fi

echo -e "${YELLOW}[*] Updating package lists...${NC}"
apt-get update -qq

echo -e "${YELLOW}[*] Installing system dependencies...${NC}"

# Essential networking tools
apt-get install -y \
    python3 \
    python3-pip \
    python3-dev \
    net-tools \
    iptables \
    iproute2 \
    curl \
    wget \
    openssl

echo -e "${GREEN}[+] System dependencies installed${NC}"

# Install Mininet
echo -e "${YELLOW}[*] Checking Mininet installation...${NC}"
if ! command -v mn &> /dev/null; then
    echo -e "${YELLOW}[*] Installing Mininet...${NC}"
    apt-get install -y mininet
    echo -e "${GREEN}[+] Mininet installed${NC}"
else
    echo -e "${GREEN}[+] Mininet already installed${NC}"
fi

# Install sslstrip (optional - we have Python fallback)
echo -e "${YELLOW}[*] Checking sslstrip installation...${NC}"
if ! command -v sslstrip &> /dev/null; then
    echo -e "${YELLOW}[!] sslstrip not found (this is OK!)${NC}"
    echo -e "${YELLOW}[*] We'll use the built-in Python SSL stripping proxy instead${NC}"
    echo -e "${YELLOW}[*] This works just as well for educational purposes${NC}"
    echo ""
    echo -e "${YELLOW}[*] If you really want sslstrip, you can:${NC}"
    echo -e "${YELLOW}    - Try: pip3 install sslstrip2${NC}"
    echo -e "${YELLOW}    - Or install bettercap: apt-get install bettercap${NC}"
    echo ""
else
    echo -e "${GREEN}[+] sslstrip already installed${NC}"
fi

# Optionally install bettercap as alternative
echo -e "${YELLOW}[*] Checking bettercap installation (optional)...${NC}"
if ! command -v bettercap &> /dev/null; then
    echo -e "${YELLOW}[*] bettercap not found (this is optional)${NC}"
    echo -e "${YELLOW}[*] You can install it manually if needed:${NC}"
    echo -e "${YELLOW}    apt-get install bettercap${NC}"
else
    echo -e "${GREEN}[+] bettercap already installed${NC}"
fi

# Install Python dependencies
echo -e "${YELLOW}[*] Installing Python dependencies...${NC}"

cd "$(dirname "$0")/.."  # Go to project root

if [ -f "requirements.txt" ]; then
    pip3 install -r requirements.txt
    echo -e "${GREEN}[+] Python dependencies installed${NC}"
else
    echo -e "${RED}[-] requirements.txt not found!${NC}"
    exit 1
fi

# Create necessary directories
echo -e "${YELLOW}[*] Creating project directories...${NC}"
mkdir -p results/logs results/screenshots
echo -e "${GREEN}[+] Directories created${NC}"

# Make scripts executable
echo -e "${YELLOW}[*] Making scripts executable...${NC}"
chmod +x scripts/*.sh
chmod +x src/*.py
echo -e "${GREEN}[+] Scripts are now executable${NC}"

# Verify installations
echo ""
echo -e "${YELLOW}[*] Verifying installations...${NC}"
echo ""

# Check Python
if python3 --version &> /dev/null; then
    PYTHON_VERSION=$(python3 --version)
    echo -e "${GREEN}[+] Python: $PYTHON_VERSION${NC}"
else
    echo -e "${RED}[-] Python installation failed${NC}"
    exit 1
fi

# Check Mininet
if mn --version &> /dev/null; then
    MININET_VERSION=$(mn --version 2>&1)
    echo -e "${GREEN}[+] Mininet: $MININET_VERSION${NC}"
else
    echo -e "${RED}[-] Mininet installation failed${NC}"
    exit 1
fi

# Check Scapy
if python3 -c "import scapy" &> /dev/null; then
    echo -e "${GREEN}[+] Scapy: installed${NC}"
else
    echo -e "${RED}[-] Scapy installation failed${NC}"
    exit 1
fi

# Check Flask
if python3 -c "import flask" &> /dev/null; then
    echo -e "${GREEN}[+] Flask: installed${NC}"
else
    echo -e "${RED}[-] Flask installation failed${NC}"
    exit 1
fi

# Check sslstrip
if command -v sslstrip &> /dev/null; then
    echo -e "${GREEN}[+] sslstrip: installed${NC}"
else
    echo -e "${YELLOW}[!] sslstrip not found (optional - using alternative methods)${NC}"
fi

# Check iptables
if command -v iptables &> /dev/null; then
    IPTABLES_VERSION=$(iptables --version)
    echo -e "${GREEN}[+] iptables: $IPTABLES_VERSION${NC}"
else
    echo -e "${RED}[-] iptables not found${NC}"
    exit 1
fi

echo ""
echo -e "${GREEN}"
echo "=========================================================================="
echo "Setup Complete!"
echo "=========================================================================="
echo -e "${NC}"
echo ""
echo "Next steps:"
echo "  1. Start the Mininet topology:"
echo "     sudo python3 src/topology.py --demo"
echo ""
echo "  2. Or run the complete attack:"
echo "     sudo bash scripts/run_attack.sh"
echo ""
echo -e "${YELLOW}Note: All attack tools require root privileges.${NC}"
echo -e "${YELLOW}      Use only in authorized testing environments.${NC}"
echo ""
