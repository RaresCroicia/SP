#!/bin/bash
#
# Automated SSL Stripping Attack
# Runs everything automatically in Mininet
#

set -e

# Colors
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${GREEN}"
echo "=========================================================================="
echo "SSL STRIPPING ATTACK - AUTOMATED DEMO"
echo "=========================================================================="
echo -e "${NC}"

# Check for root
if [ "$EUID" -ne 0 ]; then
    echo -e "${YELLOW}[!] This script must be run as root (use sudo)${NC}"
    exit 1
fi

echo -e "${CYAN}[*] Starting automated attack demo...${NC}"
echo ""
echo "This will:"
echo "  1. Create Mininet topology (3 hosts)"
echo "  2. Start HTTPS server"
echo "  3. Start ARP spoofing"
echo "  4. Start SSL stripping"
echo "  5. Open Mininet CLI for testing"
echo ""
echo -e "${YELLOW}Press Ctrl+C anytime to stop${NC}"
echo ""

# Run the Python demo script
python3 run_demo.py

echo ""
echo -e "${GREEN}[+] Demo completed!${NC}"
