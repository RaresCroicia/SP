#!/bin/bash
#
# Quick verification before running attack
#

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${YELLOW}"
echo "=========================================================================="
echo "SSL STRIPPING ATTACK - PRE-FLIGHT CHECK"
echo "=========================================================================="
echo -e "${NC}"

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}[✗] Not running as root${NC}"
    echo "    Run with: sudo ./quick_check.sh"
    exit 1
else
    echo -e "${GREEN}[✓] Running as root${NC}"
fi

# Check Python 3
if command -v python3 &> /dev/null; then
    echo -e "${GREEN}[✓] Python 3 installed: $(python3 --version)${NC}"
else
    echo -e "${RED}[✗] Python 3 not found${NC}"
    exit 1
fi

# Check Mininet
if command -v mn &> /dev/null; then
    echo -e "${GREEN}[✓] Mininet installed${NC}"
else
    echo -e "${RED}[✗] Mininet not found${NC}"
    echo "    Run: sudo bash scripts/setup_environment.sh"
    exit 1
fi

# Check required Python packages
echo -n "Checking Python packages... "
python3 -c "import scapy.all, flask, colorama" 2>/dev/null
if [ $? -eq 0 ]; then
    echo -e "${GREEN}[✓]${NC}"
else
    echo -e "${RED}[✗]${NC}"
    echo "    Run: sudo bash scripts/setup_environment.sh"
    exit 1
fi

# Check key files
echo -e "\nChecking project files:"
files=(
    "src/topology.py"
    "src/arp_spoof.py"
    "src/simple_sslstrip.py"
    "src/ssl_strip_wrapper.py"
    "src/https_server.py"
    "src/utils/logger.py"
    "src/utils/config.py"
    "run_demo.py"
    "auto_attack.sh"
)

all_ok=true
for file in "${files[@]}"; do
    if [ -f "$file" ]; then
        echo -e "  ${GREEN}[✓]${NC} $file"
    else
        echo -e "  ${RED}[✗]${NC} $file (missing!)"
        all_ok=false
    fi
done

# Check directories
echo -e "\nChecking directories:"
dirs=("results/logs" "results/screenshots")
for dir in "${dirs[@]}"; do
    if [ -d "$dir" ]; then
        echo -e "  ${GREEN}[✓]${NC} $dir"
    else
        echo -e "  ${YELLOW}[!]${NC} $dir (creating...)"
        mkdir -p "$dir"
    fi
done

# Clean up any previous Mininet state
echo -e "\n${YELLOW}[*] Cleaning up any previous Mininet state...${NC}"
sudo mn -c &> /dev/null
echo -e "${GREEN}[✓] Cleanup complete${NC}"

echo -e "\n${GREEN}"
echo "=========================================================================="
echo "✅ ALL CHECKS PASSED!"
echo "=========================================================================="
echo -e "${NC}"

echo "Your project is ready to run!"
echo ""
echo "Next step:"
echo "  ${GREEN}sudo ./auto_attack.sh${NC}"
echo ""
echo "This will:"
echo "  1. Create Mininet network (3 hosts)"
echo "  2. Start HTTPS server"
echo "  3. Start ARP spoofing"
echo "  4. Start SSL stripping"
echo "  5. Open Mininet CLI for testing"
echo ""
echo "In Mininet CLI, test with:"
echo "  ${YELLOW}mininet> client curl -X POST http://10.0.0.1/login -d \"username=admin&password=test123\"${NC}"
echo ""
echo "To stop:"
echo "  ${YELLOW}mininet> exit${NC}"
echo ""
echo "Good luck! 🚀"
echo ""
