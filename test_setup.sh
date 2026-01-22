#!/bin/bash
#
# Quick test to verify setup is correct
#

echo "================================"
echo "SSL Stripping PoC - Setup Test"
echo "================================"
echo ""

# Color codes
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

PASS=0
FAIL=0

test_check() {
    local name=$1
    local command=$2

    if eval "$command" &> /dev/null; then
        echo -e "[${GREEN}✓${NC}] $name"
        ((PASS++))
        return 0
    else
        echo -e "[${RED}✗${NC}] $name"
        ((FAIL++))
        return 1
    fi
}

echo "Checking environment..."
echo ""

# Basic checks
test_check "Running on Linux" "uname -a | grep -i linux"
test_check "Python 3 installed" "python3 --version"
test_check "Mininet installed" "mn --version"
test_check "Root access available" "sudo -n true 2>/dev/null || sudo true"

echo ""
echo "Checking Python packages..."
echo ""

test_check "Scapy installed" "python3 -c 'import scapy'"
test_check "Flask installed" "python3 -c 'import flask'"
test_check "Colorama installed" "python3 -c 'import colorama'"
test_check "PyOpenSSL installed" "python3 -c 'import OpenSSL'"

echo ""
echo "Checking network tools..."
echo ""

test_check "iptables available" "command -v iptables"
test_check "ip command available" "command -v ip"
test_check "openssl available" "command -v openssl"

echo ""
echo "Checking project files..."
echo ""

test_check "topology.py exists" "[ -f src/topology.py ]"
test_check "arp_spoof.py exists" "[ -f src/arp_spoof.py ]"
test_check "ssl_strip_wrapper.py exists" "[ -f src/ssl_strip_wrapper.py ]"
test_check "simple_sslstrip.py exists" "[ -f src/simple_sslstrip.py ]"
test_check "https_server.py exists" "[ -f src/https_server.py ]"
test_check "logger.py exists" "[ -f src/utils/logger.py ]"
test_check "config.py exists" "[ -f src/utils/config.py ]"

echo ""
echo "Checking executability..."
echo ""

test_check "Scripts are executable" "[ -x scripts/setup_environment.sh ]"
test_check "Python files are executable" "[ -x src/topology.py ]"

echo ""
echo "Optional tools..."
echo ""

if command -v sslstrip &> /dev/null; then
    echo -e "[${GREEN}✓${NC}] sslstrip installed"
else
    echo -e "[${YELLOW}○${NC}] sslstrip not installed (will use Python fallback)"
fi

if command -v bettercap &> /dev/null; then
    echo -e "[${GREEN}✓${NC}] bettercap installed"
else
    echo -e "[${YELLOW}○${NC}] bettercap not installed (optional)"
fi

echo ""
echo "================================"
echo "Results:"
echo "  Passed: $PASS"
echo "  Failed: $FAIL"
echo "================================"

if [ $FAIL -eq 0 ]; then
    echo -e "${GREEN}"
    echo "✓ All checks passed!"
    echo "You're ready to run the attack."
    echo ""
    echo "Next steps:"
    echo "  sudo python3 src/topology.py --demo"
    echo -e "${NC}"
    exit 0
else
    echo -e "${RED}"
    echo "✗ Some checks failed."
    echo "Please run: sudo bash scripts/setup_environment.sh"
    echo -e "${NC}"
    exit 1
fi
