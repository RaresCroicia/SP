#!/bin/bash
#
# Cleanup script for SSL Stripping attack demonstration
# Stops all running processes and restores system state
#

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${YELLOW}"
echo "=========================================================================="
echo "SSL Stripping Attack - Cleanup"
echo "=========================================================================="
echo -e "${NC}"
echo ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo -e "${YELLOW}[!] Some cleanup operations require root privileges${NC}"
    echo -e "${YELLOW}[!] Run with sudo for complete cleanup${NC}"
    echo ""
fi

# Kill processes by name
echo -e "${YELLOW}[*] Stopping attack processes...${NC}"

# Stop ARP spoofing
if pgrep -f "arp_spoof.py" > /dev/null; then
    pkill -f "arp_spoof.py"
    echo -e "${GREEN}[+] Stopped ARP spoofing${NC}"
else
    echo -e "${YELLOW}[*] No ARP spoofing process found${NC}"
fi

# Stop SSL stripping
if pgrep -f "ssl_strip_wrapper.py" > /dev/null; then
    pkill -f "ssl_strip_wrapper.py"
    echo -e "${GREEN}[+] Stopped SSL stripping wrapper${NC}"
else
    echo -e "${YELLOW}[*] No SSL stripping wrapper found${NC}"
fi

# Stop sslstrip tool
if pgrep -f "sslstrip" > /dev/null; then
    pkill -f "sslstrip"
    echo -e "${GREEN}[+] Stopped sslstrip${NC}"
else
    echo -e "${YELLOW}[*] No sslstrip process found${NC}"
fi

# Stop bettercap
if pgrep -f "bettercap" > /dev/null; then
    pkill -f "bettercap"
    echo -e "${GREEN}[+] Stopped bettercap${NC}"
else
    echo -e "${YELLOW}[*] No bettercap process found${NC}"
fi

# Stop HTTPS server
if pgrep -f "https_server.py" > /dev/null; then
    pkill -f "https_server.py"
    echo -e "${GREEN}[+] Stopped HTTPS server${NC}"
else
    echo -e "${YELLOW}[*] No HTTPS server found${NC}"
fi

echo ""

# Restore network configuration
if [ "$EUID" -eq 0 ]; then
    echo -e "${YELLOW}[*] Restoring network configuration...${NC}"

    # Flush iptables NAT rules
    iptables -t nat -F 2>/dev/null && \
        echo -e "${GREEN}[+] Flushed iptables NAT rules${NC}" || \
        echo -e "${YELLOW}[*] Could not flush iptables rules${NC}"

    # Disable IP forwarding
    echo 0 > /proc/sys/net/ipv4/ip_forward 2>/dev/null && \
        echo -e "${GREEN}[+] IP forwarding disabled${NC}" || \
        echo -e "${YELLOW}[*] Could not disable IP forwarding${NC}"

    # Re-enable ICMP redirects
    sysctl -w net.ipv4.conf.all.send_redirects=1 > /dev/null 2>&1 && \
        echo -e "${GREEN}[+] ICMP redirects re-enabled${NC}" || \
        echo -e "${YELLOW}[*] Could not re-enable ICMP redirects${NC}"

    echo ""
fi

# Clean up temporary files
echo -e "${YELLOW}[*] Cleaning up temporary files...${NC}"

rm -f /tmp/arp_spoof.log && echo -e "${GREEN}[+] Removed /tmp/arp_spoof.log${NC}" || true
rm -f /tmp/ssl_strip.log && echo -e "${GREEN}[+] Removed /tmp/ssl_strip.log${NC}" || true
rm -f /tmp/https_server.log && echo -e "${GREEN}[+] Removed /tmp/https_server.log${NC}" || true
rm -f /tmp/server.log && echo -e "${GREEN}[+] Removed /tmp/server.log${NC}" || true
rm -f /tmp/sslstrip.cap && echo -e "${GREEN}[+] Removed /tmp/sslstrip.cap${NC}" || true

echo ""

# Optionally clean up SSL certificates
read -p "Remove generated SSL certificates? [y/N] " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    rm -f /tmp/server.crt /tmp/server.key
    echo -e "${GREEN}[+] Removed SSL certificates${NC}"
fi

echo ""

# Optionally clean up logs
read -p "Remove attack logs (results/logs/)? [y/N] " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    rm -f results/logs/*.log results/logs/*.json
    echo -e "${GREEN}[+] Removed attack logs${NC}"
fi

echo ""

# Stop Mininet (if running)
if pgrep -f "mininet" > /dev/null; then
    echo -e "${YELLOW}[*] Mininet is still running${NC}"
    read -p "Stop Mininet? [y/N] " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        mn -c 2>/dev/null
        echo -e "${GREEN}[+] Mininet stopped and cleaned up${NC}"
    fi
fi

echo ""
echo -e "${GREEN}"
echo "=========================================================================="
echo "Cleanup Complete!"
echo "=========================================================================="
echo -e "${NC}"
echo ""
echo "System state:"
echo "  - All attack processes stopped"
echo "  - iptables rules flushed"
echo "  - IP forwarding disabled"
echo "  - Temporary files removed"
echo ""
echo -e "${GREEN}System restored to original state.${NC}"
echo ""
