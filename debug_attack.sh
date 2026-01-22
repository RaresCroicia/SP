#!/bin/bash
#
# Debug script to check attack status
# Run this in Mininet CLI with: sh debug_attack.sh
#

echo "=========================================================================="
echo "ATTACK STATUS DIAGNOSTIC"
echo "=========================================================================="
echo ""

echo "1. Checking if attack processes are running:"
echo "   ARP Spoofing:"
ps aux | grep -E "arp_spoof.py" | grep -v grep || echo "   [!] NOT RUNNING"

echo "   SSL Stripping:"
ps aux | grep -E "ssl_strip|simple_sslstrip" | grep -v grep || echo "   [!] NOT RUNNING"

echo "   HTTPS Server:"
ps aux | grep -E "https_server.py" | grep -v grep || echo "   [!] NOT RUNNING"

echo ""
echo "2. Checking iptables rules on attacker:"
echo "   NAT rules:"
sudo iptables -t nat -L -n -v 2>/dev/null | grep -E "REDIRECT|PREROUTING" || echo "   [!] No redirect rules found"

echo ""
echo "3. Checking IP forwarding on attacker:"
if [ -f /proc/sys/net/ipv4/ip_forward ]; then
    forward=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)
    if [ "$forward" = "1" ]; then
        echo "   [+] IP forwarding ENABLED"
    else
        echo "   [!] IP forwarding DISABLED (should be 1, is $forward)"
    fi
fi

echo ""
echo "4. Checking log files:"
for log in /tmp/arp_spoof.log /tmp/ssl_strip.log /tmp/server.log; do
    if [ -f "$log" ]; then
        size=$(stat -c%s "$log" 2>/dev/null)
        echo "   $log: $size bytes"
    else
        echo "   $log: MISSING"
    fi
done

echo ""
echo "5. Network interfaces and IPs:"
ip addr show | grep -E "inet |^[0-9]:" | head -20

echo ""
echo "=========================================================================="
echo "END DIAGNOSTIC"
echo "=========================================================================="
