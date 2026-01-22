#!/bin/bash
# Test HTTPS connection with detailed SSL debugging

echo "[*] Testing HTTPS connection to 10.0.0.1..."
echo ""

echo "=== Test 1: OpenSSL s_client (low-level SSL test) ==="
echo "GET / HTTP/1.1" | timeout 3 openssl s_client -connect 10.0.0.1:443 -quiet 2>&1 | head -20

echo ""
echo "=== Test 2: curl with verbose SSL ==="
curl -kv https://10.0.0.1/ 2>&1 | grep -E "(SSL|TLS|error|HTTP)"

echo ""
echo "=== Test 3: wget ==="
wget --no-check-certificate -O- https://10.0.0.1/ 2>&1 | head -10
