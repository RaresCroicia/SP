#!/bin/bash
# Fix HTTPS server - generate certificates and restart server

echo "[*] Stopping any existing server..."
pkill -f https_server.py

echo "[*] Generating SSL certificates..."
openssl req -x509 -newkey rsa:2048 \
    -keyout /tmp/server.key \
    -out /tmp/server.crt \
    -days 365 -nodes \
    -subj "/C=RO/ST=Bucharest/L=Bucharest/O=Demo/CN=10.0.0.1" \
    2>/dev/null

if [ ! -f /tmp/server.crt ] || [ ! -f /tmp/server.key ]; then
    echo "[-] Failed to generate certificates!"
    exit 1
fi

echo "[+] Certificates generated:"
ls -lh /tmp/server.crt /tmp/server.key

echo "[*] Starting HTTPS server..."
cd /home/rares/SP
python3 src/https_server.py --host 0.0.0.0 > /tmp/server.log 2>&1 &

sleep 2

echo "[*] Checking server status..."
if netstat -tlnp 2>/dev/null | grep -q ":443"; then
    echo "[+] HTTPS server is running on port 443"
    echo "[*] Testing HTTPS connection..."
    curl -k https://127.0.0.1/ -o /dev/null -s -w "HTTP Status: %{http_code}\n"
else
    echo "[-] Server failed to start. Check /tmp/server.log"
    cat /tmp/server.log
    exit 1
fi

echo "[+] Done! Server is ready."
