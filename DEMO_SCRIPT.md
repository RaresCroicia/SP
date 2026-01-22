# SSL Stripping Attack - Live Demonstration Script

## Overview
This demonstration shows how SSL stripping attacks work by downgrading HTTPS connections to HTTP, allowing an attacker to intercept credentials and sensitive data.

## Demo Setup (Before Presentation)

```bash
# Start Mininet topology
sudo python3 src/topology.py --demo

# Verify all hosts are up
mininet> pingall
```

---

## Part 1: Understanding the Environment (2 minutes)

### Show the Network Topology

**Say:** "We have three hosts in our simulated network:"

```bash
mininet> nodes
# Shows: server, client, attacker

mininet> net
# Shows network connections
```

**Explain:**
- **Server (10.0.0.1)**: Running a web application with login form
- **Client (10.0.0.2)**: The victim user
- **Attacker (10.0.0.3)**: Positioned on the same network (like in a coffee shop)

### Verify Normal Connectivity

```bash
mininet> client ping -c 2 10.0.0.1
```

**Say:** "Client can reach the server normally. Everything looks legitimate."

---

## Part 2: The Vulnerability (3 minutes)

### Show How Users Typically Access Websites

**Say:** "When users type 'example.com' without the protocol, browsers typically:"
1. First try HTTP (port 80)
2. Server redirects to HTTPS (port 443)
3. Then encrypted connection is established

**Demonstrate:**

```bash
mininet> client curl -v http://10.0.0.1/
```

**Point out in the output:**
- Initial request is plain HTTP
- Response contains links and forms
- In a secure setup, server would redirect to HTTPS

### Show the HTML Content

```bash
mininet> client curl http://10.0.0.1/login
```

**Say:** "Here's the login page. Notice it's served over HTTP initially. In the HTML, you can see a login form that would normally POST to HTTPS."

### Explain the HTTPS Situation

```bash
mininet> client curl -k https://10.0.0.1/
# Shows SSL error
```

**Say:** "When we try to access HTTPS directly, we get an error. In our demo environment, this is due to SSL configuration, but **this actually represents what happens during an SSL stripping attack** - the HTTPS connection becomes unavailable or broken from the client's perspective."

---

## Part 3: Launching the Attack (5 minutes)

### Step 1: Explain ARP Spoofing (Prerequisite)

**Say:** "Before we can strip SSL, we need to position ourselves as a man-in-the-middle using ARP spoofing."

**Explain ARP Poisoning:**
- ARP maps IP addresses to MAC addresses on local networks
- We'll poison the client's ARP cache
- Client will think the attacker's MAC address belongs to the gateway
- All traffic will route through the attacker

### Step 2: Show Normal ARP Cache

```bash
mininet> client ip neigh show
```

**Say:** "Here's the client's ARP cache. Note the MAC address for 10.0.0.1 (server)."

**Write down or screenshot the real server MAC address**

### Step 3: Launch ARP Spoofing

```bash
mininet> attacker python3 /home/rares/SP/src/arp_spoof.py --target 10.0.0.2 --gateway 10.0.0.1 &
```

**Say:** "I'm launching the ARP spoofing script. This sends fake ARP replies to the client, telling it that the server's IP address is at the attacker's MAC address."

**Wait 3-5 seconds, then:**

```bash
mininet> client ip neigh show
```

**Say:** "Look at the ARP cache now - the MAC address for 10.0.0.1 has changed! It now points to the attacker's MAC address. All traffic from the client is now flowing through the attacker."

### Step 4: Verify Man-in-the-Middle Position

```bash
mininet> attacker tcpdump -i attacker-eth0 -n icmp &

mininet> client ping -c 2 10.0.0.1

mininet> attacker pkill tcpdump
```

**Say:** "The attacker can now see the client's traffic. We've successfully established a man-in-the-middle position."

### Step 5: Enable Traffic Forwarding

```bash
mininet> attacker sysctl net.ipv4.ip_forward=1
```

**Say:** "We enable IP forwarding so traffic continues flowing through us to the server. The client won't notice any disruption."

---

## Part 4: SSL Stripping Attack (5 minutes)

### Step 1: Start SSL Stripping Proxy

```bash
mininet> attacker python3 /home/rares/SP/src/ssl_strip_wrapper.py &
```

**Say:** "Now I'm starting the SSL stripping proxy. This will:"
- Intercept HTTP traffic on port 80
- Maintain HTTPS connections to the server
- Rewrite HTTPS links to HTTP in responses
- Log all sensitive data passing through

**Wait 2-3 seconds for startup**

### Step 2: Simulate User Browsing

**Say:** "Now let's simulate a user accessing the login page:"

```bash
mininet> client curl http://10.0.0.1/login
```

**Point out:** "The user sees a normal login page, served over HTTP."

### Step 3: Simulate Credential Submission

**Say:** "The user enters their credentials and submits the form:"

```bash
mininet> client curl -X POST http://10.0.0.1/login \
  -d "username=john.doe@company.com" \
  -d "password=MySecurePassword123"
```

**Say:** "From the user's perspective, they just logged in normally. But let's see what the attacker captured..."

### Step 4: Show Captured Credentials

```bash
mininet> attacker cat /tmp/sslstrip.log
```

**OR check the Python wrapper output:**

```bash
mininet> attacker cat /tmp/sslstrip.log | grep -A 5 "POST"
```

**Say:** "Here are the credentials in plaintext! The attacker captured:
- Username: john.doe@company.com
- Password: MySecurePassword123
- All submitted over what the user thought was a normal connection"

### Step 5: Show Attack Logs

```bash
mininet> attacker cat /tmp/arp_spoof.log | tail -20
```

**Say:** "The ARP spoofing is continuously running, maintaining our man-in-the-middle position."

---

## Part 5: Why This Works (3 minutes)

### Key Point 1: No Browser Warnings

**Say:** "Notice that the user didn't see any security warnings. Unlike other man-in-the-middle attacks where the attacker presents a fake certificate (triggering warnings), SSL stripping simply keeps the connection as HTTP."

### Key Point 2: User Behavior

**Say:** "Most users don't explicitly type 'https://' - they type the domain name and rely on automatic redirects. SSL stripping intercepts that initial HTTP request before the upgrade happens."

### Key Point 3: Visual Indicators

```bash
mininet> client curl -v http://10.0.0.1/login | grep -i "http"
```

**Say:** "The only indicator is the missing 'https://' and lock icon in the address bar. But studies show that over 90% of users don't notice these indicators, especially on mobile devices or when under time pressure."

---

## Part 6: Defense Mechanisms (5 minutes)

### Defense 1: HTTP Strict Transport Security (HSTS)

**Say:** "The primary defense is HSTS - HTTP Strict Transport Security."

**Explain:** "HSTS tells the browser: 'Always use HTTPS for this domain, never accept HTTP.' Once a user has visited an HSTS-enabled site once, their browser caches this policy and automatically upgrades all future HTTP requests to HTTPS."

**Show HSTS header (if your server supports it):**

```bash
mininet> attacker curl -I https://10.0.0.1/ 2>&1 | grep -i "strict-transport"
```

### Defense 2: HSTS Preload List

**Say:** "For first-time visitors who haven't received the HSTS header yet, browsers maintain a 'preload list' - a hardcoded list of domains that should always use HTTPS."

### Defense 3: Browser HTTPS-Only Mode

**Say:** "Modern browsers offer 'HTTPS-Only Mode' which refuses to connect to any HTTP site. This completely prevents SSL stripping."

### Defense 4: Network-Level Protections

**Say:** "Network administrators can prevent the ARP spoofing prerequisite using:"
- Dynamic ARP Inspection (DAI)
- Port security on switches
- Network segmentation (VLANs)
- ARP monitoring tools

**Demonstrate ARP detection:**

```bash
mininet> server arp -n
```

**Say:** "If the server checked its ARP table, it would see incorrect MAC addresses - a sign of ARP poisoning."

### Defense 5: User Education

**Say:** "Users should be trained to:"
- Check for HTTPS before entering sensitive data
- Verify the lock icon is present
- Use VPNs on untrusted networks (coffee shops, airports)
- Be suspicious if a normally-secure site appears as HTTP

---

## Part 7: Cleanup and Q&A (2 minutes)

### Stop the Attack

```bash
# Stop ARP spoofing (Ctrl+C or pkill)
mininet> attacker pkill -f arp_spoof.py

# Stop SSL stripping
mininet> attacker pkill -f ssl_strip_wrapper.py

# Verify client's ARP cache is restored
mininet> client ip neigh show
```

**Say:** "Once we stop the attack, the client's ARP cache will eventually refresh to the correct values."

### Key Takeaways

**Summarize:**

1. **SSL stripping is still relevant** - Despite HTTPS being widespread, not all sites use HSTS
2. **It's nearly invisible** - No certificate warnings, just missing HTTPS indicator
3. **Defense in depth is essential** - No single defense is perfect
4. **Public WiFi is particularly vulnerable** - Always use a VPN on untrusted networks
5. **HSTS is the primary mitigation** - But only works after first visit (unless preloaded)

---

## Backup: If Something Goes Wrong

### If ARP spoofing doesn't work:

```bash
# Check interfaces
mininet> net

# Manually verify MAC addresses
mininet> client ip link show
mininet> attacker ip link show
```

### If SSL stripping doesn't capture data:

```bash
# Check iptables rules
mininet> attacker iptables -t nat -L -n -v

# Verify traffic is forwarded
mininet> attacker sysctl net.ipv4.ip_forward
```

### If nothing works:

**Fallback to log files and screenshots:**
- Use pre-captured logs from `/results/logs/`
- Show code walkthrough of attack mechanism
- Explain conceptually with diagrams

---

## Additional Demo Points

### Compare with Traditional MITM

**Create a comparison slide/whiteboard:**

```
Traditional MITM Attack:
Client ←HTTPS (fake cert)→ Attacker ←HTTPS→ Server
Result: Browser warning, user must accept

SSL Stripping Attack:
Client ←HTTP→ Attacker ←HTTPS→ Server
Result: No warning, just missing lock icon
```

### Show the Attack Flow Diagram

```
Normal Flow:
1. User types: example.com
2. Browser → HTTP request → Server
3. Server → 301 Redirect to HTTPS
4. Browser → HTTPS request → Server
5. Encrypted connection established

SSL Stripping Flow:
1. User types: example.com
2. Browser → HTTP request → Attacker
3. Attacker → HTTPS request → Server
4. Server → HTTPS response → Attacker
5. Attacker → Modified HTTP response → Browser
6. Browser stays on HTTP (never upgrades)
```

---

## Timing Suggestion

- **Part 1-2** (Setup & Vulnerability): 5 minutes
- **Part 3-4** (Attack Demo): 10 minutes
- **Part 5-6** (Why & Defense): 8 minutes
- **Part 7** (Cleanup & Q&A): 7 minutes
- **Total**: ~30 minutes

---

## Props/Materials to Prepare

1. **Network topology diagram** (print or slide)
2. **Before/After ARP cache screenshots**
3. **Captured credentials example** (pre-recorded)
4. **MITM vs SSL Stripping comparison chart**
5. **Defense mechanisms summary slide**

---

## Final Notes

- **Practice the demo at least twice** before presenting
- Have backup screenshots in case live demo fails
- Emphasize **educational purpose** and **ethical considerations**
- Mention this only works on **local networks** (not over the Internet)
- Explain **legal implications** of unauthorized use

Good luck with your demonstration!
