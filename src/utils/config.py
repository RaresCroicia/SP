#!/usr/bin/env python3
"""
Configuration constants for SSL Stripping attack demonstration.
Centralizes all network parameters and tool settings.
"""

# ============================================================================
# Network Configuration
# ============================================================================

# Host IP Addresses
SERVER_IP = "10.0.0.1"
CLIENT_IP = "10.0.0.2"
ATTACKER_IP = "10.0.0.3"

# Network Configuration
SUBNET_MASK = "255.255.255.0"
NETWORK_PREFIX = 24

# ============================================================================
# Server Configuration
# ============================================================================

# HTTPS Server
HTTPS_PORT = 443
HTTP_PORT = 80

# SSL Certificate
CERT_FILE = "/tmp/server.crt"
KEY_FILE = "/tmp/server.key"
CERT_COUNTRY = "RO"
CERT_STATE = "Bucharest"
CERT_LOCALITY = "Bucharest"
CERT_ORG = "SSL Stripping Demo"
CERT_COMMON_NAME = "sslstrip-demo.local"

# ============================================================================
# Attack Configuration
# ============================================================================

# ARP Spoofing
ARP_POISON_INTERVAL = 2  # seconds between ARP packets
ARP_INTERFACE = "eth0"  # will be auto-detected in Mininet

# SSL Stripping
SSLSTRIP_PORT = 10000
SSLSTRIP_LOG_FILE = "results/logs/sslstrip.log"

# Traffic Redirection (iptables)
REDIRECT_HTTP = True
REDIRECT_HTTPS = True

# ============================================================================
# Logging Configuration
# ============================================================================

LOG_DIR = "results/logs"
SCREENSHOT_DIR = "results/screenshots"
ATTACK_LOG_FILE = "results/logs/attack.log"
ARP_LOG_FILE = "results/logs/arp_spoof.log"

# Console output
VERBOSE_OUTPUT = True
COLORED_OUTPUT = True

# ============================================================================
# Tool Paths
# ============================================================================

# SSLStrip tool (fallback to bettercap if not available)
SSLSTRIP_PATH = "/usr/bin/sslstrip"
BETTERCAP_PATH = "/usr/bin/bettercap"

# System tools
IPTABLES_PATH = "/usr/sbin/iptables"
SYSCTL_PATH = "/usr/sbin/sysctl"

# ============================================================================
# Mininet Configuration
# ============================================================================

# Topology
TOPO_NAME = "SSLStripTopology"
SWITCH_NAME = "s1"
CONTROLLER = "none"  # No SDN controller needed

# Host names
HOST_SERVER = "server"
HOST_CLIENT = "client"
HOST_ATTACKER = "attacker"

# Link parameters
LINK_BANDWIDTH = 100  # Mbps
LINK_DELAY = "5ms"
LINK_LOSS = 0  # No packet loss

# ============================================================================
# Test Configuration
# ============================================================================

# Test URLs
TEST_HTTP_URL = f"http://{SERVER_IP}/"
TEST_HTTPS_URL = f"https://{SERVER_IP}/"
TEST_LOGIN_URL = f"http://{SERVER_IP}/login"

# Test credentials (for demonstration)
TEST_USERNAME = "admin"
TEST_PASSWORD = "password123"

# ============================================================================
# Security Configuration (for demonstration purposes only)
# ============================================================================

# HSTS Configuration (for testing mitigation)
HSTS_ENABLED = False  # Set to True to test HSTS defense
HSTS_MAX_AGE = 31536000  # 1 year in seconds
HSTS_INCLUDE_SUBDOMAINS = True

# ============================================================================
# Helper Functions
# ============================================================================

def get_gateway_for_host(host_ip):
    """
    Get the gateway IP for ARP spoofing based on host

    Args:
        host_ip: IP address of the victim host

    Returns:
        Gateway IP address
    """
    if host_ip == CLIENT_IP:
        return SERVER_IP  # Client thinks server is gateway
    elif host_ip == SERVER_IP:
        return CLIENT_IP  # Server thinks client sent via attacker
    return None


def get_interface_for_host(hostname):
    """
    Get the network interface name for a Mininet host

    Args:
        hostname: Name of the host (client, server, attacker)

    Returns:
        Interface name (usually hostX-eth0)
    """
    return f"{hostname}-eth0"


if __name__ == "__main__":
    # Print configuration summary
    print("SSL Stripping Attack - Configuration Summary")
    print("=" * 60)
    print(f"\nNetwork Configuration:")
    print(f"  Server IP:    {SERVER_IP}")
    print(f"  Client IP:    {CLIENT_IP}")
    print(f"  Attacker IP:  {ATTACKER_IP}")
    print(f"\nServer Ports:")
    print(f"  HTTP:  {HTTP_PORT}")
    print(f"  HTTPS: {HTTPS_PORT}")
    print(f"\nAttack Configuration:")
    print(f"  ARP Poison Interval: {ARP_POISON_INTERVAL}s")
    print(f"  SSLStrip Port: {SSLSTRIP_PORT}")
    print(f"\nLogging:")
    print(f"  Attack Log: {ATTACK_LOG_FILE}")
    print(f"  ARP Log:    {ARP_LOG_FILE}")
    print("=" * 60)
