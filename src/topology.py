#!/usr/bin/env python3
"""
Mininet topology for SSL Stripping attack demonstration.
Creates a network with 3 hosts: client, server, and attacker.
"""

import os
import sys
from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import OVSController
from mininet.cli import CLI
from mininet.log import setLogLevel, info
from mininet.link import TCLink

# Add parent directory to path for imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from src.utils.config import (
    SERVER_IP, CLIENT_IP, ATTACKER_IP,
    SWITCH_NAME, HOST_SERVER, HOST_CLIENT, HOST_ATTACKER,
    LINK_BANDWIDTH, LINK_DELAY, LINK_LOSS
)


class SSLStripTopology(Topo):
    """
    Custom topology for SSL Stripping attack demonstration.

    Topology:
        [Client]
           |
        [Switch]
           |
        +--+--+
        |     |
     [Server][Attacker]

    All hosts are on the same LAN segment, enabling ARP spoofing.
    """

    def build(self):
        """Build the topology"""

        # Add switch
        switch = self.addSwitch(SWITCH_NAME)

        # Add hosts with static IP configuration
        server = self.addHost(
            HOST_SERVER,
            ip=f"{SERVER_IP}/24",
            defaultRoute=f"via {SERVER_IP}"
        )

        client = self.addHost(
            HOST_CLIENT,
            ip=f"{CLIENT_IP}/24",
            defaultRoute=f"via {CLIENT_IP}"
        )

        attacker = self.addHost(
            HOST_ATTACKER,
            ip=f"{ATTACKER_IP}/24",
            defaultRoute=f"via {ATTACKER_IP}"
        )

        # Add links with bandwidth/delay parameters
        link_params = {
            'bw': LINK_BANDWIDTH,
            'delay': LINK_DELAY,
            'loss': LINK_LOSS
        }

        self.addLink(server, switch, **link_params)
        self.addLink(client, switch, **link_params)
        self.addLink(attacker, switch, **link_params)


def start_https_server(net):
    """Start the HTTPS server on the server host"""
    server = net.get(HOST_SERVER)
    info('*** Starting HTTPS server on %s\n' % HOST_SERVER)

    # Start server in background
    server.cmd('cd /home/rares/SP && python3 src/https_server.py --host 0.0.0.0 > /tmp/server.log 2>&1 &')

    # Wait a moment for server to start
    import time
    time.sleep(2)

    # Check if server is running
    result = server.cmd('netstat -tuln | grep :443')
    if '443' in result:
        info('*** HTTPS server started successfully on port 443\n')
    else:
        info('*** WARNING: HTTPS server may not have started properly\n')
        info('*** Check /tmp/server.log for details\n')


def configure_attacker(net):
    """Configure the attacker host for MiTM attacks"""
    attacker = net.get(HOST_ATTACKER)
    info('*** Configuring attacker host\n')

    # Enable IP forwarding (required for MiTM)
    attacker.cmd('sysctl -w net.ipv4.ip_forward=1 > /dev/null 2>&1')

    # Disable ICMP redirect (prevent detection)
    attacker.cmd('sysctl -w net.ipv4.conf.all.send_redirects=0 > /dev/null 2>&1')

    info('*** Attacker host configured (IP forwarding enabled)\n')


def display_network_info(net):
    """Display network configuration information"""
    info('\n' + '='*70 + '\n')
    info('*** SSL Stripping Attack - Network Information\n')
    info('='*70 + '\n\n')

    for host in net.hosts:
        info(f'Host: {host.name}\n')
        info(f'  IP:  {host.IP()}\n')
        info(f'  MAC: {host.MAC()}\n')
        info(f'  Interface: {host.defaultIntf()}\n')
        info('\n')

    info('='*70 + '\n')
    info('*** Quick Commands:\n')
    info('='*70 + '\n')
    info('  Test connectivity:     pingall\n')
    info('  Open host terminal:    xterm client\n')
    info('  Run command on host:   client <command>\n')
    info('\n')
    info('  Server URL (HTTP):     http://%s/\n' % SERVER_IP)
    info('  Server URL (HTTPS):    https://%s/\n' % SERVER_IP)
    info('  Login page:            http://%s/login\n' % SERVER_IP)
    info('\n')
    info('  Start ARP spoofing:    attacker python3 src/arp_spoof.py\n')
    info('  Start SSL stripping:   attacker python3 src/ssl_strip_wrapper.py\n')
    info('  Run full attack:       bash scripts/run_attack.sh\n')
    info('\n')
    info('='*70 + '\n\n')


def run_interactive_demo(net):
    """Run interactive demonstration mode"""
    info('\n*** Starting Interactive Demo Mode\n\n')

    # Display menu
    while True:
        info('\n' + '='*70 + '\n')
        info('SSL Stripping Attack - Demo Menu\n')
        info('='*70 + '\n')
        info('1. Test connectivity (pingall)\n')
        info('2. Show network info\n')
        info('3. Test HTTP connection (client → server)\n')
        info('4. Test HTTPS connection (client → server)\n')
        info('5. Start ARP spoofing\n')
        info('6. Start SSL stripping\n')
        info('7. Run complete attack\n')
        info('8. Open Mininet CLI\n')
        info('9. Exit\n')
        info('='*70 + '\n')

        try:
            choice = input('Select option: ').strip()
        except (EOFError, KeyboardInterrupt):
            info('\n')
            break

        if choice == '1':
            info('\n*** Testing connectivity...\n')
            net.pingAll()

        elif choice == '2':
            display_network_info(net)

        elif choice == '3':
            info('\n*** Testing HTTP connection...\n')
            client = net.get(HOST_CLIENT)
            result = client.cmd(f'curl -s http://{SERVER_IP}/ | head -n 5')
            info(result + '\n')

        elif choice == '4':
            info('\n*** Testing HTTPS connection...\n')
            client = net.get(HOST_CLIENT)
            result = client.cmd(f'curl -k -s https://{SERVER_IP}/ | head -n 5')
            info(result + '\n')

        elif choice == '5':
            info('\n*** Starting ARP spoofing on attacker...\n')
            info('(This will run in the background)\n')
            attacker = net.get(HOST_ATTACKER)
            attacker.cmd('cd /home/rares/SP && python3 src/arp_spoof.py > /tmp/arp_spoof.log 2>&1 &')
            info('ARP spoofing started. Check /tmp/arp_spoof.log for logs.\n')

        elif choice == '6':
            info('\n*** Starting SSL stripping on attacker...\n')
            info('(This will run in the background)\n')
            attacker = net.get(HOST_ATTACKER)
            attacker.cmd('cd /home/rares/SP && python3 src/ssl_strip_wrapper.py > /tmp/sslstrip.log 2>&1 &')
            info('SSL stripping started. Check /tmp/sslstrip.log for logs.\n')

        elif choice == '7':
            info('\n*** Running complete attack...\n')
            info('This will start ARP spoofing and SSL stripping.\n')
            os.system('bash scripts/run_attack.sh')

        elif choice == '8':
            info('\n*** Entering Mininet CLI\n')
            info('(Type "exit" to return to menu)\n\n')
            CLI(net)

        elif choice == '9':
            info('\n*** Exiting demo mode...\n')
            break

        else:
            info('\n[!] Invalid option. Please try again.\n')


def main():
    """Main function to start the topology"""
    import argparse

    parser = argparse.ArgumentParser(description='SSL Stripping Attack - Mininet Topology')
    parser.add_argument('--cli', action='store_true', help='Start Mininet CLI directly')
    parser.add_argument('--demo', action='store_true', help='Start interactive demo mode')
    parser.add_argument('--no-server', action='store_true', help='Do not start HTTPS server')
    args = parser.parse_args()

    # Set log level
    setLogLevel('info')

    info('\n*** Creating network topology\n')

    # Create network
    topo = SSLStripTopology()
    net = Mininet(
        topo=topo,
        link=TCLink,
        controller=OVSController,
        autoSetMacs=True,
        autoStaticArp=False  # MUST be False for ARP spoofing to work!
    )

    info('*** Starting network\n')
    net.start()

    # Configure attacker
    configure_attacker(net)

    # Start HTTPS server
    if not args.no_server:
        start_https_server(net)

    # Display network info
    display_network_info(net)

    try:
        if args.cli:
            # Start CLI directly
            info('*** Starting Mininet CLI\n')
            info('*** Type "exit" to stop the network\n\n')
            CLI(net)
        elif args.demo:
            # Start interactive demo
            run_interactive_demo(net)
        else:
            # Default: show info and start CLI
            info('*** Starting Mininet CLI (default mode)\n')
            info('*** Type "exit" to stop the network\n\n')
            CLI(net)

    except KeyboardInterrupt:
        info('\n*** Interrupted by user\n')

    finally:
        info('*** Stopping network\n')
        net.stop()


if __name__ == '__main__':
    main()
