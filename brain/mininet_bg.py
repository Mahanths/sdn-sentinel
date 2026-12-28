#!/usr/bin/env python3
"""
SDN Zero-Trust IDS System — Mininet + ONOS End-to-End Topology
Creates a Mininet network controlled by ONOS via OpenFlow 1.3.

Prerequisites:
  - ONOS running in Docker on localhost:6653 (OpenFlow), localhost:8181 (REST)
  - Required ONOS apps: openflow-base, openflow, hostprovider, lldpprovider, fwd
  
Usage:
  sudo python3 brain/mininet_verification.py
"""

import time
import sys
from mininet.net import Mininet
from mininet.node import OVSKernelSwitch, RemoteController
from mininet.cli import CLI
from mininet.log import setLogLevel, info


def setup_sdn_topology():
    """Create ONOS-controlled SDN topology for Zero-Trust evaluation."""
    setLogLevel('info')

    info('*** SDN Sentinel — ONOS Zero-Trust Topology\n')
    info('*** ========================================\n\n')

    net = Mininet(
        topo=None,
        build=False,
        ipBase='10.0.0.0/24'
    )

    # ONOS Remote Controller
    info('*** Adding ONOS Remote Controller\n')
    c0 = net.addController(
        'c0',
        controller=RemoteController,
        ip='127.0.0.1',
        port=6653,
        protocols='OpenFlow13'
    )

    # OVS Switch (OpenFlow 1.3, secure mode for ONOS control)
    info('*** Adding Open vSwitch (OpenFlow13)\n')
    s1 = net.addSwitch(
        's1',
        cls=OVSKernelSwitch,
        protocols='OpenFlow13',
        failMode='secure'
    )

    # Zero-Trust Evaluation Hosts
    info('*** Adding Zero-Trust Evaluation Hosts\n')
    h1 = net.addHost('h1', mac='00:00:00:00:00:01', ip='10.0.0.1/24')
    h2 = net.addHost('h2', mac='00:00:00:00:00:02', ip='10.0.0.2/24')
    h3 = net.addHost('h3', mac='00:00:00:00:00:03', ip='10.0.0.3/24')

    # Switch Links
    info('*** Connecting hosts to switch\n')
    net.addLink(h1, s1)
    net.addLink(h2, s1)
    net.addLink(h3, s1)

    # Start Network
    info('*** Starting network\n')
    net.start()

    info('*** Configuring port mirroring...\n')
    import subprocess
    subprocess.run(["sudo", "/home/mahanth-s/sdnproject/scripts/setup_mirror.sh"])

    # Wait for ONOS to discover the topology
    info('*** Waiting for ONOS discovery...\n')
    time.sleep(3)

    # Initial ping to trigger host discovery in ONOS
    info('*** Triggering host discovery (pingall)\n')
    net.pingAll()

    info('\n')
    info('*** ========================================\n')
    info('*** SDN Sentinel Topology READY\n')
    info('***   Controller: ONOS @ 127.0.0.1:6653\n')
    info('***   Switch: s1 (OVS, OpenFlow13)\n')
    info('***   Hosts: h1 (10.0.0.1), h2 (10.0.0.2), h3 (10.0.0.3)\n')
    info('***\n')
    info('*** ONOS REST: http://localhost:8181/onos/v1\n')
    info('*** Sentinel:  http://localhost:5000/health\n')
    info('*** Dashboard: http://localhost:5173\n')
    info('*** ========================================\n\n')

    # Interactive CLI
    time.sleep(86400)

    # Cleanup
    info('*** Stopping network\n')
    net.stop()


if __name__ == '__main__':
    setup_sdn_topology()
