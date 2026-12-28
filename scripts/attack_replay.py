#!/usr/bin/env python3
"""
SDN Sentinel — Phase 7.4 Threat Replay Framework
Simulates common network attacks inside the Mininet environment to validate SDN response.
"""

import os
import sys
import time
import argparse
import subprocess
import logging

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

class ThreatReplay:
    def __init__(self, interface="s1-eth1", source_host=None):
        self.interface = interface
        self.source_host = source_host
        self.mn_prefix = []
        
        if self.source_host:
            pid = self.get_mn_pid(self.source_host)
            if pid:
                self.mn_prefix = ["sudo", "mnexec", "-a", pid]
            else:
                logger.error(f"Could not find PID for {self.source_host}. Are you sure Mininet is running?")
                sys.exit(1)

    def get_mn_pid(self, host):
        try:
            out = subprocess.check_output(f"ps ax | grep 'mininet:{host}$' | grep -v grep", shell=True).decode()
            for line in out.splitlines():
                if f"mininet:{host}" in line:
                    return line.strip().split()[0]
        except Exception:
            return None

    def run_port_scan(self, target_ip):
        """Simulates a vertical port scan."""
        logger.info(f"🔥 [ATTACK-REPLAY] Starting Port Scan: {self.source_host or 'Local'} -> {target_ip}")
        try:
            cmd = self.mn_prefix + ["nmap", "-Pn", "-sS", "-p", "1-1000", "-T4", target_ip]
            subprocess.run(cmd, timeout=30)
        except Exception as e:
            logger.error(f"Scan failed: {e}")

    def run_syn_flood(self, target_ip, duration=10):
        """Simulates a TCP SYN Flood."""
        logger.info(f"🔥 [ATTACK-REPLAY] Starting SYN Flood -> {target_ip} ({duration}s)")
        try:
            cmd = self.mn_prefix + ["timeout", str(duration), "hping3", "-S", "-p", "80", "--flood", "--rand-source", target_ip]
            subprocess.Popen(cmd)
            time.sleep(duration)
        except Exception as e:
            logger.error(f"SYN Flood failed: {e}")

    def run_arp_spoof(self, target_ip, gateway_ip, duration=15):
        """Simulates ARP Cache Poisoning."""
        logger.info(f"🔥 [ATTACK-REPLAY] Starting ARP Spoof: {target_ip} <-> {gateway_ip}")
        try:
            cmd = self.mn_prefix + ["timeout", str(duration), "arpspoof", "-i", self.interface, "-t", target_ip, gateway_ip]
            subprocess.Popen(cmd)
        except Exception as e:
            logger.error(f"ARP Spoof failed: {e}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SDN Sentinel Attack Replay Tool")
    parser.add_argument("--attack", choices=["scan", "flood", "spoof"], required=True)
    parser.add_argument("--target", required=True, help="Target IP address")
    parser.add_argument("--source", help="Source Mininet host (e.g., h2)")
    parser.add_argument("--gateway", help="Gateway IP (for spoofing)")
    
    args = parser.parse_args()
    replay = ThreatReplay(source_host=args.source)

    if args.attack == "scan":
        replay.run_port_scan(args.target)
    elif args.attack == "flood":
        replay.run_syn_flood(args.target)
    elif args.attack == "spoof":
        if not args.gateway:
            print("Error: --gateway required for ARP spoofing")
            sys.exit(1)
        replay.run_arp_spoof(args.target, args.gateway)
