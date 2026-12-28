#!/usr/bin/env python3
import subprocess
import re

def get_ovs_ports(switch="s1"):
    try:
        out = subprocess.check_output(f"sudo ovs-vsctl list-ports {switch}", shell=True).decode()
        return [p.strip() for p in out.split('\n') if p.strip()]
    except Exception:
        return []

def main():
    ports = get_ovs_ports("s1")
    if not ports:
        print("No ports found on switch s1. Is Mininet running?")
        return
        
    print("=== OVS Topology Discovery ===")
    mapping = {}
    for port in ports:
        # Typical Mininet naming: s1-eth1 connects to h1
        match = re.search(r's\d+-eth(\d+)', port)
        if match:
            host_num = match.group(1)
            host = f"h{host_num}"
            mapping[host] = port
            print(f"Discovered: {host} <---> {port}")
            
    print("\n=== Tcpdump Capture Commands ===")
    attacker = "h2"
    victim = "h1"
    
    attacker_iface = mapping.get(attacker, "UNKNOWN")
    victim_iface = mapping.get(victim, "UNKNOWN")
    
    print("To capture traffic leaving the attacker (h2):")
    print(f"    sudo tcpdump -i {attacker_iface} -w /home/mahanth-s/sdnproject/scratch/portscan_ground_truth_A.pcap")
    
    print("\nTo capture traffic arriving at the victim (h1):")
    print(f"    sudo tcpdump -i {victim_iface} -w /home/mahanth-s/sdnproject/scratch/portscan_ground_truth_A.pcap")

if __name__ == "__main__":
    main()
