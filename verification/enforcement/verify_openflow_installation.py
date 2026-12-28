#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5H: OpenFlow Datapath Verification
Executes ovs-ofctl to verify that ONOS rules are successfully pushed to OVS.
"""
import subprocess
import json
import sys

def header(title):
    print(f"\n{'='*80}")
    print(f"  {title}")
    print(f"{'='*80}")

def verify_openflow(target_ip="10.10.10.100"):
    header("Phase 5H: OpenFlow Datapath Verification")
    print(f"Target IP: {target_ip}\n")
    
    cmd = ["sudo", "ovs-ofctl", "dump-flows", "s1"]
    try:
        output = subprocess.check_output(cmd, stderr=subprocess.STDOUT).decode('utf-8')
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to run ovs-ofctl: {e.output.decode('utf-8')}")
        return
    except FileNotFoundError:
        print("❌ ovs-ofctl not found. Are you on the host with Mininet?")
        return
        
    flows = output.strip().split("\n")
    print(f"Found {len(flows)-1} flows on switch s1 (excluding header)\n")
    
    enforcement_flows = []
    
    # 0x2411 is the SENTINEL_COOKIE_NAMESPACE (typically shifted or appended)
    # Looking for flows mentioning the target IP
    for f in flows:
        if target_ip in f:
            enforcement_flows.append(f)
            
    print(f"Expected  : At least 1 rule containing {target_ip}")
    print(f"Observed  : {len(enforcement_flows)} rules matching {target_ip}\n")
    
    for f in enforcement_flows:
        # Example parsing: cookie=0x24111, duration=10.5s, table=0, n_packets=5, n_bytes=300, priority=60000,ip,nw_src=10.10.10.100 actions=drop
        parts = [p.strip() for p in f.split(", ")]
        
        cookie = ""
        packets = ""
        bytes_count = ""
        priority = ""
        actions = ""
        match_str = ""
        
        for p in parts:
            if p.startswith("cookie="): cookie = p.split("=")[1]
            elif p.startswith("n_packets="): packets = p.split("=")[1]
            elif p.startswith("n_bytes="): bytes_count = p.split("=")[1]
            elif p.startswith("priority="): priority = p.split("=")[1]
            elif "actions=" in p:
                idx = p.find("actions=")
                actions = p[idx+8:]
                match_str = p[:idx].strip()
        
        print(f"Rule Details:")
        print(f"  Cookie   : {cookie}")
        print(f"  Priority : {priority}")
        print(f"  Match    : {match_str}")
        print(f"  Action   : {actions}")
        print(f"  Packets  : {packets}")
        print(f"  Bytes    : {bytes_count}\n")
        
        print("Subsystem  : OVS Datapath")
        
        if int(packets) > 0:
            print("Evidence   : Rule exists AND n_packets > 0")
            print("Conclusion : OpenFlow installation is fully functional and actively dropping/metering traffic.")
            print("Next Stage : verify_enforcement_effectiveness.py")
        else:
            print("Evidence   : Rule exists BUT n_packets == 0")
            print("Conclusion : Rule installed successfully, but no traffic has hit it yet. Fire traffic to test effectiveness.")
            print("Next Stage : verify_enforcement_effectiveness.py")
        return
        
    print("Evidence   : No rules match the target IP.")
    print("Conclusion : ONOS REST request succeeded, but OpenFlow rule never reached OVS (Provider issue or delay).")

if __name__ == "__main__":
    verify_openflow()
