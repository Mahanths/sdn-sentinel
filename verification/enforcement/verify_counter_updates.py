#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5I Root Cause Verification
verify_counter_updates.py

Compares ONOS REST API flow counters with direct OVS datapath counters
to determine if a discrepancy is caused by controller synchronization
latency or if the rule is genuinely not matching packets.
"""
import requests
import subprocess
import json
import time

ONOS_BASE = "http://localhost:8181/onos/v1"
ONOS_AUTH = ("onos", "rocks")

def get_onos_flows():
    resp = requests.get(f"{ONOS_BASE}/flows/of:0000000000000001", auth=ONOS_AUTH, timeout=3)
    return resp.json().get("flows", [])

def get_ovs_flows():
    try:
        # Note: requires sudo privileges.
        res = subprocess.run(["sudo", "-n", "ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"], 
                             capture_output=True, text=True, check=True)
        return res.stdout.split('\n')
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to run ovs-ofctl: {e.stderr}")
        return []

def main():
    print("================================================================================")
    print("  Counter Synchronization Verification")
    print("================================================================================\n")
    
    print("[1] Fetching ONOS REST Flows...")
    onos_flows = [f for f in get_onos_flows() if f.get("priority", 0) >= 20000]
    
    print("[2] Fetching OVS Datapath Flows...")
    ovs_lines = get_ovs_flows()
    
    if not onos_flows:
        print("❌ No high-priority Sentinel flows found in ONOS.")
        return

    print("\n[3] Comparison")
    for f in onos_flows:
        flow_id = f.get("id")
        cookie_hex = hex(int(f.get("cookie", 0)))
        onos_pkts = int(f.get("packets", 0))
        onos_bytes = int(f.get("bytes", 0))
        state = f.get("state")
        
        print(f"\n  Flow ID: {flow_id} (Cookie: {cookie_hex})")
        print(f"  ONOS State   : {state}")
        print(f"  ONOS Packets : {onos_pkts}")
        print(f"  ONOS Bytes   : {onos_bytes}")
        
        # Find matching rule in OVS output
        ovs_match = None
        for line in ovs_lines:
            if f"cookie={cookie_hex}" in line or (cookie_hex == "0x0" and "priority" in line):
                # Simple heuristic for matching. Ideally match priority/cookie.
                if f"priority={f.get('priority')}" in line:
                    ovs_match = line
                    break
        
        if ovs_match:
            print(f"  OVS Rule     : {ovs_match.strip()[:100]}...")
            pkts = "?"
            if "n_packets=" in ovs_match:
                pkts = ovs_match.split("n_packets=")[1].split(",")[0]
            
            print(f"  OVS Packets  : {pkts}")
            
            if pkts.isdigit() and int(pkts) > onos_pkts:
                print("  ⚠️ CONCLUSION: Controller Synchronization Issue. OVS is matching packets but ONOS is lagging.")
            elif pkts.isdigit() and int(pkts) == 0 and onos_pkts == 0:
                print("  ⚠️ CONCLUSION: Rule Not Matching. Both OVS and ONOS report 0 packets.")
            elif pkts.isdigit() and int(pkts) == onos_pkts:
                print("  ✅ CONCLUSION: Synchronized. Counters match.")
        else:
            print("  ❌ CONCLUSION: Rule Missing in OVS. ONOS is out of sync with datapath.")

if __name__ == "__main__":
    main()
