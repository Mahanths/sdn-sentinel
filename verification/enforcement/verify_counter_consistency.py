#!/usr/bin/env python3
"""
verify_counter_consistency.py
Simultaneously reads ONOS REST and OVS datapath counters for the
target device rule and compares them to distinguish between
a counter synchronization issue and a genuine rule-not-matching failure.
"""
import requests
import subprocess
import json
import time

ONOS_BASE = "http://localhost:8181/onos/v1"
ONOS_AUTH = ("onos", "rocks")
TARGET_IP = "10.10.10.103"
TARGET_MAC = "08:00:27:be:7e:83"

def get_onos_flow():
    resp = requests.get(f"{ONOS_BASE}/flows/of:0000000000000001", auth=ONOS_AUTH, timeout=3)
    for f in resp.json().get("flows", []):
        if f.get("priority", 0) >= 20000:
            crit = f.get("selector", {}).get("criteria", [])
            for c in crit:
                if c.get("type") == "IPV4_SRC" and c.get("ip", "").split('/')[0] == TARGET_IP:
                    return f
                if c.get("type") == "ETH_SRC" and c.get("mac", "").lower() == TARGET_MAC.lower():
                    return f
    return None

def get_ovs_flows():
    try:
        res = subprocess.run(["sudo", "-n", "ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"],
                             capture_output=True, text=True)
        if res.returncode != 0:
            return None, res.stderr
        return res.stdout, None
    except Exception as e:
        return None, str(e)

def main():
    print("================================================================================")
    print("  Counter Consistency Verification (ONOS vs OVS)")
    print("================================================================================\n")
    
    print("[1] Looking up ONOS flow...")
    onos_flow = get_onos_flow()
    
    if not onos_flow:
        print(f"❌ No ONOS flow found for {TARGET_IP}. Please trigger a block first.")
        return
    
    flow_id = onos_flow.get("id")
    cookie_int = int(onos_flow.get("cookie", 0))
    cookie_hex = hex(cookie_int)
    onos_pkts = int(onos_flow.get("packets", 0))
    onos_bytes = int(onos_flow.get("bytes", 0))
    
    print(f"  ONOS Flow ID : {flow_id}")
    print(f"  ONOS Cookie  : {cookie_hex}")
    print(f"  ONOS Packets : {onos_pkts}")
    print(f"  ONOS Bytes   : {onos_bytes}\n")
    
    print("[2] Looking up matching OVS flow...")
    ovs_output, err = get_ovs_flows()
    
    if err:
        print(f"  ❌ Could not query OVS: {err}")
        print("     Note: Passwordless sudo for ovs-ofctl is required.")
        print("     Trying to read from ONOS only...\n")
        ovs_pkts = "unavailable"
        ovs_bytes = "unavailable"
    else:
        ovs_pkts = 0
        ovs_bytes = 0
        ovs_match_line = None
        for line in ovs_output.split('\n'):
            if TARGET_MAC.lower() in line.lower():
                ovs_match_line = line
                if "n_packets=" in line:
                    ovs_pkts = int(line.split("n_packets=")[1].split(",")[0])
                if "n_bytes=" in line:
                    ovs_bytes = int(line.split("n_bytes=")[1].split(",")[0])
                break
        
        if ovs_match_line:
            print(f"  OVS Rule     : {ovs_match_line.strip()[:120]}...")
            print(f"  OVS Packets  : {ovs_pkts}")
            print(f"  OVS Bytes    : {ovs_bytes}\n")
        else:
            print(f"  ❌ No OVS rule found with MAC {TARGET_MAC}")
            print("     This indicates the rule is in ONOS but NOT in OVS datapath!")
            ovs_pkts = "not_found"
    
    print("[3] Diagnosis:")
    if ovs_pkts == "unavailable":
        print("  ⚠️ Cannot compare — OVS counters unavailable. Need passwordless sudo for ovs-ofctl.")
    elif ovs_pkts == "not_found":
        print("  ❌ CRITICAL: Rule exists in ONOS but NOT in OVS — this is the root cause.")
        print("     The ONOS→OVS push is failing silently.")
    elif isinstance(ovs_pkts, int) and ovs_pkts > onos_pkts:
        print(f"  ⚠️ CONTROLLER SYNC LAG: OVS={ovs_pkts} > ONOS={onos_pkts}")
        print("     Packets ARE being dropped by OVS, but ONOS hasn't fetched the updated counters.")
        print("     This is a statistics polling interval issue, NOT a matching failure.")
    elif isinstance(ovs_pkts, int) and ovs_pkts == 0 and onos_pkts == 0:
        print("  ❌ RULE NOT MATCHING: Both OVS and ONOS report 0 packets.")
        print("     The traffic is NOT traversing the switch port where this rule is installed.")
        print("     Most likely cause: traffic is generated outside the Mininet datapath.")
    else:
        print(f"  ✅ SYNCHRONIZED: ONOS={onos_pkts} OVS={ovs_pkts} — counters match.")

if __name__ == "__main__":
    main()
