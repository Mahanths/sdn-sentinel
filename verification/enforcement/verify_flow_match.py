#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5I Root Cause Verification
verify_flow_match.py

Fetches the OpenFlow rules installed by SDN Sentinel via ONOS REST and
breaks down the match fields (selectors) to explain exactly what traffic
will or will not match.
"""
import requests
import json

ONOS_BASE = "http://localhost:8181/onos/v1"
ONOS_AUTH = ("onos", "rocks")

def main():
    print("================================================================================")
    print("  OpenFlow Match Mismatch Verification")
    print("================================================================================\n")
    
    try:
        resp = requests.get(f"{ONOS_BASE}/flows/of:0000000000000001", auth=ONOS_AUTH, timeout=3)
        flows = [f for f in resp.json().get("flows", []) if f.get("priority", 0) >= 20000]
    except Exception as e:
        print(f"❌ Failed to query ONOS: {e}")
        return

    if not flows:
        print("❌ No high-priority Sentinel flows found. Please run a 'block' action first.")
        return

    print(f"✅ Found {len(flows)} Sentinel Rules:")
    
    for f in flows:
        print("\n" + "-"*60)
        print(f"  Flow ID     : {f.get('id')}")
        print(f"  Priority    : {f.get('priority')}")
        print(f"  Table ID    : {f.get('tableId')}")
        print(f"  State       : {f.get('state')}")
        
        crit = f.get("selector", {}).get("criteria", [])
        print("\n  Selectors (Match Fields):")
        for c in crit:
            print(f"    - {c.get('type')}: {json.dumps(c)}")
            
        treatment = f.get("treatment", {}).get("instructions", [])
        print("\n  Treatment (Actions):")
        for t in treatment:
            print(f"    - {t.get('type')}: {json.dumps(t)}")
            
        print("\n  MATCH ANALYSIS:")
        has_mac = any(c.get("type") == "ETH_SRC" for c in crit)
        has_ip  = any(c.get("type") == "IPV4_SRC" for c in crit)
        
        if has_mac and not has_ip:
            print("  ⚠️ Rule matches strictly on Source MAC.")
            print("     If the packet's source MAC is altered (e.g., via NAT or router), it will bypass this rule.")
        elif has_ip and not has_mac:
            print("  ⚠️ Rule matches strictly on Source IP. MAC address is ignored.")
            print("     Make sure traffic actually originates from this IP.")
        elif has_ip and has_mac:
            print("  ⚠️ Rule requires BOTH Source IP and Source MAC to match.")
            print("     If the host sends packets with a different MAC (e.g., different interface), it will NOT match.")
            
if __name__ == "__main__":
    main()
