#!/usr/bin/env python3
"""
verify_openflow_selector.py
Dumps the exact OpenFlow selector for the target device from ONOS REST.
"""
import requests
import json

ONOS_BASE = "http://localhost:8181/onos/v1"
ONOS_AUTH = ("onos", "rocks")
TARGET_IP = "10.10.10.103"

def main():
    print(f"================================================================================")
    print(f"  OpenFlow Selector Dump for {TARGET_IP}")
    print(f"================================================================================\n")
    
    try:
        resp = requests.get(f"{ONOS_BASE}/flows/of:0000000000000001", auth=ONOS_AUTH, timeout=3)
        flows = resp.json().get("flows", [])
    except Exception as e:
        print(f"❌ Failed to query ONOS: {e}")
        return

    found = False
    for f in flows:
        if f.get("priority", 0) >= 20000:
            crit = f.get("selector", {}).get("criteria", [])
            for c in crit:
                if c.get("type") == "IPV4_SRC" and c.get("ip", "").split('/')[0] == TARGET_IP:
                    found = True
                    print(f"Device ID : {f.get('deviceId')}")
                    print(f"Table ID  : {f.get('tableId')}")
                    print(f"Cookie    : {hex(int(f.get('cookie', 0)))}")
                    print(f"Priority  : {f.get('priority')}")
                    print(f"Timeout   : {f.get('timeout')}")
                    print(f"Duration  : {f.get('life')}")
                    print(f"\nMatch Fields:")
                    for match in crit:
                        print(f"  {json.dumps(match)}")
                    print(f"\nActions:")
                    for t in f.get("treatment", {}).get("instructions", []):
                        print(f"  {json.dumps(t)}")
                    print("\n" + "-"*80 + "\n")
                    break

    if not found:
        print(f"❌ No high-priority Sentinel rules found for {TARGET_IP}.")

if __name__ == "__main__":
    main()
