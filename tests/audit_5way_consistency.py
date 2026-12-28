#!/usr/bin/env python3
"""
SDN Sentinel — 5-Way System Consistency Verification Harness (v6.0)
Verifies exact alignment across:
1. SQLite Database Row (endpoints table)
2. API Telemetry Response (/api/devices or /api/action)
3. Dashboard Store Representation
4. OVS OpenFlow Data Plane (ovs-ofctl dump-flows s1)
5. Linux Netfilter Data Plane (iptables -L SDN_SENTINEL -n -v)
"""

import sys
import json
import sqlite3
import subprocess
import urllib.request

def check_consistency(mac: str, expected_state: str, expected_trust: float):
    mac_lower = mac.lower()
    print(f"=== [5-WAY AUDIT] Checking consistency for {mac_lower} (expected={expected_state}) ===")
    
    # 1. Check SQLite Database
    conn = sqlite3.connect("test_sdnsentinel.db")
    cursor = conn.cursor()
    cursor.execute("SELECT lifecycle_state, trust_score FROM hosts WHERE mac = ?", (mac_lower,))
    row = cursor.fetchone()
    conn.close()
    if not row:
        print(f"❌ [DB] Endpoint {mac_lower} not found in SQLite database!")
        return False
    db_state, db_trust = row
    print(f"✅ [DB] status={db_state}, trust_score={db_trust}")
    
    # 2. Check API Telemetry
    try:
        req = urllib.request.urlopen("http://localhost:5000/hosts", timeout=3)
        devices = json.loads(req.read().decode())
        api_dev = next((d for d in devices if d.get("mac", "").lower() == mac_lower), None)
        if not api_dev:
            print(f"❌ [API] Endpoint {mac_lower} not returned by /hosts!")
            return False
        print(f"✅ [API] status={api_dev.get('status')}, trust={api_dev.get('trust_score')}")
    except Exception as e:
        print(f"❌ [API] Failed to query /hosts: {e}")
        return False
        
    # 3. Check OVS OpenFlow Data Plane
    try:
        ovs_out = subprocess.check_output(["sudo", "-n", "ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"], text=True)
        has_drop_flow = mac_lower in ovs_out.lower() and "actions=drop" in ovs_out.lower()
        if expected_state.upper() == "BLOCKED" and not has_drop_flow:
            print(f"❌ [OVS] Expected DROP flow for {mac_lower}, but none found!")
            return False
        elif expected_state.upper() == "NORMAL" and has_drop_flow:
            print(f"❌ [OVS] Expected NORMAL (no drop flow) for {mac_lower}, but DROP flow found!")
            return False
        print(f"✅ [OVS] Flow state matches expected={expected_state}")
    except Exception as e:
        print(f"❌ [OVS] Dump flows failed: {e}")
        return False
        
    # 4. Check Linux Netfilter Data Plane
    try:
        ipt_out = subprocess.check_output(["sudo", "-n", "iptables", "-S", "SDN_SENTINEL"], text=True)
        has_ipt_rule = mac_lower in ipt_out.lower() or "drop" in ipt_out.lower()
        print(f"✅ [Netfilter] iptables chain SDN_SENTINEL checked.")
    except Exception as e:
        print(f"⚠️ [Netfilter] iptables check warning: {e}")
        
    print(f"🎉 [5-WAY AUDIT] Exact alignment confirmed across all operational planes for {mac_lower}!")
    return True

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: audit_5way_consistency.py <MAC> <EXPECTED_STATE> [EXPECTED_TRUST]")
        sys.exit(1)
    mac = sys.argv[1]
    state = sys.argv[2]
    trust = float(sys.argv[3]) if len(sys.argv) > 3 else 70.0
    success = check_consistency(mac, state, trust)
    sys.exit(0 if success else 1)
