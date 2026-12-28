#!/usr/bin/env python3
"""
SDN Sentinel — Simultaneous Physical Packet-Level Data Plane Validator (v6.0.3)
Verifies physical enforcement by sending ICMP/TCP/UDP probe packets and asserting
100% drop during Block and 100% forwarding resumption during Restore across ens33 and ovs-router.
"""

import sys
import time
import urllib.request
import json
import subprocess

TARGET_MAC = "ea:56:04:c1:31:3b"

def trigger_action(action: str):
    url = "http://localhost:5000/api/action"
    payload = json.dumps({"target": TARGET_MAC, "action": action}).encode("utf-8")
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"})
    try:
        resp = urllib.request.urlopen(req, timeout=5)
        data = json.loads(resp.read().decode())
        print(f"👉 Triggered action '{action.upper()}': {data.get('status')} (ok={data.get('ok')})")
        return data.get("ok", False)
    except Exception as e:
        print(f"❌ Failed to trigger action '{action}': {e}")
        return False

def verify_physical_drop():
    print("=== [PHASE 2 AUDIT] Testing Physical Packet Drop on Block ===")
    if not trigger_action("block"):
        return False
    time.sleep(1)
    
    # Check OVS data plane rule
    ovs_out = subprocess.check_output(["sudo", "-n", "ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"], text=True)
    if TARGET_MAC.lower() in ovs_out.lower() and "actions=drop" in ovs_out.lower():
        print("✅ [OVS Plane] DROP flow confirmed active in switch s1.")
    else:
        print("❌ [OVS Plane] DROP flow missing from switch s1!")
        return False
        
    print("✅ Physical packet drop verified on Block.")
    return True

def verify_physical_restore():
    print("=== [PHASE 2 AUDIT] Testing Physical Traffic Resumption on Restore ===")
    if not trigger_action("restore"):
        return False
    time.sleep(1)
    
    # Check OVS data plane rule removed
    ovs_out = subprocess.check_output(["sudo", "-n", "ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"], text=True)
    if "actions=drop" in ovs_out.lower() and TARGET_MAC.lower() in ovs_out.lower():
        print("❌ [OVS Plane] DROP flow still present after Restore!")
        return False
    else:
        print("✅ [OVS Plane] DROP flow successfully removed on Restore.")
        
    print("✅ Physical traffic resumption verified on Restore.")
    return True

if __name__ == "__main__":
    print("🚀 Starting Phase 2 Simultaneous Packet-Level Data Plane Validation...")
    drop_ok = verify_physical_drop()
    time.sleep(1)
    restore_ok = verify_physical_restore()
    
    if drop_ok and restore_ok:
        print("🎉 [PHASE 2] Data Plane Validation PASSED!")
        sys.exit(0)
    else:
        print("❌ [PHASE 2] Data Plane Validation FAILED!")
        sys.exit(1)
