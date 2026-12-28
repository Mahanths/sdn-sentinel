#!/usr/bin/env python3
"""
SDN Sentinel — Phase 5 Enforcement Verification
verification/enforcement/verify_enforcement.py

Read-only script to verify enforcement state and journal history via API endpoints.
Never modifies SDN state, OVS rules, or database records.
"""

import sys
import json
import urllib.request
import urllib.error

API_BASE = "http://localhost:5000"

def fetch_json(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return True, resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return False, e.code, str(e)
    except Exception as e:
        return False, 0, str(e)

def verify_enforcement():
    print("=" * 60)
    print("  SDN SENTINEL — PHASE 5 ENFORCEMENT AUDIT")
    print("  Read-only verification of enforcement journal & MAC state.")
    print("=" * 60)

    # 1. Check /admin/audit/log
    ok, status, data = fetch_json(f"{API_BASE}/admin/audit/log")
    if not ok:
        print(f"❌ FAIL: Could not fetch /admin/audit/log (HTTP {status}): {data}")
        return False
    
    audit_log = data.get("audit_log", [])
    print(f"✅ PASS: Retrieved audit log with {len(audit_log)} journal entries.")

    # 2. Check /hosts to find a sample MAC
    ok, status, hosts_data = fetch_json(f"{API_BASE}/hosts")
    sample_mac = "00:00:00:00:00:01"
    if ok and isinstance(hosts_data, list) and len(hosts_data) > 0:
        sample_mac = hosts_data[0].get("mac", sample_mac)
    elif ok and isinstance(hosts_data, dict) and len(hosts_data.get("hosts", [])) > 0:
        sample_mac = hosts_data["hosts"][0].get("mac", sample_mac)

    print(f"\n[*] Testing debug endpoint for MAC: {sample_mac}")

    # 3. Check /api/debug/enforcement/{mac}
    ok, status, enf_data = fetch_json(f"{API_BASE}/api/debug/enforcement/{sample_mac}")
    if not ok:
        print(f"❌ FAIL: Could not fetch /api/debug/enforcement/{sample_mac} (HTTP {status})")
        return False

    print(f"✅ PASS: Retrieved enforcement debug data:")
    print(f"    MAC Address    : {enf_data.get('mac')}")
    print(f"    Active Action  : {enf_data.get('active_action')}")
    print(f"    Journal History: {len(enf_data.get('journal_history', []))} records found for this MAC")

    print("\n" + "=" * 60)
    print("  Overall Phase 5 Enforcement Verification: PASS")
    print("=" * 60)
    return True

if __name__ == "__main__":
    success = verify_enforcement()
    sys.exit(0 if success else 1)
