#!/usr/bin/env python3
"""
verify_device_discovery.py
Queries ONOS REST API for all known OpenFlow devices.
Reports availability, reachability, role, last update, and channel ID
for of:0000000000000001.
"""
import requests, json

ONOS_BASE = "http://localhost:8181/onos/v1"
ONOS_AUTH = ("onos", "rocks")
TARGET_DPID = "of:0000000000000001"

def main():
    print("================================================================================")
    print("  verify_device_discovery.py — ONOS Device Discovery Status")
    print("================================================================================\n")

    try:
        resp = requests.get(f"{ONOS_BASE}/devices", auth=ONOS_AUTH, timeout=5)
        if resp.status_code != 200:
            print(f"❌ ONOS REST returned HTTP {resp.status_code}")
            return

        devices = resp.json().get("devices", [])
        print(f"Total devices known to ONOS: {len(devices)}\n")

        target_found = False
        for dev in devices:
            dpid = dev.get("id", "")
            avail = dev.get("available", False)
            role  = dev.get("role", "NONE")
            mfr   = dev.get("mfr", "")
            hw    = dev.get("hw", "")
            sw    = dev.get("sw", "")
            chassis = dev.get("chassisId", "")
            last_update = dev.get("lastUpdate", "N/A")

            marker = "👉" if dpid == TARGET_DPID else "  "
            status = "✅" if (dpid == TARGET_DPID and avail and role == "MASTER") else "❌"

            print(f"{marker} Device: {dpid}")
            print(f"     Available   : {avail}  {status}")
            print(f"     Role        : {role}")
            print(f"     ChassisId   : {chassis}")
            print(f"     Manufacturer: {mfr}")
            print(f"     HW/SW       : {hw} / {sw}")
            print(f"     Last Update : {last_update}")
            print()

            if dpid == TARGET_DPID:
                target_found = True

        if not target_found:
            print(f"❌ Target device {TARGET_DPID} NOT FOUND in ONOS.")
            print("   This confirms the OVS → ONOS handshake never completed.")

    except requests.exceptions.ConnectionError:
        print("❌ Cannot connect to ONOS REST API. Is the api server running?")
    except Exception as e:
        print(f"❌ Unexpected error: {e}")

if __name__ == "__main__":
    main()
