#!/usr/bin/env python3
import requests
import json
import os
import sys

# 1. Load active enforcement journal
journal_path = "/home/mahanth-s/sdnproject/enforcement_journal.json"
journal_entries = []
if os.path.exists(journal_path):
    try:
        with open(journal_path, "r") as f:
            journal_entries = json.load(f)
    except Exception as e:
        pass

# Find active blocks
active_blocks = {}
for entry in journal_entries:
    mac = (entry.get("mac") or "").lower().strip()
    ip = (entry.get("ip") or "").strip()
    action = (entry.get("action") or "").lower().strip()
    status = (entry.get("status") or "").lower().strip()
    
    target_keys = []
    if mac: target_keys.append(mac)
    if ip: target_keys.append(ip)
    for key in target_keys:
        if action in ("block", "isolate", "quarantine") and status == "success":
            active_blocks[key] = entry
        elif action in ("unblock", "allow", "reset") and status == "success":
            if key in active_blocks:
                del active_blocks[key]

# Query ONOS for all devices and their flow rules
try:
    dev_resp = requests.get("http://localhost:8181/onos/v1/devices", auth=("onos", "rocks"), timeout=5)
    if dev_resp.status_code != 200:
        print("Error connecting to ONOS: Status code", dev_resp.status_code)
        sys.exit(1)
    devices = dev_resp.json().get("devices", [])
except Exception as e:
    print(f"Error: {e}")
    sys.exit(1)

printed = []
for dev in devices:
    dev_id = dev.get("id")
    if not dev_id:
        continue
    try:
        flows_resp = requests.get(f"http://localhost:8181/onos/v1/flows/{dev_id}", auth=("onos", "rocks"), timeout=5)
        if flows_resp.status_code != 200:
            continue
        flows = flows_resp.json().get("flows", [])
    except Exception:
        continue

    for flow in flows:
        app_id = flow.get("appId", "")
        priority = flow.get("priority", 0)
        flow_id = flow.get("id")
        
        if priority >= 60000 or app_id == "org.onosproject.rest":
            criteria = flow.get("selector", {}).get("criteria", [])
            flow_mac = None
            flow_ip = None
            for crit in criteria:
                if crit.get("type") == "ETH_SRC":
                    flow_mac = (crit.get("mac") or "").lower().strip()
                elif crit.get("type") == "IPV4_SRC":
                    flow_ip = (crit.get("ip") or "").split("/")[0].strip()

            matched_entry = None
            if flow_mac and flow_mac in active_blocks:
                matched_entry = active_blocks[flow_mac]
            elif flow_ip and flow_ip in active_blocks:
                matched_entry = active_blocks[flow_ip]

            mac_val = flow_mac or (matched_entry.get("mac") if matched_entry else "Unknown")
            flow_id_val = flow_id
            reason_val = matched_entry.get("details") if matched_entry else "Unknown"
            installed_time_val = matched_entry.get("timestamp") if matched_entry else "Unknown"

            entry_key = (mac_val, flow_id_val)
            if entry_key not in printed:
                printed.append(entry_key)
                print(f"MAC: {mac_val}")
                print(f"Flow ID: {flow_id_val}")
                print(f"Reason: {reason_val}")
                print(f"Installed Time: {installed_time_val}")
                print("")
