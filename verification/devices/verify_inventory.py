#!/usr/bin/env python3
"""
SDN Sentinel — Phase 3 Verification: Device Inventory & Filtering
verification/devices/verify_inventory.py

Read-only. No side effects. Safe to run repeatedly.
Never modifies ONOS, OVS, database, config, or services.
Writes timestamped report to verification/reports/.
"""

import os
import sys
import json
import sqlite3
import urllib.request
import urllib.error
from datetime import datetime
from typing import Dict, Any, List, Tuple, Set, Optional

_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
sys.path.insert(0, _PROJECT_ROOT)

REPORTS_DIR = os.path.join(_PROJECT_ROOT, "verification", "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

KNOWN_MACS = {
    "ea:56:04:c1:31:3b",
    "6e:8c:20:2a:6f:11",
    "50:d4:f7:72:be:cd",
    "bc:c7:da:20:25:48"
}

def fetch_json(url: str, auth: Optional[Tuple[str, str]] = None, timeout: int = 4) -> Tuple[int, Any, str]:
    try:
        req = urllib.request.Request(url)
        if auth:
            import base64
            auth_str = base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
            req.add_header("Authorization", f"Basic {auth_str}")
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8", errors="replace")), "OK"
    except Exception as e:
        return 0, None, str(e)

def main():
    timestamp_str = datetime.now().strftime("%Y-%m-%d_%H-%M")
    report_file = os.path.join(REPORTS_DIR, f"{timestamp_str}_devices.txt")
    
    lines: List[str] = []
    def log(msg: str = ""):
        print(msg)
        lines.append(msg)
        
    log("====================================================================")
    log("  SDN SENTINEL — Phase 3: Device Inventory & Filtering Verification")
    log("  Read-only. No side effects. Safe to run repeatedly.")
    log(f"  Report File: verification/reports/{os.path.basename(report_file)}")
    log("====================================================================\n")
    
    results: List[Tuple[str, str, str]] = [] # (Name, Status, Detail)
    
    # 1. Check ONOS hostprovider Application Status
    onos_auth = ("onos", "rocks")
    status_code, app_body, err = fetch_json("http://localhost:8181/onos/v1/applications/org.onosproject.hostprovider", auth=onos_auth)
    if status_code == 200 and isinstance(app_body, dict):
        state = app_body.get("state", "UNKNOWN")
        results.append(("ONOS Host Provider Application", "PASS" if state == "ACTIVE" else "FAIL", f"state={state}"))
    else:
        results.append(("ONOS Host Provider Application", "FAIL", f"Failed to query ONOS API: HTTP {status_code} ({err})"))
        
    # 2. Check ONOS Discovered Hosts
    status_code, hosts_body, err = fetch_json("http://localhost:8181/onos/v1/hosts", auth=onos_auth)
    onos_macs: Set[str] = set()
    if status_code == 200 and isinstance(hosts_body, dict):
        hosts_list = hosts_body.get("hosts", [])
        for h in hosts_list:
            mac = h.get("mac", "").lower().strip()
            if mac:
                onos_macs.add(mac)
        results.append(("ONOS Discovered Hosts Count", "PASS" if len(onos_macs) > 0 else "WARNING", f"Discovered {len(onos_macs)} unique MAC(s) in ONOS"))
        
        # Check known MACs presence
        found_known = KNOWN_MACS.intersection(onos_macs)
        missing_known = KNOWN_MACS - onos_macs
        if len(found_known) == len(KNOWN_MACS):
            results.append(("ONOS Known Physical MACs Discovery", "PASS", f"All {len(KNOWN_MACS)} known physical MACs found in ONOS"))
        elif len(found_known) > 0:
            results.append(("ONOS Known Physical MACs Discovery", "WARNING", f"Found {len(found_known)}/{len(KNOWN_MACS)} known MACs (Missing: {', '.join(missing_known)})"))
        else:
            results.append(("ONOS Known Physical MACs Discovery", "WARNING", f"0/{len(KNOWN_MACS)} known physical MACs discovered in ONOS yet"))
    else:
        results.append(("ONOS Discovered Hosts Count", "FAIL", f"Failed to query ONOS /hosts: HTTP {status_code} ({err})"))
        results.append(("ONOS Known Physical MACs Discovery", "UNKNOWN", "Cannot check without ONOS hosts response"))

    # 3. Check Backend API /hosts & /sdn/devices Enrolled Inventory
    status_code, be_hosts_body, _ = fetch_json("http://localhost:5000/hosts")
    status_code_dev, be_dev_body, _ = fetch_json("http://localhost:5000/sdn/devices")
    
    be_macs: Set[str] = set()
    be_host_count = 0
    be_dev_count = 0
    be_hosts_list = []
    
    if status_code == 200:
        if isinstance(be_hosts_body, list):
            be_hosts_list = be_hosts_body
        elif isinstance(be_hosts_body, dict):
            be_hosts_list = be_hosts_body.get("hosts", [])
        be_host_count = len(be_hosts_list)
        for h in be_hosts_list:
            mac = h.get("mac", "") or h.get("mac_address", "") or h.get("device_id", "")
            mac = str(mac).lower().strip()
            if mac and not mac.startswith("of:") and not mac.startswith("ip-"):
                be_macs.add(mac)
        results.append(("Backend /hosts Endpoint", "PASS", f"Returned {be_host_count} total host records ({len(be_macs)} unique MACs)"))
    else:
        results.append(("Backend /hosts Endpoint", "FAIL", f"Failed to query http://localhost:5000/hosts (HTTP {status_code})"))
        
    if status_code_dev == 200:
        be_dev_list = be_dev_body if isinstance(be_dev_body, list) else (be_dev_body.get("devices", []) if isinstance(be_dev_body, dict) else [])
        be_dev_count = len(be_dev_list)
        results.append(("Backend /sdn/devices Endpoint", "PASS", f"Returned {be_dev_count} total switch records"))
    else:
        results.append(("Backend /sdn/devices Endpoint", "FAIL", f"Failed to query http://localhost:5000/sdn/devices (HTTP {status_code_dev})"))

    # 4. ONOS vs Backend Discrepancy Check
    if status_code == 200 and len(onos_macs) > 0:
        missing_in_be = onos_macs - be_macs
        if not missing_in_be:
            results.append(("ONOS vs Backend Inventory Sync", "PASS", f"All {len(onos_macs)} ONOS discovered MACs are registered in Backend API"))
        else:
            results.append(("ONOS vs Backend Inventory Sync", "WARNING", f"Discrepancy: {len(missing_in_be)} ONOS MAC(s) missing in Backend API ({', '.join(missing_in_be)})"))
    elif len(onos_macs) == 0:
        results.append(("ONOS vs Backend Inventory Sync", "PASS", "No ONOS hosts to sync (both empty/warmup)"))
    else:
        results.append(("ONOS vs Backend Inventory Sync", "UNKNOWN", "Cannot compare without ONOS and Backend responses"))

    # 5. SQLite Database Persistence Check (hosts table)
    db_path = os.path.join(_PROJECT_ROOT, "sdnsentinel.db")
    if not os.path.exists(db_path):
        db_path = os.path.join(_PROJECT_ROOT, "sdn_sentinel.db")
    db_macs: Set[str] = set()
    if os.path.exists(db_path):
        try:
            conn = sqlite3.connect(db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT mac, lifecycle_state, trust_score, entity_type FROM hosts")
            rows = cursor.fetchall()
            conn.close()
            
            for row in rows:
                mac = str(row[0] or "").lower().strip()
                if mac and not mac.startswith("of:") and not mac.startswith("ip-"):
                    db_macs.add(mac)
                    
            results.append(("SQLite Database Persistence", "PASS", f"Found {len(rows)} rows in 'hosts' table ({len(db_macs)} unique MACs in {os.path.basename(db_path)})"))
            
            # Compare DB vs Backend in-memory
            if status_code == 200:
                diff_be_db = be_macs ^ db_macs
                if not diff_be_db:
                    results.append(("Memory vs SQL Database Sync", "PASS", f"In-memory Backend MACs exactly match SQLite database ({len(db_macs)} MACs)"))
                else:
                    results.append(("Memory vs SQL Database Sync", "WARNING", f"State Drift: {len(diff_be_db)} MAC(s) differ between Memory and SQL ({', '.join(diff_be_db)})"))
            else:
                results.append(("Memory vs SQL Database Sync", "UNKNOWN", "Cannot compare without Backend response"))
        except Exception as e:
            results.append(("SQLite Database Persistence", "FAIL", f"Database query error: {e}"))
            results.append(("Memory vs SQL Database Sync", "UNKNOWN", "Database error"))
    else:
        results.append(("SQLite Database Persistence", "WARNING", f"Database file not found at {db_path} (in-memory only?)"))
        results.append(("Memory vs SQL Database Sync", "UNKNOWN", "No database file"))

    # 6. Deduplication Check
    if status_code == 200:
        seen_macs = set()
        dups = set()
        for h in be_hosts_list:
            m = h.get("mac", "") or h.get("mac_address", "") or h.get("device_id", "")
            m = str(m).lower().strip()
            if m and not m.startswith("of:") and not m.startswith("ip-"):
                if m in seen_macs:
                    dups.add(m)
                seen_macs.add(m)
        if not dups:
            results.append(("Host Deduplication Integrity", "PASS", "0 duplicate MAC addresses in Backend canonical inventory"))
        else:
            results.append(("Host Deduplication Integrity", "FAIL", f"Found {len(dups)} duplicate MAC(s) in canonical inventory: {', '.join(dups)}"))
    else:
        results.append(("Host Deduplication Integrity", "UNKNOWN", "Cannot check deduplication without Backend response"))

    # Print Summary Table
    log("\n  ── Verification Results ──")
    counts = {"PASS": 0, "WARNING": 0, "FAIL": 0, "UNKNOWN": 0}
    for name, status, detail in results:
        counts[status] = counts.get(status, 0) + 1
        icon = "✅" if status == "PASS" else ("⚠️" if status == "WARNING" else ("❌" if status == "FAIL" else "❓"))
        dots = "." * (42 - len(name))
        log(f"  {name} {dots} {icon} {status:<7}  {detail}")
        
    log("\n====================================================================")
    log(f"  Overall Summary: PASS : {counts['PASS']} | WARNING : {counts['WARNING']} | FAIL : {counts['FAIL']} | UNKNOWN : {counts['UNKNOWN']}")
    log("====================================================================\n")
    
    try:
        with open(report_file, "w") as rf:
            rf.write("\n".join(lines) + "\n")
        log(f"[*] Report successfully saved to: {report_file}")
    except Exception as e:
        log(f"[!] Failed to save report: {e}")

if __name__ == "__main__":
    main()
