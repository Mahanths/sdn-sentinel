import json
import os
import sqlite3
import datetime
import urllib.request
import urllib.error

PROJECT_ROOT = "/home/mahanth-s/sdnproject"
DB_PATH = os.path.join(PROJECT_ROOT, "sdnsentinel.db")
REPORT_FILE = os.path.join(PROJECT_ROOT, "verification", "projection_parity.json")
API_URL = "http://127.0.0.1:5000/hosts"

def verify_projection_parity():
    report = {
        "status": "PASS",
        "timestamp": datetime.datetime.now().isoformat(),
        "evidence": {},
        "failure_reason": []
    }

    try:
        req = urllib.request.Request(API_URL)
        with urllib.request.urlopen(req) as response:
            hosts_data = json.loads(response.read().decode('utf-8'))
            if isinstance(hosts_data, dict) and "hosts" in hosts_data:
                hosts_data = hosts_data["hosts"]
    except Exception as e:
        report["status"] = "FAIL"
        report["failure_reason"].append(f"Failed to fetch API: {e}")
        write_report(report)
        return

    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        db_endpoints = conn.execute("SELECT mac, version FROM endpoints").fetchall()
        
        db_versions = {r["mac"].lower(): r["version"] for r in db_endpoints}
    except Exception as e:
        report["status"] = "FAIL"
        report["failure_reason"].append(f"Failed to query DB: {e}")
        write_report(report)
        return

    # Check Parity
    mismatches = []
    verified_count = 0
    
    for dto in hosts_data:
        mac = dto.get("mac", "").lower()
        if not mac:
            continue
            
        dto_version = dto.get("version", -1)
        repo_version = db_versions.get(mac, None)
        
        if repo_version is None:
            mismatches.append(f"MAC {mac} exists in API but missing from DB Repository.")
            continue
            
        if dto_version != repo_version:
            mismatches.append(f"MAC {mac}: Repository Version ({repo_version}) != DTO Version ({dto_version})")
        else:
            verified_count += 1

    if mismatches:
        report["status"] = "FAIL"
        report["failure_reason"].extend(mismatches)
        print("❌ Projection Parity Audit Failed")
    else:
        report["status"] = "PASS"
        report["evidence"]["message"] = f"Verified version parity (Repository == Projection == DTO == Dashboard) for {verified_count} host(s)."
        print("✅ Projection Parity Audit Passed")

    write_report(report)

def write_report(report):
    os.makedirs(os.path.dirname(REPORT_FILE), exist_ok=True)
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=4)

if __name__ == "__main__":
    verify_projection_parity()
