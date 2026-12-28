import sqlite3
import json
import os
import datetime
import urllib.request
import time

DB_PATH = "test_sdnsentinel.db"
REPORT_PATH = "verification/mutation_audit.json"
API_BASE = "http://127.0.0.1:8000"

def get_db_version(mac: str):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT version FROM endpoints WHERE mac=?", (mac,))
    row = cursor.fetchone()
    conn.close()
    if row:
        return row[0]
    return None

def trigger_mutation(mac: str):
    data = json.dumps({"mac": mac, "ip": "10.10.10.50", "vendor": "Test Vendor"}).encode('utf-8')
    req = urllib.request.Request("http://127.0.0.1:5000/enroll-device", data=data, headers={'Content-Type': 'application/json'}, method='POST')
    try:
        with urllib.request.urlopen(req) as response:
            print("API response:", response.read().decode())
    except Exception as e:
        print("API error:", e)

def write_report(status, reason, evidence):
    report = {
        "status": status,
        "timestamp": datetime.datetime.utcnow().isoformat(),
        "evidence": evidence,
        "failure_reason": reason
    }
    with open(REPORT_PATH, "w") as f:
        json.dump(report, f, indent=4)
    print(f"[{status}] Mutation Audit - {reason}")
    print(json.dumps(report, indent=4))

def main():
    mac = "00:11:22:33:44:55"
    
    # 1. Get initial version
    version_before = get_db_version(mac)
    if version_before is None:
        print(f"Test device {mac} not found, inserting mock device.")
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("INSERT INTO endpoints (mac, ip, version, trust_score, lifecycle_state, enforcement_state) VALUES (?, ?, ?, ?, ?, ?)", (mac, "192.168.1.100", 1, 70.0, "initializing", "normal"))
        conn.commit()
        conn.close()
        version_before = 1
        
    print(f"Initial Version for {mac}: {version_before}")
        
    # 2. Trigger enforcement (by changing DB trust_score)
    print("Mutating trust_score to 10.0...")
    trigger_mutation(mac)
    
    # 3. Wait for FSM to pick it up and enforce
    print("Waiting 2 seconds for FSM Reconcile Loop...")
    time.sleep(2)
    
    # 4. Get final version
    version_after = get_db_version(mac)
    print(f"Final Version for {mac}: {version_after}")
    
    # 5. Check exactly one write per transaction
    evidence = {
        "mac_address": mac,
        "version_before": version_before,
        "version_after": version_after,
        "difference": version_after - version_before if version_after else None
    }
    
    if version_after is None:
        write_report("FAIL", ["Test device deleted?"], evidence)
    elif version_after == version_before:
        write_report("FAIL", ["FSM did not increment version (No mutation detected)."], evidence)
    elif version_after - version_before != 1:
        write_report("FAIL", [f"Single Writer violation. Expected +1 version change, got +{version_after - version_before}"], evidence)
    else:
        write_report("PASS", [], evidence)

if __name__ == "__main__":
    main()
