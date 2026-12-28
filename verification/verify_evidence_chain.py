import json
import os
import sqlite3
import datetime
import urllib.request
import urllib.error
import time
import subprocess

PROJECT_ROOT = "/home/mahanth-s/sdnproject"
DB_PATH = os.path.join(PROJECT_ROOT, "sdnsentinel.db")
JOURNAL_PATH = os.path.join(PROJECT_ROOT, "enforcement_journal.json")
REPORT_FILE = os.path.join(PROJECT_ROOT, "verification", "evidence_chain.json")
API_ENFORCE = "http://127.0.0.1:5000/sdn/enforce"

def run_cmd(cmd):
    try:
        return subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT).decode('utf-8')
    except Exception as e:
        return str(e)

def verify_evidence_chain():
    report = {
        "status": "FAIL",
        "timestamp": datetime.datetime.now().isoformat(),
        "evidence": {},
        "failure_reason": []
    }
    
    # 1. Trigger Enforcement (Repository Mutation)
    target_mac = "00:11:22:33:44:55"
    target_ip = "10.0.0.2"
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.execute("INSERT OR IGNORE INTO endpoints (mac, ip, trust_score, lifecycle_state, version) VALUES (?, ?, ?, ?, ?)", (target_mac, target_ip, 100.0, "active", 1))
        # Trigger block by lowering trust to 10.0
        conn.execute("UPDATE endpoints SET trust_score=10.0, version=version+1 WHERE mac=?", (target_mac,))
        conn.commit()
    except Exception as e:
        report["failure_reason"].append(f"Failed to trigger via DB: {e}")
        write_report(report)
        return
        
    print(f"✅ V1 Repository Mutated (trust_score=10.0) to trigger FSM")
    
    # Wait for FSM reconcile loop (runs every 1-20 seconds)
    print("⏳ Waiting for FSM Reconcile Loop & ONOS propagation (30 seconds)...")
    time.sleep(30) 
    
    # 2. Execution ID Generated & Execution Journal
    tx_id = None
    if os.path.exists(JOURNAL_PATH):
        with open(JOURNAL_PATH, "r") as f:
            journal_data = json.load(f)
            # Find most recent entry for this mac
            for entry in reversed(journal_data):
                if entry.get("mac") == target_mac and entry.get("action") == "blocked":
                    tx_id = entry.get("tx_id")
                    break
    if not tx_id:
        report["failure_reason"].append("tx_id not found in Execution Journal (FSM did not trigger).")
        write_report(report)
        return
    else:
        report["evidence"]["tx_id"] = tx_id
        print(f"✅ V2 Execution Journal Updated (tx_id: {tx_id})")
        
    # 3. ONOS App log (simulated verification via API since we don't have direct log access here, or we can check api_server logs)
    # Actually, we can check `enforcement_history` DB table which is populated by ONOS response.
    onos_found = False
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        eh = conn.execute("SELECT * FROM enforcement_history WHERE tx_id=?", (tx_id,)).fetchone()
        if eh:
            onos_found = True
    except Exception:
        pass
    
    if not onos_found:
        report["failure_reason"].append("tx_id not found in ONOS enforcement history.")
    else:
        print(f"✅ V3 ONOS App Execution Verified")
        
    # 4. OVS verification
    ovs_dump = run_cmd("sudo ovs-ofctl dump-flows s1")
    if target_mac.lower() not in ovs_dump.lower() or "drop" not in ovs_dump.lower():
        report["failure_reason"].append("OVS Drop rule not found for target MAC.")
    else:
        print(f"✅ V4 OVS FlowRuleService Verified")
        
    # 5. Repository Commit
    commit_version = None
    try:
        ep = conn.execute("SELECT version FROM endpoints WHERE mac=?", (target_mac,)).fetchone()
        if ep:
            commit_version = ep["version"]
    except:
        pass
        
    if commit_version is None:
        report["failure_reason"].append("Repository Commit Version not found.")
    else:
        print(f"✅ V5 Repository Commit Verified (Version: {commit_version})")
        
    # 6. Projection DTO / Dashboard
    dto_found = False
    try:
        req = urllib.request.Request("http://127.0.0.1:5000/hosts")
        with urllib.request.urlopen(req) as response:
            hosts_data = json.loads(response.read().decode('utf-8'))
            for h in hosts_data.get("hosts", []):
                if h.get("mac", "").lower() == target_mac.lower():
                    if h.get("version") == commit_version:
                        dto_found = True
                    break
    except:
        pass
        
    if not dto_found:
        report["failure_reason"].append("Projection DTO parity broken for tx_id.")
    else:
        print(f"✅ V6 Projection DTO & Dashboard Render Version Verified")

    if not report["failure_reason"]:
        report["status"] = "PASS"
        report["evidence"]["message"] = "End-to-End Evidence Chain verified successfully."
        print("\n✅ End-to-End Evidence Chain Verification Passed!")
    else:
        print("\n❌ End-to-End Evidence Chain Verification Failed!")
        
    write_report(report)

def write_report(report):
    os.makedirs(os.path.dirname(REPORT_FILE), exist_ok=True)
    with open(REPORT_FILE, "w") as f:
        json.dump(report, f, indent=4)

if __name__ == "__main__":
    verify_evidence_chain()
