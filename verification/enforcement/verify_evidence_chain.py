#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5M: End-to-End Evidence Chain
Traces an attack sequentially through all subsystems using a unique ID or target IP.
"""
import sys
import json
import sqlite3
import os

DB_PATH = "/home/mahanth-s/sdnproject/sdnsentinel.db"
JOURNAL_PATH = "/home/mahanth-s/sdnproject/enforcement_journal.json"
AUDIT_LOG = "/home/mahanth-s/sdnproject/logs/audit.log"
APP_LOG = "/home/mahanth-s/sdnproject/logs/app.log"

def header(title):
    print(f"\n{'='*80}")
    print(f"  {title}")
    print(f"{'='*80}")

def verify_evidence_chain(target_ip="10.10.10.1"):
    header("Phase 5M: End-to-End Evidence Chain Verification")
    print(f"Target IP: {target_ip}\n")
    
    # Trace steps
    print("1. Packet / Flow Aggregation (SQLite: flows)")
    flows = []
    mac = None
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        flow_rows = conn.execute("SELECT * FROM flows WHERE src_ip = ? ORDER BY timestamp DESC LIMIT 5", (target_ip,)).fetchall()
        for r in flow_rows:
            flows.append(dict(r))
            if not mac:
                mac = r["src_mac"]
    except Exception as e:
        print(f"  Error: {e}")
        
    if flows:
        print(f"  ✅ Found {len(flows)} recent flows. Last flow ID: {flows[0]['id']} | Anomaly: {flows[0]['anomaly_score']}")
    else:
        print("  ❌ No flows found. (Chain broken at Flow Extraction)")
        
    print("\n2. ML Inference (SQLite: flows / alerts)")
    alerts = []
    if mac:
        try:
            alert_rows = conn.execute("SELECT * FROM alerts WHERE mac = ? ORDER BY timestamp DESC LIMIT 3", (mac,)).fetchall()
            for r in alert_rows:
                alerts.append(dict(r))
        except Exception as e:
            pass
            
    if alerts:
        print(f"  ✅ Found {len(alerts)} alerts. Last alert: {alerts[0]['alert_type']} ({alerts[0]['severity']}) | TXID: {alerts[0].get('tx_id', 'N/A')}")
    else:
        print("  ❌ No alerts found. (Chain broken at ML Inference)")
        
    print("\n3. Trust Engine & Policy (SQLite: hosts)")
    trust = None
    enforce = None
    try:
        host_row = conn.execute("SELECT * FROM hosts WHERE ip = ?", (target_ip,)).fetchone()
        if host_row:
            trust = host_row["trust_score"]
            enforce = host_row["enforcement_state"]
    except Exception as e:
        pass
        
    if trust is not None:
        print(f"  ✅ Host state: Trust={trust:.1f}, Enforcement={enforce}")
    else:
        print("  ❌ Host not found. (Chain broken at Trust Engine)")
        
    print("\n4. Policy Queue & Execution (app.log)")
    queue_hits = []
    if os.path.exists(APP_LOG):
        try:
            with open(APP_LOG) as f:
                for line in f:
                    if (target_ip in line or (mac and mac in line)) and ("POLICY-QUEUE" in line or "ENFORCE-TRACE" in line or "EVIDENCE" in line):
                        queue_hits.append(line.strip())
        except: pass
        
    if queue_hits:
        print(f"  ✅ Found {len(queue_hits)} queue events. Last event:")
        print(f"     {queue_hits[-1]}")
    else:
        print("  ❌ No queue execution logs found. (Chain broken at Policy Queue)")
        
    print("\n5. ONOS & OVS Enforcement (enforcement_journal.json)")
    journal_hits = []
    if os.path.exists(JOURNAL_PATH):
        try:
            with open(JOURNAL_PATH) as f:
                j = json.load(f)
                journal_hits = [e for e in j if e.get("ip") == target_ip or e.get("mac") == target_ip]
        except: pass
        
    if journal_hits:
        print(f"  ✅ Found {len(journal_hits)} journal entries. Last action: {journal_hits[-1]['action']} ({journal_hits[-1]['status']})")
    else:
        print("  ❌ No journal entries found. (Chain broken at ONOS/OVS Integration)")
        
    print("\n6. Verification & Dashboard Sync (audit.log)")
    audit_hits = []
    if os.path.exists(AUDIT_LOG):
        try:
            with open(AUDIT_LOG) as f:
                audit_hits = [l.strip() for l in f if target_ip in l or (mac and mac in l)]
        except: pass
        
    if audit_hits:
        print(f"  ✅ Found {len(audit_hits)} audit logs. Last log:")
        print(f"     {audit_hits[-1]}")
    else:
        print("  ❌ No audit logs found. (Chain broken at Verification)")
        
    print("\nSubsystem  : Evidence Chain Integration")
    print("Expected   : Seamless trace across 6 subsystems")
    successes = sum(1 for x in [flows, alerts, trust is not None, queue_hits, journal_hits, audit_hits] if x)
    print(f"Observed   : Chain reached stage {successes} of 6")
    
    if successes == 6:
        print("Conclusion : Evidence Chain is COMPLETE and UNBROKEN.")
    else:
        print(f"Conclusion : Evidence Chain BROKEN at step {successes + 1}.")

if __name__ == "__main__":
    verify_evidence_chain()
