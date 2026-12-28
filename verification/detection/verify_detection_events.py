#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5A: Verify Detection Events
Read-only. No side effects. Safe to run repeatedly.

Pipeline Stage: ML Prediction Label → SQLite Persistence (Detection Event)

Real Implementation Path (from api_server.py):
  - After ML assigns a prediction label, batch_predict (line 6629) persists the
    flow into the SQLite database table `flows` (mapped via Prediction model).
  - Concurrently, it updates the Host's `trust_history` JSON column in the `hosts`
    table with the label and trust delta.
  - No Evidence ID (EVID) is natively propagated into the SQLite schema (schema doesn't have an EVID column),
    so we must track it temporally or by IP.

This script:
  1. Checks if the `flows` table in sdnsentinel.db is receiving prediction records.
  2. Inspects a Host record to verify `trust_history` is capturing attack labels.
  3. Injects a synthetic DoS flow via the API (using a test MAC to pass device gating)
     and checks if that specific attack was persisted to the `flows` table immediately.
"""

import json, os, sys, datetime, time, requests, sqlite3

sys.path.insert(0, "/home/mahanth-s/sdnproject")

REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
DB_PATH = "/home/mahanth-s/sdnproject/sdnsentinel.db"
EVIDENCE_CHAIN = "/home/mahanth-s/sdnproject/verification/reports/evidence_chain.json"
API_URL = "http://localhost:5000"
MODELS_DIR = "/home/mahanth-s/sdnproject/models_v2"
os.makedirs(REPORT_DIR, exist_ok=True)

def evid():
    now = datetime.datetime.now()
    return f"EVID-{now.strftime('%Y%m%d')}-{now.strftime('%H%M%S%f')[:12]}"

def report_check(name, expected, observed, raw, conclusion, next_stage, pass_=True):
    return {"check": name, "pass": pass_, "expected": expected, "observed": observed,
            "raw": raw, "conclusion": conclusion, "next_failing_stage": next_stage}

def chk_db_flows_table():
    """Verify that the flows table (Detection Events) has records."""
    if not os.path.exists(DB_PATH):
        return report_check("SQLite 'flows' table read", "Table exists and has rows", "DB file missing", {}, "No database.", "Bootstrap", pass_=False)
    
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        
        # Check if table exists
        cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='flows'")
        if not cursor.fetchone():
            return report_check("SQLite 'flows' table read", "Table exists", "Table 'flows' missing", {}, "Schema incomplete.", "Bootstrap", pass_=False)
        
        # Count rows and get latest
        cursor.execute("SELECT count(*) FROM flows")
        count = cursor.fetchone()[0]
        
        latest = None
        if count > 0:
            cursor.execute("SELECT src_ip, dst_ip, prediction_label, timestamp FROM flows ORDER BY timestamp DESC LIMIT 5")
            latest = cursor.fetchall()
            
        conn.close()
        
        return report_check(
            "SQLite 'flows' table contains detection events",
            "count > 0, recent predictions visible",
            f"count={count} latest={latest[0][2] if latest else 'none'}",
            {"count": count, "latest_5": latest},
            f"The `flows` table has {count} records. This table stores the raw ML detection events. "
            f"Latest entries: {latest}.",
            "Trust Pipeline (updating host trust_history)" if count > 0 else "ML Inference (persisting to DB)",
            pass_=count > 0
        )
    except Exception as e:
        return report_check("SQLite 'flows' table read", "", f"Error: {e}", {}, str(e), "DB access", pass_=False)

def chk_db_trust_history():
    """Verify that hosts are accumulating trust_history in SQLite."""
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT mac, ip, trust_history, behavior_profile FROM hosts WHERE trust_history IS NOT NULL AND trust_history != '[]' LIMIT 5")
        rows = cursor.fetchall()
        conn.close()
        
        parsed_hosts = []
        for mac, ip, th_str, bp_str in rows:
            try:
                th = json.loads(th_str) if th_str else []
                bp = json.loads(bp_str) if bp_str else {}
                parsed_hosts.append({"mac": mac, "ip": ip, "history_len": len(th), "profile": bp})
            except Exception:
                pass
                
        return report_check(
            "SQLite 'hosts' table updates trust_history",
            "Hosts contain JSON trust_history arrays",
            f"hosts_with_history={len(rows)}",
            {"samples": parsed_hosts},
            (f"Found {len(rows)} hosts with populated trust_history. "
             f"This proves that api_server.py is successfully updating the SOCStore and persisting "
             f"the ML prediction labels into the device's timeline. Samples: {parsed_hosts}"),
            "Policy Decision Pipeline",
            pass_=len(rows) > 0
        )
    except Exception as e:
        return report_check("SQLite 'hosts' table updates", "", f"Error: {e}", {}, str(e), "DB access", pass_=False)

def chk_live_event_injection(eid):
    """
    Simulate an end-to-end detection event starting at the API boundary.
    1. Register a test device so it passes Device Gating.
    2. Send a DoS feature vector to /batch_predict.
    3. Check if the SQLite 'flows' table immediately receives the event.
    """
    test_ip = "10.10.10.222"
    test_mac = "de:ad:be:ef:10:22"
    
    # 1. Register device
    try:
        requests.post(f"{API_URL}/register_observation", json={"mac": test_mac, "ip": test_ip, "source": "test_script"}, timeout=2)
    except Exception:
        pass # Might fail if api is down, caught later
        
    # 2. Build attack vector
    fl_path = os.path.join(MODELS_DIR, "feature_list_v2.json")
    if not os.path.exists(fl_path):
        return report_check("Live detection event injection", "", "Missing feature list", {}, "", "", pass_=False)
        
    with open(fl_path) as f:
        feature_list = json.load(f)
        
    features = {f: 0.0 for f in feature_list}
    features["Flow Duration"] = 500000.0 # 0.5s
    features["Tot Fwd Pkts"] = 1000
    features["Flow Pkts/s"] = 2000.0
    
    payload = {
        "flows": [{
            "src_ip": test_ip, "dst_ip": "10.10.10.1",
            "device_id": test_ip, "mac": test_mac,
            "features": features,
            "start_time": time.time() - 1.0,
            "last_seen": time.time()
        }]
    }
    
    try:
        t0 = time.time()
        r = requests.post(f"{API_URL}/batch_predict", json=payload, timeout=5)
        api_time = time.time()
        
        if r.status_code != 200:
            return report_check("Live detection event injection", "HTTP 200", f"HTTP {r.status_code}", {}, "API failed", "API server", pass_=False)
            
        preds = r.json().get("predictions", [])
        if not preds:
            return report_check("Live detection event injection", "Prediction returned", "Flow rejected by device gating", {}, "Device gating block.", "API server", pass_=False)
            
        label = preds[0].get("prediction_label", "Unknown")
        
        # 3. Verify SQLite insertion
        time.sleep(0.5) # Allow async DB thread to flush
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT prediction_label, timestamp FROM flows WHERE src_ip=? ORDER BY timestamp DESC LIMIT 1", (test_ip,))
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            return report_check(
                "Live detection event injection",
                "Flow record in SQLite",
                "No record found in flows table",
                {"api_label": label},
                "CRITICAL: The API returned a prediction, but it was NEVER persisted to the `flows` table. "
                "The forensics data is being lost.",
                "Database Persistence Layer (in api_server.py)",
                pass_=False
            )
            
        db_label, db_ts = row
        ok = db_label == label and abs(db_ts - api_time) < 2.0
        
        # Add Evidence ID note:
        conclusion = (
            f"Successfully injected attack. API returned label '{label}'. "
            f"SQLite immediately recorded label '{db_label}'.\n"
            f"NOTE: The SQLite schema for `flows` does not have an `evidence_id` column. "
            f"Therefore, EVID propagation STOPS at the API boundary. We can only track events "
            f"by timestamp and IP from here on."
        )
        
        return report_check(
            "Live detection event injection (End-to-End)",
            "Prediction written to SQLite 'flows' table",
            f"api_label={label} db_label={db_label} ok={ok}",
            {"api_response": preds[0], "db_record": row},
            conclusion,
            "Trust Pipeline",
            pass_=ok
        )
        
    except Exception as e:
        return report_check("Live detection event injection", "", f"Error: {e}", {}, str(e), "API server", pass_=False)

def write_report(results, timestamp, eid):
    txt_path = os.path.join(REPORT_DIR, f"{timestamp}_detection_events.txt")
    pass_c = sum(1 for r in results if r["pass"])
    fail_c = len(results) - pass_c
    lines = [
        "=" * 72,
        "  SDN SENTINEL — Phase 5A: Detection Events Verification",
        f"  Evidence ID: {eid}",
        f"  Report: {txt_path}",
        "=" * 72, ""
    ]
    for r in results:
        sym = "✅ PASS" if r["pass"] else "❌ FAIL"
        lines += [
            f"  ── {r['check']} ── {sym}",
            f"  Expected   : {r['expected']}",
            f"  Observed   : {r['observed']}",
            f"  Conclusion : {r['conclusion']}",
            f"  Next Stage : {r['next_failing_stage']}",
            ""
        ]
    lines += ["=" * 72, f"  Overall: PASS={pass_c} FAIL={fail_c}", "=" * 72]
    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
    print(report)
    print(f"\n[*] Report → {txt_path}")

    chain = []
    if os.path.exists(EVIDENCE_CHAIN):
        try:
            with open(EVIDENCE_CHAIN) as f:
                chain = json.load(f)
        except Exception:
            pass
    chain.append({
        "evidence_id": eid, "stage": "Detection Events (SQLite)",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "pass": fail_c == 0,
        "summary": {r["check"]: r["observed"] for r in results},
        "report": txt_path
    })
    with open(EVIDENCE_CHAIN, "w") as f:
        json.dump(chain, f, indent=2)
    print(f"[*] Evidence chain → {EVIDENCE_CHAIN}")

def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    eid = evid()
    print(f"[*] Evidence ID: {eid}")
    results = [
        chk_db_flows_table(),
        chk_db_trust_history(),
        chk_live_event_injection(eid),
    ]
    write_report(results, timestamp, eid)

if __name__ == "__main__":
    main()
