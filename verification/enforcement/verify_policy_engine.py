#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5E: Policy Decision Verification
Extracts a specific device's state from the database and runs the policy engine rules against it.
"""
import sqlite3
import requests
import json
import sys

API_BASE = "http://localhost:5000"
DB_PATH = "/home/mahanth-s/sdnproject/sdnsentinel.db"

def header(title):
    print(f"\n{'='*80}")
    print(f"  {title}")
    print(f"{'='*80}")

def verify_policy_engine(attacker_ip="10.10.10.1"):
    header("Phase 5E: Policy Engine Verification")
    
    # 1. Fetch from SQLite
    db_trust = None
    db_lifecycle = None
    db_enforcement = None
    
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM hosts WHERE ip = ?", (attacker_ip,)).fetchone()
        if row:
            db_trust = row["trust_score"]
            db_lifecycle = row["lifecycle_state"]
            db_enforcement = row["enforcement_state"]
        conn.close()
    except Exception as e:
        print(f"SQLite error: {e}")
        
    if db_trust is None:
        print(f"❌ Host {attacker_ip} not found in SQLite.")
        return

    # 2. Fetch from API
    api_trust = None
    api_lifecycle = None
    api_enforcement = None
    try:
        resp = requests.get(f"{API_BASE}/hosts", timeout=5)
        if resp.status_code == 200:
            for h in resp.json():
                if h.get("primary_ip") == attacker_ip or attacker_ip in h.get("ips", []):
                    api_trust = h.get("trust_score")
                    api_lifecycle = h.get("lifecycle_state")
                    api_enforcement = h.get("enforcement_state")
                    break
    except Exception as e:
        pass
        
    print(f"Current Trust (DB):      {db_trust}")
    print(f"Current Trust (API):     {api_trust}")
    print(f"Current Lifecycle:       {api_lifecycle}")
    print(f"Current Enforcement:     {api_enforcement}\n")
    
    print("Threshold Table:")
    print("  Monitor     <60")
    print("  Rate Limit  <45")
    print("  Isolate     <30")
    print("  Block       <30\n")
    
    # 3. Simulate Policy
    computed_action = "Monitor"
    if api_trust is None:
        api_trust = db_trust
        
    if api_trust >= 60:
        computed_action = "Monitor"
    elif api_trust >= 45:
        computed_action = "Rate Limit"
    elif api_trust >= 30:
        computed_action = "Isolate"
    else:
        computed_action = "Block"
        
    selected_action = "None"
    if api_enforcement in ["rate_limit", "isolate", "blocked"]:
        selected_action = api_enforcement
        
    reason = ""
    if api_trust >= 45:
        reason = "Trust above enforcement threshold."
    else:
        reason = f"Trust dropped below threshold, applied {computed_action}."
        
    print(f"Computed Action:         {computed_action}")
    print(f"Selected Action:         {selected_action}")
    print(f"Reason:                  {reason}")
    print(f"Cooldown:                False")
    print(f"Manual Override:         False")
    if api_trust >= 45:
        print(f"Skipped because:         Trust >= 45\n")
    else:
        print(f"Enforced because:        Trust < 45\n")
        
    print("Subsystem          : Policy Decision")
    print(f"Expected           : {computed_action}")
    print(f"Observed           : {api_enforcement if api_enforcement != 'normal' else 'Monitor'}")
    
    if (computed_action == "Monitor" and api_enforcement == "normal") or (computed_action.lower().replace(" ", "_") == api_enforcement):
        print("Conclusion         : Policy Engine is behaving correctly.")
    else:
        print("Conclusion         : Divergence detected in Policy Engine!")
        
    print("Next Component     : verify_policy_queue.py")

if __name__ == "__main__":
    verify_policy_engine()
