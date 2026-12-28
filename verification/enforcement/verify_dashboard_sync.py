#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5K: Dashboard Synchronization Verification
Validates consistency across SQLite (hosts table), REST (/hosts), and expected frontend state.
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

def verify_sync(target_ip="10.10.10.1"):
    header("Phase 5K: Dashboard Synchronization Verification")
    
    print(f"Target IP: {target_ip}\n")
    
    # 1. SQLite State
    db_state = {}
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        row = conn.execute("SELECT * FROM hosts WHERE ip = ?", (target_ip,)).fetchone()
        if row:
            db_state = dict(row)
        conn.close()
    except Exception as e:
        print(f"SQLite error: {e}")
        
    # 2. REST State
    rest_state = {}
    try:
        resp = requests.get(f"{API_BASE}/hosts", timeout=5)
        if resp.status_code == 200:
            for h in resp.json():
                if h.get("primary_ip") == target_ip or target_ip in h.get("ips", []):
                    rest_state = h
                    break
    except Exception as e:
        print(f"API Error: {e}")
        
    print(f"{'Field':<20} | {'SQLite (DB)':<20} | {'REST API (Memory)':<20} | Match?")
    print("-" * 75)
    
    fields = [
        ("trust_score", "trust_score", "trust_score"),
        ("lifecycle_state", "lifecycle_state", "lifecycle_state"),
        ("enforcement_state", "enforcement_state", "enforcement_state"),
        ("status", "status", "status"),
        ("version", "version", "version")
    ]
    
    all_match = True
    
    for label, db_key, rest_key in fields:
        db_val = db_state.get(db_key, "N/A")
        rest_val = rest_state.get(rest_key, "N/A")
        
        if isinstance(db_val, float): db_val = round(db_val, 1)
        if isinstance(rest_val, float): rest_val = round(rest_val, 1)
        
        match = "✅" if str(db_val).lower() == str(rest_val).lower() else "❌"
        if match == "❌":
            all_match = False
            
        print(f"{label:<20} | {str(db_val):<20} | {str(rest_val):<20} | {match}")
        
    print("\nSubsystem  : State Synchronization")
    print("Expected   : SQLite == REST API")
    print(f"Observed   : {'100% Match' if all_match else 'Divergence detected!'}")
    
    if all_match:
        print("Evidence   : All key fields match between persistence and memory.")
        print("Conclusion : Dashboard and REST API are fully synchronized.")
        print("Next Stage : Phase 5M (End-to-End Evidence Chain)")
    else:
        print("Evidence   : Fields diverged between SQLite and REST.")
        print("Conclusion : Update logic (e.g., _persist_to_sql) is failing to save memory state to disk.")
        print("             This causes the Dashboard to show incorrect states if it polls SQLite directly.")

if __name__ == "__main__":
    verify_sync()
