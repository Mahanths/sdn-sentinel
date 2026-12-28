#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5E: Enforcement Trigger Verification
Determines exactly WHY the policy engine decided to enqueue (or not enqueue) enforcement.
"""
import sys
import sqlite3
import requests
import json
import os

API_BASE = "http://localhost:5000"
DB_PATH = "/home/mahanth-s/sdnproject/sdnsentinel.db"

def header(title):
    print(f"\n{'='*80}")
    print(f"  {title}")
    print(f"{'='*80}")

def verify_trigger(attacker_ip="10.10.10.1"):
    header("Phase 5E: Enforcement Trigger Analysis")
    
    trust_score = None
    lifecycle = None
    mac = None
    
    print(f"Target IP: {attacker_ip}\n")
    
    try:
        resp = requests.get(f"{API_BASE}/hosts", timeout=5)
        if resp.status_code == 200:
            hosts = resp.json()
            for h in hosts:
                h_ip = h.get("primary_ip", h.get("ip", ""))
                assoc = h.get("associated_ips", [])
                if isinstance(assoc, str):
                    try: assoc = json.loads(assoc)
                    except: assoc = []
                
                if h_ip == attacker_ip or attacker_ip in assoc:
                    trust_score = h.get("trust_score")
                    lifecycle = h.get("lifecycle_state")
                    mac = h.get("mac_address", h.get("device_id"))
                    break
    except Exception as e:
        print(f"API Error: {e}")
        return

    if trust_score is None:
        print(f"❌ Target IP {attacker_ip} not found in SOC Store.")
        return

    print(f"Current Trust      : {trust_score}")
    
    threshold = 45.0
    if trust_score < 30.0:
        threshold = 30.0
    
    print(f"Next Threshold     : {threshold}")
    
    policy_eval = "Monitor"
    should_enqueue = False
    
    if trust_score >= 60.0:
        policy_eval = "Monitor"
    elif trust_score >= 45.0:
        policy_eval = "Rate Limit"
        should_enqueue = True
    elif trust_score >= 30.0:
        policy_eval = "Isolate"
        should_enqueue = True
    else:
        policy_eval = "Blocked"
        should_enqueue = True
        
    if lifecycle == "initializing" and trust_score >= 60.0:
        reason = "Threshold not crossed AND device is still initializing."
    elif trust_score >= 45.0:
        reason = "Threshold not crossed (Trust is >= 45.0)."
    else:
        reason = f"Threshold CROSSED. Policy {policy_eval} should execute."

    delta = trust_score - 44.9 if trust_score >= 45.0 else 0
        
    print(f"Policy Evaluation  : {policy_eval}")
    print(f"Should enqueue?    : {'Yes' if should_enqueue else 'No'}")
    print(f"Reason             : {reason}")
    print(f"Delta Remaining    : {max(0, delta):.2f}\n")
    
    print("Subsystem          : Policy Trigger")
    print(f"Expected           : Should enqueue? {'Yes' if should_enqueue else 'No'}")
    print(f"Observed           : Trust={trust_score}, Action={policy_eval}")
    print(f"Evidence           : API /hosts response returned Trust={trust_score}")
    
    if should_enqueue:
        print("Conclusion         : Enforcement is active.")
        print("Next Component     : verify_policy_queue.py")
    else:
        print("Conclusion         : Normal state. Wait for more attacks.")
        print("Next Component     : None (Attack volume insufficient)")

if __name__ == "__main__":
    verify_trigger()
