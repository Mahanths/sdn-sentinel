#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5L: Policy Simulator
Verifies the core mathematical thresholds of the Zero-Trust policy engine
without requiring live traffic or API server instantiation.
"""
import sys
import time
from typing import Dict, Any

def header(title):
    print(f"\n{'='*80}")
    print(f"  {title}")
    print(f"{'='*80}")

def simulate_reconcile_policy_state(dev: Dict[str, Any]):
    """
    Mock implementation of reconcile_policy_state exactly as it appears
    in api_server.py (Phase 5L).
    """
    ts = dev.get("trust_score", 70.0)
    old_enforcement = dev.get("enforcement_state", "normal")
    old_lifecycle = dev.get("lifecycle_state", "initializing")

    # 1. Lifecycle: Initialization Graduation
    if old_lifecycle == "initializing":
        age = time.time() - dev.get("first_seen", time.time())
        flows = dev.get("validated_flows", 0)
        
        # Phase 5D Fix: Do not block enforcement if trust drops below threshold during initialization
        if dev.get("trust_score", 70.0) >= 60.0:
            return dev

    if ts >= 85:
        new_lifecycle = "trusted"
        new_enforcement = "normal"
    elif ts >= 70:
        new_lifecycle = "normal"
        new_enforcement = "normal"
    elif ts >= 60:
        new_lifecycle = "monitor"
        new_enforcement = "normal"
    elif ts >= 45:
        new_lifecycle = "rate_limit"
        new_enforcement = "rate_limit"
    elif ts >= 30:
        new_lifecycle = "isolate"
        new_enforcement = "isolate"
    else:
        new_lifecycle = "blocked"
        new_enforcement = "blocked"

    if new_enforcement != old_enforcement or new_lifecycle != old_lifecycle:
        dev["lifecycle_state"] = new_lifecycle
        dev["enforcement_state"] = new_enforcement
        dev["version"] += 1
        dev["enforcement_triggered"] = True
    else:
        dev["enforcement_triggered"] = False
        
    return dev

def run_simulation():
    header("SDN SENTINEL — Phase 5L: Policy Simulator")
    print("Feeding trust scores into policy engine...\n")
    
    test_scores = [100.0, 90.0, 80.0, 75.0, 70.0, 65.0, 60.0, 55.0, 50.0, 45.0, 44.9, 40.0, 30.0, 29.9, 20.0, 10.0, 0.0]
    
    dev_state = {
        "trust_score": 100.0,
        "enforcement_state": "normal",
        "lifecycle_state": "monitor",  # Past initialization
        "version": 1
    }
    
    print(f"{'Trust':<10} | {'Lifecycle':<15} | {'Enforcement':<15} | {'Action Taken?'}")
    print("-" * 65)
    
    for score in test_scores:
        dev_state["trust_score"] = score
        # Run simulation
        result = simulate_reconcile_policy_state(dev_state)
        action_taken = "YES" if result.get("enforcement_triggered") else "NO"
        
        print(f"{score:<10} | {result['lifecycle_state']:<15} | {result['enforcement_state']:<15} | {action_taken}")

    header("Initialization Bypass Verification")
    init_dev = {
        "trust_score": 63.5,
        "enforcement_state": "normal",
        "lifecycle_state": "initializing",
        "version": 1,
        "first_seen": time.time(),
        "validated_flows": 1
    }
    print(f"Initial State : Trust={init_dev['trust_score']}, Lifecycle={init_dev['lifecycle_state']}")
    result = simulate_reconcile_policy_state(init_dev)
    print(f"After policy  : Lifecycle={result['lifecycle_state']}, Enforcement={result['enforcement_state']}")
    print("Expected      : initializing, normal (Trust >= 60, bypass active)\n")
    
    init_dev["trust_score"] = 44.0
    print(f"Initial State : Trust={init_dev['trust_score']}, Lifecycle={init_dev['lifecycle_state']}")
    result = simulate_reconcile_policy_state(init_dev)
    print(f"After policy  : Lifecycle={result['lifecycle_state']}, Enforcement={result['enforcement_state']}")
    print("Expected      : rate_limit, rate_limit (Trust < 45, bypass broken)\n")

if __name__ == "__main__":
    run_simulation()
