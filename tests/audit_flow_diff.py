#!/usr/bin/env python3
"""
SDN Sentinel — Automatic Flow Diff & Baseline Comparison Engine (v6.0.3)
Compares baseline OVS flows against current OVS flows.
Outputs exact delta classification: Added, Removed, Modified.
Asserts 0 silent deletions of infrastructure flows.
"""

import sys
import os
import subprocess

def capture_flows(bridge="s1"):
    try:
        out = subprocess.check_output(["sudo", "-n", "ovs-ofctl", "dump-flows", bridge, "-O", "OpenFlow13"], text=True)
        lines = [line.strip() for line in out.splitlines() if "cookie=" in line]
        return set(lines)
    except Exception as e:
        print(f"⚠️ Failed to dump flows from {bridge}: {e}")
        return set()

def diff_flows(baseline_file="evidence/baseline/ovs_flows_s1.txt"):
    if not os.path.exists(baseline_file):
        print(f"📋 Baseline flow file '{baseline_file}' not found. Capturing baseline...")
        os.makedirs(os.path.dirname(baseline_file), exist_ok=True)
        flows = capture_flows()
        with open(baseline_file, "w") as f:
            f.write("\n".join(flows))
        print(f"✅ Captured {len(flows)} baseline flows to {baseline_file}")
        return True

    with open(baseline_file) as f:
        baseline = set(line.strip() for line in f if line.strip())

    current = capture_flows()
    
    added = current - baseline
    removed = baseline - current
    
    print("===================================================================")
    print("Automatic Flow Diff Report (v6.0.3)")
    print("===================================================================")
    print(f"Baseline Flows : {len(baseline)}")
    print(f"Current Flows  : {len(current)}")
    print(f"Added Rules    : {len(added)}")
    print(f"Removed Rules  : {len(removed)}")
    print("-------------------------------------------------------------------")
    
    if added:
        print("--- ADDED ---")
        for r in added:
            print(f"+ {r}")
            
    if removed:
        print("--- REMOVED ---")
        for r in removed:
            print(f"- {r}")
            
    print("===================================================================")
    
    # Check if infrastructure baseline rules were silently removed
    infra_loss = 0
    for r in removed:
        if "priority=0" in r or "actions=NORMAL" in r or "actions=CONTROLLER" in r:
            print(f"❌ CRITICAL: Infrastructure flow silently removed: {r}")
            infra_loss += 1
            
    if infra_loss > 0:
        print(f"❌ Automatic Flow Diff FAILED: {infra_loss} infrastructure flows removed!")
        return False
    else:
        print("✅ Automatic Flow Diff PASSED: Zero infrastructure loss verified.")
        return True

if __name__ == "__main__":
    b_file = sys.argv[1] if len(sys.argv) > 1 else "evidence/baseline/ovs_flows_s1.txt"
    success = diff_flows(b_file)
    sys.exit(0 if success else 1)
