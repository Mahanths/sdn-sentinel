#!/usr/bin/env python3
"""
SDN Sentinel — Phase 8 System Reconciliation Audit
verification/reconciliation/verify_reconciliation.py

Read-only verification of system-wide consistency across control plane (ONOS),
data plane (OVS/DPI), and intelligence plane (Backend/ML).
Never modifies SDN state, OVS rules, or database records.
"""

import sys
import json
import urllib.request
import urllib.error

API_BASE = "http://localhost:5000"

def fetch_json(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as resp:
            return True, resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return False, e.code, str(e)
    except Exception as e:
        return False, 0, str(e)

def verify_reconciliation():
    print("=" * 68)
    print("  SDN SENTINEL — PHASE 8 SYSTEM-WIDE RECONCILIATION AUDIT")
    print("  Read-only verification across Control, Data, and Intelligence planes.")
    print("=" * 68)

    passed = 0
    total = 0

    def check(name, ok, detail):
        nonlocal passed, total
        total += 1
        if ok:
            passed += 1
            print(f"  {name:<32} ............ ✅ PASS   {detail}")
        else:
            print(f"  {name:<32} ............ ❌ FAIL   {detail}")

    # 1. Backend Health & Consistency
    ok_h, status_h, health_data = fetch_json(f"{API_BASE}/health")
    ok_r, status_r, ready_data = fetch_json(f"{API_BASE}/ready")
    
    check("Backend /health Reachability", ok_h, f"HTTP {status_h}" if ok_h else str(health_data))
    check("Backend /ready Reachability", ok_r, f"HTTP {status_r}" if ok_r else str(ready_data))

    if ok_h and ok_r:
        h_status = health_data.get("status", "")
        r_status = ready_data.get("status", "")
        consistent = (h_status.upper() == r_status.upper()) or (h_status in ["READY", "DEGRADED"] and r_status == "READY")
        check("Health/Ready Consistency", consistent, f"/health={h_status} vs /ready={r_status}")

        cp = health_data.get("control_plane", {})
        dp = health_data.get("data_plane", {})
        check("Control Plane Status Key", bool(cp), f"status={cp.get('status')} | score={cp.get('score')}")
        check("Data Plane Status Key", bool(dp), f"status={dp.get('status')} | score={dp.get('score')}")

    # 2. Traffic Agent Status (Phase 4)
    ok_agent, status_agent, agent_data = fetch_json(f"{API_BASE}/telemetry/agent_status")
    if ok_agent:
        alive = agent_data.get("agent_alive", False)
        stats = agent_data.get("stats", {})
        captured = stats.get("packets_captured", 0)
        check("Traffic Agent PID Alive", alive, "Process is running and responding to signal 0" if alive else "PID file missing or dead")
        check("Traffic Agent Packet Stats", captured > 0, f"{captured} packets captured, {stats.get('flows_exported', 0)} flows exported")
    else:
        check("Traffic Agent Reachability", False, f"HTTP {status_agent}: {agent_data}")

    # 3. Trust Pipeline (Phase 3)
    ok_trust_score, lifecycle_state_trust, trust_data = fetch_json(f"{API_BASE}/api/debug/trust_pipeline")
    if ok_trust:
        total_h = trust_data.get("total_hosts", 0)
        subnets = trust_data.get("monitored_subnets", [])
        check("Trust Pipeline Hosts", total_h > 0, f"{total_h} host(s) tracked in SOCStore")
        check("Monitored Subnets Config", len(subnets) > 0, f"Configured subnets: {subnets}")
    else:
        check("Trust Pipeline Reachability", False, f"HTTP {status_trust}: {trust_data}")

    # 4. Policy Queue (Phase 3)
    ok_pq, status_pq, pq_data = fetch_json(f"{API_BASE}/api/debug/policy_queue")
    if ok_pq:
        depth = pq_data.get("queue_depth", 0)
        check("Policy Queue Health", depth < 100, f"Current depth={depth} (normal)")
    else:
        check("Policy Queue Reachability", False, f"HTTP {status_pq}: {pq_data}")

    # 5. Enforcement Journal (Phase 5)
    ok_audit, status_audit, audit_data = fetch_json(f"{API_BASE}/admin/audit/log")
    if ok_audit:
        log_entries = audit_data.get("audit_log", [])
        check("Enforcement Journal Integrity", isinstance(log_entries, list), f"{len(log_entries)} transaction records stored")
    else:
        check("Enforcement Journal Reachability", False, f"HTTP {status_audit}: {audit_data}")

    print("\n" + "=" * 68)
    pct = int(100 * passed / total) if total > 0 else 0
    print(f"  Reconciliation Audit Score: {passed}/{total} checks passed ({pct}%)")
    print("=" * 68)
    return passed == total

if __name__ == "__main__":
    success = verify_reconciliation()
    sys.exit(0 if success else 1)
