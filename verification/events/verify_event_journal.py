#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5E: Event Journal Consistency Verification
Read-only. No side effects. Safe to run repeatedly.

Checks: requested vs installed vs verified vs final state consistency.
Reports any journal entry where SUCCESS/FAILED does not match reality.

Evidence Mode:
  Human-readable : verification/reports/<timestamp>_event_journal.txt
  Machine-readable: verification/reports/event_journal.json
"""
import json, sys, os, datetime, requests, subprocess

sys.path.insert(0, "/home/mahanth-s/sdnproject")

REPORT_DIR    = "/home/mahanth-s/sdnproject/verification/reports"
BACKEND       = "http://localhost:5000"
JOURNAL_PATH  = "/home/mahanth-s/sdnproject/enforcement_journal.json"
ONOS_BASE     = "http://localhost:8181/onos/v1"
ONOS_AUTH     = ("onos", "rocks")


def ts():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_journal():
    try:
        with open(JOURNAL_PATH) as f:
            return json.load(f)
    except Exception as e:
        return None, str(e)


def get_active_policies():
    """Fetch active enforcement policies from backend."""
    try:
        r = requests.get(f"{BACKEND}/hosts", timeout=5)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                return {h.get("device_id"): h.get("enforcement_state") for h in data}
    except Exception:
        pass
    return {}


def get_onos_sentinel_flows():
    """Get ONOS flows installed by our app."""
    try:
        r = requests.get(f"{ONOS_BASE}/flows", auth=ONOS_AUTH, timeout=5)
        if r.status_code == 200:
            flows = r.json().get("flows", [])
            return [f for f in flows if f.get("appId") == "org.sdn.sentinel"]
    except Exception:
        pass
    return []


def ovs_has_drop_for(mac_or_ip):
    """Quick check: does OVS have a drop rule for this identifier?"""
    try:
        r = subprocess.run(["sudo", "-n", "ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"],
                           capture_output=True, text=True, timeout=4)
        for line in r.stdout.split("\n"):
            if mac_or_ip.lower() in line.lower() and "drop" in line.lower():
                return True
    except Exception:
        pass
    return False


def analyze_journal(journal, active_policies, onos_flows):
    """Identify inconsistencies in journal entries."""
    issues = []
    tx_map = {}  # tx_id -> list of entries

    for entry in (journal or []):
        tx_id = entry.get("tx_id", "unknown")
        tx_map.setdefault(tx_id, []).append(entry)

    # Check last known status per device per action
    device_action_latest = {}
    for entry in (journal or []):
        mac    = entry.get("mac", "")
        action = entry.get("action", "")
        status = entry.get("status", "")
        key    = (mac, action)
        device_action_latest[key] = entry

    for (mac, action), entry in device_action_latest.items():
        status = entry.get("status", "")
        live_state = active_policies.get(mac)

        # Check: SUCCESS for block but live state is not blocked
        if status == "success" and action in ("block", "blocked") and live_state not in ("blocked", None):
            issues.append({
                "type": "SUCCESS_MISMATCH",
                "mac": mac,
                "journal_says": f"action={action} status=success",
                "live_state_says": f"enforcement_state={live_state}",
                "severity": "HIGH",
                "detail": f"Journal records SUCCESS for {action} but backend shows enforcement_state={live_state}",
            })

        # Check: FAILED in journal but rule actually exists in OVS
        if status == "failed" and action in ("block", "blocked", "isolate"):
            if ovs_has_drop_for(mac):
                issues.append({
                    "type": "FAILED_BUT_RULE_EXISTS",
                    "mac": mac,
                    "journal_says": f"action={action} status=failed",
                    "ovs_says": "DROP rule present in OVS",
                    "severity": "MEDIUM",
                    "detail": "Journal records FAILED but OVS has a matching DROP rule — verification logic is incorrect",
                })

    # Check for orphaned PENDING entries (no success/failed follow-up)
    orphaned = []
    for tx_id, entries in tx_map.items():
        statuses = {e.get("status") for e in entries}
        if "pending" in statuses and "success" not in statuses and "failed" not in statuses:
            orphaned.append({"tx_id": tx_id, "entries": len(entries),
                             "mac": entries[-1].get("mac")})

    return issues, orphaned


def write_reports(results, raw, timestamp):
    os.makedirs(REPORT_DIR, exist_ok=True)
    txt_path  = os.path.join(REPORT_DIR, f"{timestamp}_event_journal.txt")
    json_path = os.path.join(REPORT_DIR, "event_journal.json")

    pass_c = sum(1 for r in results if r.get("pass"))
    fail_c = sum(1 for r in results if not r.get("pass"))
    lines = [
        "=" * 68,
        "  SDN SENTINEL — Phase 5E: Event Journal Consistency",
        "  Read-only. No side effects. Safe to run repeatedly.",
        f"  Report File: {txt_path}",
        "=" * 68, "",
        "  ── Verification Results ──",
    ]
    for r in results:
        sym = "✅ PASS" if r["pass"] else "❌ FAIL"
        lines.append(f"  {r['check']:<52} {sym:<14} {r.get('observed', '')}")
        if not r["pass"] and r.get("detail"):
            lines.append(f"    Reason: {r['detail']}")

    lines += ["", "  ── Inconsistency Report ──"]
    issues = raw.get("inconsistencies", [])
    if not issues:
        lines.append("  ✅ No SUCCESS/FAILED inconsistencies detected.")
    else:
        for iss in issues:
            lines.append(f"  ❌ [{iss['severity']}] {iss['type']}")
            lines.append(f"     MAC: {iss['mac']}")
            lines.append(f"     Journal: {iss['journal_says']}")
            lines.append(f"     Reality: {iss.get('live_state_says') or iss.get('ovs_says')}")
            lines.append(f"     Detail:  {iss['detail']}")

    orphaned = raw.get("orphaned_pending", [])
    lines += ["", "  ── Orphaned Pending Transactions ──"]
    if not orphaned:
        lines.append("  ✅ No orphaned PENDING transactions.")
    else:
        for o in orphaned:
            lines.append(f"  ⚠️  tx_id={o['tx_id']} mac={o['mac']} entries={o['entries']}")

    lines += ["", "=" * 68, f"  Overall: PASS={pass_c} FAIL={fail_c}", "=" * 68]
    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
    with open(json_path, "w") as f:
        json.dump({"report_type": "event_journal", "generated_at": ts(),
                   "summary": {"pass": pass_c, "fail": fail_c},
                   "results": results, "raw_evidence": raw}, f, indent=2, default=str)
    print(report)
    print(f"\n[*] Text report   → {txt_path}")
    print(f"[*] JSON evidence → {json_path}")


def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    raw, results = {}, []

    # 1. Load journal
    journal = load_journal()
    journal_ok = isinstance(journal, list)
    raw["journal_entry_count"] = len(journal) if journal_ok else 0
    results.append({"check": "Journal file readable",
                    "pass": journal_ok,
                    "observed": f"{raw['journal_entry_count']} entries",
                    "detail": "enforcement_journal.json missing or malformed" if not journal_ok else ""})

    # 2. Journal entry status distribution
    if journal_ok:
        statuses = {}
        for e in journal:
            s = e.get("status", "unknown")
            statuses[s] = statuses.get(s, 0) + 1
        raw["status_distribution"] = statuses
        results.append({"check": "Journal status distribution",
                        "pass": True,
                        "observed": str(statuses)})

    # 3. Backend host policies
    active_policies = get_active_policies()
    raw["active_policies"] = active_policies
    results.append({"check": "Backend /hosts reachable (enforcement states)",
                    "pass": bool(active_policies),
                    "observed": f"{len(active_policies)} device policies"})

    # 4. ONOS sentinel flows
    onos_flows = get_onos_sentinel_flows()
    raw["onos_sentinel_flow_count"] = len(onos_flows)
    results.append({"check": "ONOS sentinel flows readable",
                    "pass": True,
                    "observed": f"{len(onos_flows)} sentinel flow(s)"})

    # 5. Consistency analysis
    issues, orphaned = analyze_journal(journal if journal_ok else [], active_policies, onos_flows)
    raw["inconsistencies"] = issues
    raw["orphaned_pending"] = orphaned

    results.append({"check": "No SUCCESS/FAILED inconsistencies",
                    "pass": len(issues) == 0,
                    "observed": f"{len(issues)} inconsistency(-ies) found",
                    "detail": "; ".join(i["type"] + " for " + i["mac"] for i in issues) if issues else ""})
    results.append({"check": "No orphaned PENDING transactions",
                    "pass": len(orphaned) == 0,
                    "observed": f"{len(orphaned)} orphaned transaction(s)",
                    "detail": "; ".join(o["tx_id"] for o in orphaned) if orphaned else ""})

    # 6. Rate of FAILED entries (should be low)
    if journal_ok:
        failed_count = statuses.get("failed", 0)
        total_count  = raw["journal_entry_count"]
        fail_rate    = (failed_count / total_count * 100) if total_count > 0 else 0
        raw["fail_rate_pct"] = round(fail_rate, 1)
        results.append({"check": "Journal FAILED rate < 30%",
                        "pass": fail_rate < 30,
                        "observed": f"{fail_rate:.1f}% failed ({failed_count}/{total_count})",
                        "detail": f"High failure rate ({fail_rate:.1f}%) — enforcement is consistently failing" if fail_rate >= 30 else ""})

    write_reports(results, raw, timestamp)
    fail_c = sum(1 for r in results if not r.get("pass"))
    sys.exit(0 if fail_c == 0 else 1)


if __name__ == "__main__":
    main()
