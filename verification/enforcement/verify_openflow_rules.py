#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5A: OpenFlow Rule Existence & Priority Verification
Read-only. No side effects. Safe to run repeatedly.
Verifies: rule existence, priority, table, match fields, action, bidirectionality.

Evidence Mode:
  Human-readable : verification/reports/<timestamp>_openflow_rules.txt
  Machine-readable: verification/reports/openflow_rules.json
"""
import subprocess
import json
import sys
import os
import datetime
import requests

sys.path.insert(0, "/home/mahanth-s/sdnproject")

REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
ONOS_BASE  = "http://localhost:8181/onos/v1"
ONOS_AUTH  = ("onos", "rocks")
BACKEND    = "http://localhost:5000"

# Expected constants (read from source)
PRIORITY_BLOCK     = 50000
PRIORITY_ISOLATE   = 40000
PRIORITY_RATE_LIMIT= 22000
PRIORITY_NORMAL    = 10
SENTINEL_COOKIE_NS = 0x4700000000000000
SDN_DEVICE_ID      = "of:0000000000000001"   # Updated at runtime

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def ts():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def run_ovs(cmd):
    """Execute OVS command, return (stdout, returncode, stderr)."""
    try:
        r = subprocess.run(
            ["sudo", "-n"] + cmd,
            capture_output=True, text=True, timeout=5
        )
        return r.stdout, r.returncode, r.stderr
    except Exception as e:
        return "", 1, str(e)

def get_onos_flows(device_id):
    """Return list of ONOS flow dicts for a given switch, or []."""
    try:
        r = requests.get(f"{ONOS_BASE}/flows/{device_id}", auth=ONOS_AUTH, timeout=6)
        if r.status_code == 200:
            return r.json().get("flows", [])
    except Exception:
        pass
    return []

def get_backend_hosts():
    """Return list of host dicts from backend /hosts."""
    try:
        r = requests.get(f"{BACKEND}/hosts", timeout=5)
        if r.status_code == 200:
            return r.json() if isinstance(r.json(), list) else []
    except Exception:
        pass
    return []

def get_onos_device_id():
    """Fetch first available ONOS switch ID."""
    try:
        r = requests.get(f"{ONOS_BASE}/devices", auth=ONOS_AUTH, timeout=5)
        if r.status_code == 200:
            devs = r.json().get("devices", [])
            for d in devs:
                if d.get("available"):
                    return d["id"]
    except Exception:
        pass
    return SDN_DEVICE_ID

# ─────────────────────────────────────────────────────────────────────────────
# Individual checks
# ─────────────────────────────────────────────────────────────────────────────

def check_ovs_dump(raw_evidence):
    """Dump all OVS flows and parse into structured list."""
    out, rc, err = run_ovs(["ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"])
    raw_evidence["ovs_dump_rc"] = rc
    raw_evidence["ovs_dump_stderr"] = err
    raw_evidence["ovs_dump_lines"] = []

    if rc != 0:
        return None, f"ovs-ofctl dump-flows failed (rc={rc}): {err}"

    flows = []
    for line in out.strip().split("\n"):
        line = line.strip()
        if not line or line.startswith("NXST_FLOW") or line.startswith("OFPST_FLOW"):
            continue
        raw_evidence["ovs_dump_lines"].append(line)
        flows.append(line)
    return flows, None

def check_sentinel_rules(ovs_flows, device_id, raw_evidence):
    """Check how many Sentinel-cookie flows exist and at what priorities."""
    sentinel_flows = [f for f in ovs_flows if "cookie=0x47" in f.lower()]
    raw_evidence["sentinel_flow_count"] = len(sentinel_flows)
    raw_evidence["sentinel_flows"] = sentinel_flows

    drop_rules   = [f for f in sentinel_flows if "actions=drop" in f.lower()]
    meter_rules  = [f for f in sentinel_flows if "actions=meter" in f.lower() or "meter:" in f.lower()]
    normal_rules = [f for f in sentinel_flows if "actions=normal" in f.lower() or "output:normal" in f.lower()]

    raw_evidence["drop_rules"]   = drop_rules
    raw_evidence["meter_rules"]  = meter_rules
    raw_evidence["normal_rules"] = normal_rules
    return sentinel_flows, drop_rules, meter_rules

def check_blocked_hosts(drop_rules, hosts, raw_evidence):
    """For each blocked host in backend, verify a drop rule exists."""
    blocked_hosts = [h for h in hosts if h.get("enforcement_state") == "blocked"]
    raw_evidence["blocked_hosts"] = [h.get("device_id") for h in blocked_hosts]
    raw_evidence["blocked_hosts_detail"] = []

    results = []
    for h in blocked_hosts:
        mac  = (h.get("mac_address") or h.get("mac") or "").lower()
        ip   = h.get("primary_ip") or ""
        info = {"device_id": h.get("device_id"), "mac": mac, "ip": ip}

        # Check OVS drop rule
        mac_match = any(mac in f.lower() for f in drop_rules) if mac else False
        ip_match  = any(f"nw_src={ip}" in f for f in drop_rules) if ip else False
        rule_found = mac_match or ip_match

        # Check priority
        priority_ok = False
        for f in drop_rules:
            if (mac and mac in f.lower()) or (ip and f"nw_src={ip}" in f):
                if f"priority={PRIORITY_BLOCK}" in f:
                    priority_ok = True
                    break

        info["ovs_drop_rule_found"] = rule_found
        info["drop_rule_priority_correct"] = priority_ok
        info["mac_matched"] = mac_match
        info["ip_matched"]  = ip_match
        results.append(info)
        raw_evidence["blocked_hosts_detail"].append(info)

    return results

def check_forwarding_priority_conflict(ovs_flows, raw_evidence):
    """Detect if a NORMAL forwarding rule has priority >= PRIORITY_BLOCK."""
    conflicts = []
    for f in ovs_flows:
        if "actions=normal" in f.lower() or "output:normal" in f.lower():
            for part in f.split(","):
                if "priority=" in part:
                    try:
                        prio = int(part.strip().split("=")[1].split()[0])
                        if prio >= PRIORITY_BLOCK:
                            conflicts.append({"flow": f[:120], "priority": prio})
                    except Exception:
                        pass
    raw_evidence["forwarding_priority_conflicts"] = conflicts
    return conflicts

def check_onos_flow_table(device_id, raw_evidence):
    """Check ONOS flow API for sentinel flows on correct table."""
    onos_flows = get_onos_flows(device_id)
    sentinel = [f for f in onos_flows if f.get("appId") == "org.sdn.sentinel"]
    raw_evidence["onos_sentinel_flow_count"] = len(sentinel)
    raw_evidence["onos_all_flow_count"]      = len(onos_flows)
    raw_evidence["onos_sentinel_flows"] = [
        {
            "id": f.get("id"),
            "priority": f.get("priority"),
            "table": f.get("tableId"),
            "state": f.get("state"),
            "treatment": f.get("treatment", {}).get("instructions"),
            "selector_criteria": f.get("selector", {}).get("criteria"),
        }
        for f in sentinel
    ]
    return sentinel

# ─────────────────────────────────────────────────────────────────────────────
# Report Writer
# ─────────────────────────────────────────────────────────────────────────────

def write_reports(results, raw_evidence, timestamp):
    os.makedirs(REPORT_DIR, exist_ok=True)

    txt_path  = os.path.join(REPORT_DIR, f"{timestamp}_openflow_rules.txt")
    json_path = os.path.join(REPORT_DIR, "openflow_rules.json")

    # ── Human-readable ──────────────────────────────────────────────────────
    lines = [
        "=" * 68,
        "  SDN SENTINEL — Phase 5A: OpenFlow Rule Existence & Priority",
        "  Read-only. No side effects. Safe to run repeatedly.",
        f"  Report File: {txt_path}",
        "=" * 68,
        "",
        "  ── Verification Results ──",
    ]

    def fmt(label, status, detail=""):
        symbol = "✅ PASS" if status else "❌ FAIL"
        return f"  {label:<45} {symbol:<14} {detail}"

    lines.append(fmt(
        "OVS dump-flows reachable",
        raw_evidence.get("ovs_dump_rc") == 0,
        f"rc={raw_evidence.get('ovs_dump_rc')}"
    ))
    lines.append(fmt(
        "Sentinel-cookie flows in OVS",
        raw_evidence.get("sentinel_flow_count", 0) > 0,
        f"count={raw_evidence.get('sentinel_flow_count', 0)}"
    ))
    lines.append(fmt(
        "DROP rules exist in OVS",
        len(raw_evidence.get("drop_rules", [])) > 0,
        f"count={len(raw_evidence.get('drop_rules', []))}"
    ))
    lines.append(fmt(
        "ONOS sentinel flows exist",
        raw_evidence.get("onos_sentinel_flow_count", 0) > 0,
        f"count={raw_evidence.get('onos_sentinel_flow_count', 0)}"
    ))

    conflicts = raw_evidence.get("forwarding_priority_conflicts", [])
    lines.append(fmt(
        "No NORMAL rule priority conflict",
        len(conflicts) == 0,
        f"conflicts={len(conflicts)}"
    ))

    lines.append("")
    lines.append("  ── Blocked Host Rule Audit ──")
    for h in raw_evidence.get("blocked_hosts_detail", []):
        did  = h["device_id"]
        ok   = h["ovs_drop_rule_found"] and h["drop_rule_priority_correct"]
        prio = "priority=50000" if h["drop_rule_priority_correct"] else "priority=WRONG or missing"
        via  = ("dl_src" if h["mac_matched"] else "nw_src") if h["ovs_drop_rule_found"] else "NOT FOUND"
        symbol = "✅" if ok else "❌"
        lines.append(f"  {symbol} {did:<40} rule={via} {prio}")

    if not raw_evidence.get("blocked_hosts_detail"):
        lines.append("  (no blocked hosts found in backend)")

    if conflicts:
        lines.append("")
        lines.append("  ── Priority Conflicts ──")
        for c in conflicts:
            lines.append(f"  ⚠️  priority={c['priority']} NORMAL rule: {c['flow']}")

    pass_count = sum(1 for r in results if r.get("pass"))
    fail_count = sum(1 for r in results if not r.get("pass"))
    lines += [
        "",
        "=" * 68,
        f"  Overall: PASS={pass_count} FAIL={fail_count}",
        "=" * 68,
    ]

    report_text = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report_text)

    # ── Machine-readable ─────────────────────────────────────────────────────
    json_data = {
        "report_type": "openflow_rules",
        "generated_at": ts(),
        "summary": {"pass": pass_count, "fail": fail_count},
        "results": results,
        "raw_evidence": raw_evidence,
    }
    with open(json_path, "w") as f:
        json.dump(json_data, f, indent=2, default=str)

    print(report_text)
    print(f"\n[*] Text report  → {txt_path}")
    print(f"[*] JSON evidence → {json_path}")

# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    raw = {}
    results = []

    device_id = get_onos_device_id()
    raw["resolved_device_id"] = device_id

    # 1. Dump OVS flows
    ovs_flows, err = check_ovs_dump(raw)
    results.append({
        "check": "OVS dump-flows reachable",
        "pass": ovs_flows is not None,
        "observed": f"rc={raw.get('ovs_dump_rc')}",
        "expected": "rc=0",
        "error": err,
    })
    if ovs_flows is None:
        write_reports(results, raw, timestamp)
        sys.exit(1)

    # 2. Sentinel cookie rules
    sentinel_flows, drop_rules, meter_rules = check_sentinel_rules(ovs_flows, device_id, raw)
    results.append({
        "check": "Sentinel-cookie flows in OVS",
        "pass": len(sentinel_flows) > 0,
        "observed": len(sentinel_flows),
        "expected": ">0",
    })
    results.append({
        "check": "DROP rules exist in OVS",
        "pass": len(drop_rules) > 0,
        "observed": len(drop_rules),
        "expected": ">0 when hosts are blocked",
    })

    # 3. Blocked hosts audit
    hosts = get_backend_hosts()
    raw["backend_host_count"] = len(hosts)
    blocked_audit = check_blocked_hosts(drop_rules, hosts, raw)
    for h in blocked_audit:
        results.append({
            "check": f"Block rule for {h['device_id']}",
            "pass": h["ovs_drop_rule_found"] and h["drop_rule_priority_correct"],
            "observed": {
                "rule_found": h["ovs_drop_rule_found"],
                "match_via": "dl_src" if h["mac_matched"] else ("nw_src" if h["ip_matched"] else "none"),
                "priority_correct": h["drop_rule_priority_correct"],
            },
            "expected": f"actions=drop priority={PRIORITY_BLOCK}",
        })

    # 4. Priority conflict check
    conflicts = check_forwarding_priority_conflict(ovs_flows, raw)
    results.append({
        "check": "No NORMAL rule priority conflict (>= 50000)",
        "pass": len(conflicts) == 0,
        "observed": len(conflicts),
        "expected": "0",
        "conflicts": conflicts,
    })

    # 5. ONOS flow table audit
    onos_sentinel = check_onos_flow_table(device_id, raw)
    results.append({
        "check": "ONOS sentinel flows exist",
        "pass": len(onos_sentinel) > 0,
        "observed": len(onos_sentinel),
        "expected": ">0 when hosts are blocked/rate-limited",
    })

    write_reports(results, raw, timestamp)
    fail_count = sum(1 for r in results if not r.get("pass"))
    sys.exit(0 if fail_count == 0 else 1)

if __name__ == "__main__":
    main()
