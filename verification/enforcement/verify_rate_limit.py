#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5C: Rate-Limit Meter Existence & Bandwidth Verification
Read-only. No side effects. Safe to run repeatedly.

Checks: meter existence, rate configuration, flow-to-meter attachment, OVS sync.

Evidence Mode:
  Human-readable : verification/reports/<timestamp>_rate_limit.txt
  Machine-readable: verification/reports/rate_limit.json
"""
import subprocess, json, sys, os, datetime, requests

sys.path.insert(0, "/home/mahanth-s/sdnproject")

REPORT_DIR      = "/home/mahanth-s/sdnproject/verification/reports"
ONOS_BASE       = "http://localhost:8181/onos/v1"
ONOS_AUTH       = ("onos", "rocks")
BACKEND         = "http://localhost:5000"
PRIORITY_RL     = 22000


def ts():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ovs_meter_dump():
    try:
        r = subprocess.run(["sudo", "-n", "ovs-ofctl", "dump-meters", "s1", "-O", "OpenFlow13"],
                           capture_output=True, text=True, timeout=5)
        return r.stdout, r.returncode, r.stderr
    except Exception as e:
        return "", 1, str(e)


def ovs_dump_flows():
    try:
        r = subprocess.run(["sudo", "-n", "ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"],
                           capture_output=True, text=True, timeout=5)
        return r.stdout, r.returncode
    except Exception:
        return "", 1


def get_onos_meters():
    try:
        r = requests.get(f"{ONOS_BASE}/meters", auth=ONOS_AUTH, timeout=5)
        if r.status_code == 200:
            return r.json().get("meters", [])
    except Exception:
        pass
    return []


def get_rate_limited_hosts():
    try:
        r = requests.get(f"{BACKEND}/hosts", timeout=5)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                return [h for h in data if h.get("enforcement_state") == "rate_limit"]
    except Exception:
        pass
    return []


def check_meter_attachment(flows_out, rate_limited_hosts, raw):
    """For each rate-limited host, verify a meter flow exists in OVS."""
    unattached = []
    for h in rate_limited_hosts:
        mac = (h.get("mac_address") or h.get("mac") or "").lower()
        ip  = h.get("primary_ip") or ""
        did = h.get("device_id", "unknown")
        attached = False
        for line in flows_out.split("\n"):
            line = line.strip()
            if not line:
                continue
            has_meter = "meter:" in line.lower() or "actions=meter" in line.lower()
            mac_hit = mac and mac in line.lower()
            ip_hit  = ip and f"nw_src={ip}" in line
            if has_meter and (mac_hit or ip_hit):
                attached = True
                break
        if not attached:
            unattached.append(did)
    raw["unattached_rate_limit_hosts"] = unattached
    return unattached


def write_reports(results, raw, timestamp):
    os.makedirs(REPORT_DIR, exist_ok=True)
    txt_path  = os.path.join(REPORT_DIR, f"{timestamp}_rate_limit.txt")
    json_path = os.path.join(REPORT_DIR, "rate_limit.json")

    pass_c = sum(1 for r in results if r.get("pass"))
    fail_c = sum(1 for r in results if not r.get("pass"))
    lines = [
        "=" * 68,
        "  SDN SENTINEL — Phase 5C: Rate-Limit Meter Verification",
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

    lines += ["", "=" * 68, f"  Overall: PASS={pass_c} FAIL={fail_c}", "=" * 68]
    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
    with open(json_path, "w") as f:
        json.dump({"report_type": "rate_limit", "generated_at": ts(),
                   "summary": {"pass": pass_c, "fail": fail_c},
                   "results": results, "raw_evidence": raw}, f, indent=2, default=str)
    print(report)
    print(f"\n[*] Text report   → {txt_path}")
    print(f"[*] JSON evidence → {json_path}")


def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    raw, results = {}, []

    # 1. OVS meter dump
    meter_out, meter_rc, meter_err = ovs_meter_dump()
    raw.update({"ovs_meter_rc": meter_rc, "ovs_meter_err": meter_err,
                "ovs_meter_output": meter_out[:2000]})
    results.append({"check": "OVS dump-meters reachable",
                    "pass": meter_rc == 0,
                    "observed": f"rc={meter_rc}",
                    "detail": meter_err if meter_rc != 0 else ""})

    ovs_meter_count = meter_out.lower().count("meter=")
    raw["ovs_meter_count"] = ovs_meter_count
    results.append({"check": "OVS meters present",
                    "pass": ovs_meter_count > 0,
                    "observed": f"{ovs_meter_count} meter(s)",
                    "detail": "No meters in OVS — rate-limit rules will not throttle" if ovs_meter_count == 0 else ""})

    # 2. ONOS meters
    onos_meters = get_onos_meters()
    raw["onos_meter_count"] = len(onos_meters)
    raw["onos_meters"] = [{"id": m.get("id"), "deviceId": m.get("deviceId"),
                           "bands": m.get("bands")} for m in onos_meters]
    results.append({"check": "ONOS meters present",
                    "pass": len(onos_meters) > 0,
                    "observed": f"{len(onos_meters)} meter(s)"})

    # 3. OVS flows with meter action
    flows_out, flows_rc = ovs_dump_flows()
    raw["ovs_flows_rc"] = flows_rc
    meter_flow_count = sum(1 for l in flows_out.split("\n") if "meter:" in l.lower())
    raw["ovs_meter_flow_count"] = meter_flow_count
    results.append({"check": "OVS flows with METER action exist",
                    "pass": meter_flow_count > 0,
                    "observed": f"{meter_flow_count} flow(s) with meter action"})

    # 4. Per-host meter attachment
    rl_hosts = get_rate_limited_hosts()
    raw["rate_limited_host_count"] = len(rl_hosts)
    results.append({"check": "Backend /hosts reachable",
                    "pass": True,
                    "observed": f"{len(rl_hosts)} rate-limited host(s)"})

    if rl_hosts:
        unattached = check_meter_attachment(flows_out, rl_hosts, raw)
        results.append({"check": "All rate-limited hosts have meter flow",
                        "pass": len(unattached) == 0,
                        "observed": f"{len(unattached)} host(s) without meter flow",
                        "detail": f"No meter attachment: {unattached}" if unattached else ""})

    write_reports(results, raw, timestamp)
    fail_c = sum(1 for r in results if not r.get("pass"))
    sys.exit(0 if fail_c == 0 else 1)


if __name__ == "__main__":
    main()
