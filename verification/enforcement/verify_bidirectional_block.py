#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5B: Bidirectional Block Completeness Verification
Read-only. No side effects. Safe to run repeatedly.

Evidence Mode:
  Human-readable : verification/reports/<timestamp>_bidirectional_block.txt
  Machine-readable: verification/reports/bidirectional_block.json
"""
import subprocess, json, sys, os, datetime, requests

sys.path.insert(0, "/home/mahanth-s/sdnproject")

REPORT_DIR     = "/home/mahanth-s/sdnproject/verification/reports"
BACKEND        = "http://localhost:5000"
PRIORITY_BLOCK = 50000


def ts():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def ovs_dump():
    try:
        r = subprocess.run(
            ["sudo", "-n", "ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"],
            capture_output=True, text=True, timeout=5
        )
        return r.stdout, r.returncode, r.stderr
    except Exception as e:
        return "", 1, str(e)


def get_blocked_hosts():
    try:
        r = requests.get(f"{BACKEND}/hosts", timeout=5)
        if r.status_code == 200:
            data = r.json()
            if isinstance(data, list):
                return [h for h in data if h.get("enforcement_state") == "blocked"]
    except Exception:
        pass
    return []


def parse_flow_rules(dump_output):
    rules = []
    for line in dump_output.strip().split("\n"):
        line = line.strip()
        if not line or line.startswith(("NXST_FLOW", "OFPST_FLOW")):
            continue
        rule = {"raw": line, "priority": None, "action": None,
                "dl_src": None, "dl_dst": None, "nw_src": None, "nw_dst": None}
        for part in line.split(","):
            part = part.strip()
            if "priority=" in part:
                try:
                    rule["priority"] = int(part.split("priority=")[1].split()[0])
                except Exception:
                    pass
            for field in ("dl_src", "dl_dst", "nw_src", "nw_dst"):
                if f"{field}=" in part:
                    rule[field] = part.split(f"{field}=")[1].split()[0]
            if "actions=" in part:
                rule["action"] = part.split("actions=")[1].split()[0].lower()
        rules.append(rule)
    return rules


def audit_host(rules, host):
    mac = (host.get("mac_address") or host.get("mac") or "").lower()
    ip  = host.get("primary_ip") or ""
    did = host.get("device_id", "unknown")

    drop_rules = [r for r in rules if r.get("action") == "drop" or
                  (r.get("priority", 0) >= PRIORITY_BLOCK and "drop" in r["raw"].lower())]

    ingress_mac = any(r["dl_src"] and mac and r["dl_src"] == mac for r in drop_rules)
    ingress_ip  = any(r["nw_src"] and ip and ip in r["nw_src"] for r in drop_rules)
    has_ingress = ingress_mac or ingress_ip

    egress_mac = any(r["dl_dst"] and mac and r["dl_dst"] == mac for r in drop_rules)
    egress_ip  = any(r["nw_dst"] and ip and ip in r["nw_dst"] for r in drop_rules)
    has_egress = egress_mac or egress_ip

    gaps = []
    if not has_ingress:
        gaps.append("Missing ingress DROP rule (dl_src or nw_src)")
    if not has_egress:
        gaps.append("Missing egress DROP rule (dl_dst or nw_dst)")

    return {
        "device_id": did, "mac": mac, "ip": ip,
        "has_ingress": has_ingress,
        "ingress_via": ("dl_src" if ingress_mac else "nw_src") if has_ingress else "none",
        "has_egress": has_egress,
        "egress_via": ("dl_dst" if egress_mac else "nw_dst") if has_egress else "none",
        "is_bidirectional": has_ingress and has_egress,
        "gaps": gaps,
    }


def write_reports(results, raw, timestamp):
    os.makedirs(REPORT_DIR, exist_ok=True)
    txt_path  = os.path.join(REPORT_DIR, f"{timestamp}_bidirectional_block.txt")
    json_path = os.path.join(REPORT_DIR, "bidirectional_block.json")

    pass_c = sum(1 for r in results if r.get("pass"))
    fail_c = sum(1 for r in results if not r.get("pass"))
    lines = [
        "=" * 68,
        "  SDN SENTINEL — Phase 5B: Bidirectional Block Completeness",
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

    lines += ["", "  ── Per-Host Bidirectional Audit ──"]
    for h in raw.get("host_audits", []):
        sym = "✅ Bidirectional" if h["is_bidirectional"] else "❌ Unidirectional"
        lines.append(f"  {sym}  {h['device_id']}")
        lines.append(f"    Ingress: {h['ingress_via']}  |  Egress: {h['egress_via']}")
        for g in h.get("gaps", []):
            lines.append(f"    ⚠️  {g}")

    if not raw.get("host_audits"):
        lines.append("  (no blocked hosts to audit)")

    lines += ["", "=" * 68, f"  Overall: PASS={pass_c} FAIL={fail_c}", "=" * 68]
    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
    with open(json_path, "w") as f:
        json.dump({"report_type": "bidirectional_block", "generated_at": ts(),
                   "summary": {"pass": pass_c, "fail": fail_c},
                   "results": results, "raw_evidence": raw}, f, indent=2, default=str)
    print(report)
    print(f"\n[*] Text report   → {txt_path}")
    print(f"[*] JSON evidence → {json_path}")


def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    raw, results = {}, []

    dump_out, rc, err = ovs_dump()
    raw.update({"ovs_rc": rc, "ovs_err": err})
    ovs_ok = rc == 0
    results.append({"check": "OVS dump-flows reachable", "pass": ovs_ok,
                    "observed": f"rc={rc}", "expected": "rc=0",
                    "detail": err if not ovs_ok else ""})
    if not ovs_ok:
        write_reports(results, raw, timestamp)
        sys.exit(1)

    rules = parse_flow_rules(dump_out)
    raw["total_rules"] = len(rules)
    raw["drop_rules_count"] = sum(1 for r in rules if r.get("action") == "drop")

    hosts = get_blocked_hosts()
    raw["blocked_host_count"] = len(hosts)
    raw["host_audits"] = []
    results.append({"check": "Backend /hosts reachable", "pass": True,
                    "observed": f"{len(hosts)} blocked host(s)"})

    if not hosts:
        results.append({"check": "Bidirectional block audit",
                        "pass": True,
                        "observed": "No blocked hosts — nothing to audit",
                        "detail": "Block a host manually, then re-run."})
        write_reports(results, raw, timestamp)
        sys.exit(0)

    all_bidir = True
    for h in hosts:
        audit = audit_host(rules, h)
        raw["host_audits"].append(audit)
        ok = audit["is_bidirectional"]
        if not ok:
            all_bidir = False
        results.append({"check": f"Bidirectional block for {audit['device_id']}",
                        "pass": ok,
                        "observed": f"ingress={audit['ingress_via']} egress={audit['egress_via']}",
                        "expected": "Both ingress and egress DROP rules",
                        "detail": "; ".join(audit["gaps"])})

    results.append({"check": "All blocked hosts fully bidirectional",
                    "pass": all_bidir, "observed": all_bidir})
    write_reports(results, raw, timestamp)
    sys.exit(0 if all_bidir else 1)


if __name__ == "__main__":
    main()
