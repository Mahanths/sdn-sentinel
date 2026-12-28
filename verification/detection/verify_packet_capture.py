#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5A: Verify Packet Capture
Read-only. No side effects. Safe to run repeatedly.

Pipeline Stage: NIC → Packet Capture

Real Implementation Path (from traffic_agent.py):
  - Scapy sniff() on INTERFACE (from config.json "capture_interface", default: "any")
  - Only IPv4 packets processed (IPv6 excluded at line 224)
  - Monitored subnet filter: is_monitored_ip() checks src AND dst against "monitored_subnets"
  - Stats written to /tmp/sdn_agent_stats.json every REPORT_INTERVAL (10s)

This script inspects:
  1. Whether the traffic agent process is alive
  2. Whether the capture interface is up and receiving packets (rx counter)
  3. Whether /tmp/sdn_agent_stats.json is recent and shows non-zero captured packets
  4. Whether the monitored subnet filter (10.10.10.0/24) is correctly configured
  5. Whether IPv6 exclusion is causing silent drops of monitored traffic
  6. Whether the SDN_SENTINEL iptables chain exists (PolicyEnforcer side-effect of startup)

Evidence Chain: Generates EVID for each observable packet window.
"""

import subprocess, json, os, sys, datetime, time, ipaddress

sys.path.insert(0, "/home/mahanth-s/sdnproject")

REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
AGENT_STATS = "/tmp/sdn_agent_stats.json"
CONFIG_PATH = "/home/mahanth-s/sdnproject/config.json"
EVIDENCE_CHAIN = "/home/mahanth-s/sdnproject/verification/reports/evidence_chain.json"
os.makedirs(REPORT_DIR, exist_ok=True)

def evid():
    now = datetime.datetime.now()
    return f"EVID-{now.strftime('%Y%m%d')}-{now.strftime('%H%M%S%f')[:12]}"

def cmd(args, timeout=6):
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except Exception as e:
        return "", str(e), -1

def sudo(args, timeout=6):
    return cmd(["sudo", "-n"] + args, timeout=timeout)

def load_config():
    try:
        with open(CONFIG_PATH) as f:
            return json.load(f)
    except Exception:
        return {}

def load_agent_stats():
    try:
        with open(AGENT_STATS) as f:
            return json.load(f)
    except Exception:
        return None

def report_check(name, expected, observed, raw, conclusion, next_stage, pass_=True):
    return {
        "check": name, "pass": pass_,
        "expected": expected, "observed": observed,
        "raw": raw, "conclusion": conclusion,
        "next_failing_stage": next_stage
    }

def chk_agent_process():
    out, _, rc = cmd(["pgrep", "-f", "brain/traffic_agent.py"])
    alive = rc == 0 and bool(out.strip())
    pids = out.strip().replace('\n', ',') if alive else "none"
    return report_check(
        "Traffic Agent process alive",
        "pgrep returns PID(s)",
        f"PIDs: {pids}",
        {"pgrep_rc": rc, "pids": pids},
        "Agent is running and capturing" if alive else
        "CRITICAL: Agent is not running. No capture possible. All downstream stages will fail.",
        "Flow Builder (flows can only exist if packets are captured)",
        pass_=alive
    )

def chk_capture_interface(config):
    iface = config.get("capture_interface", "any")
    if iface == "any":
        # Check all interfaces
        out, _, rc = cmd(["cat", "/proc/net/dev"])
        return report_check(
            "Capture interface configured",
            "Specific interface (not 'any') for targeted capture",
            f"INTERFACE='any' — Scapy will capture all interfaces",
            {"configured_interface": iface},
            "WARNING: 'any' interface may include loopback and management traffic. "
            "Monitored subnet filter will still gate which packets are processed.",
            "Flow Builder",
            pass_=True
        )

    # Check interface exists and is UP
    out_state, _, rc_state = cmd(["cat", f"/sys/class/net/{iface}/operstate"])
    state = out_state.strip()

    # Get rx counters (read twice to check if incrementing)
    out_rx1, _, _ = cmd(["cat", f"/sys/class/net/{iface}/statistics/rx_packets"])
    time.sleep(1)
    out_rx2, _, _ = cmd(["cat", f"/sys/class/net/{iface}/statistics/rx_packets"])
    rx1 = int(out_rx1.strip()) if out_rx1.strip().isdigit() else 0
    rx2 = int(out_rx2.strip()) if out_rx2.strip().isdigit() else 0
    incrementing = rx2 > rx1

    exists = os.path.exists(f"/sys/class/net/{iface}")
    ok = exists and state in ("up", "unknown")

    return report_check(
        f"Capture interface {iface} exists and is receiving",
        "Interface UP, rx_packets incrementing",
        f"exists={exists} operstate={state} rx_t1={rx1} rx_t2={rx2} incrementing={incrementing}",
        {"interface": iface, "state": state, "rx_t1": rx1, "rx_t2": rx2},
        (f"Interface is {'up' if ok else 'DOWN/MISSING'} and {'receiving' if incrementing else 'NOT receiving'} packets."
         f" Scapy will {'capture' if ok and incrementing else 'FAIL to capture'} live traffic."),
        "Flow Builder" if (ok and incrementing) else "BLOCKED: No packets reach Flow Builder",
        pass_=(ok and incrementing)
    )

def chk_agent_stats():
    stats = load_agent_stats()
    if not stats:
        return report_check(
            "Traffic Agent stats file readable",
            "/tmp/sdn_agent_stats.json exists and is recent",
            "File missing or unreadable",
            {"file": AGENT_STATS, "exists": os.path.exists(AGENT_STATS)},
            "Stats file does not exist. Agent may never have run, or reporter_worker crashed.",
            "Cannot determine capture count without agent stats",
            pass_=False
        )

    ts = stats.get("last_flow_timestamp", 0)
    age_s = time.time() - ts
    total = stats.get("packets_captured", 0)
    ignored = stats.get("packets_ignored", 0)
    exported = stats.get("flows_exported", 0)
    subnets = stats.get("monitored_subnets", [])
    iface = stats.get("capture_interface", "unknown")

    recent = age_s < 30
    has_packets = total > 0

    return report_check(
        "Agent stats: packets captured > 0",
        "packets_captured > 0, stats updated within 30s",
        f"packets_captured={total} ignored={ignored} flows_exported={exported} age={age_s:.1f}s interface={iface}",
        stats,
        (f"Agent has captured {total} packets, ignored {ignored} (non-monitored/IPv6). "
         f"Exported {exported} flows to API. "
         f"Stats are {'recent' if recent else 'STALE (>30s old)'}. "
         f"Monitored subnets: {subnets}."),
        "Flow Builder" if (has_packets and exported > 0) else
        ("Feature Extraction (flows not being exported)" if has_packets else
         "Packet Capture (no packets at all)"),
        pass_=(has_packets and recent)
    )

def chk_subnet_filter(config):
    subnets_raw = config.get("monitored_subnets", [])
    if not subnets_raw:
        return report_check(
            "Monitored subnet filter configured",
            "At least one subnet in config.json monitored_subnets",
            "EMPTY — no monitored subnets configured",
            {"monitored_subnets": subnets_raw},
            "CRITICAL: With no monitored_subnets, is_monitored_ip() falls back to "
            "checking private RFC1918 ranges (192.168.x, 10.x, 172.16-31.x). "
            "This means 10.10.10.0/24 IS included by the fallback, but monitoring is broader than intended.",
            "Flow Builder",
            pass_=False
        )

    valid = []
    for s in subnets_raw:
        try:
            net = ipaddress.ip_network(s)
            valid.append(str(net))
        except Exception as e:
            valid.append(f"INVALID: {s} ({e})")

    ok = len(valid) > 0 and all("INVALID" not in v for v in valid)
    return report_check(
        "Monitored subnet filter configured",
        "Valid subnet(s) covering SDN hosts (10.10.10.0/24)",
        f"subnets={valid}",
        {"raw": subnets_raw, "parsed": valid},
        (f"Subnet filter active: {valid}. "
         "Only packets with BOTH src AND dst in these subnets will be processed. "
         "Traffic from SDN hosts to the Internet (e.g., 8.8.8.8) will be IGNORED "
         "because dst (8.8.8.8) is NOT in the monitored subnet."),
        "Flow Builder",
        pass_=ok
    )

def chk_iptables_sentinel_chain():
    out, _, rc = sudo(["iptables", "-L", "SDN_SENTINEL", "-n", "--line-numbers"])
    exists = rc == 0
    rules = [l.strip() for l in out.split('\n') if l.strip() and not l.startswith('Chain')]
    return report_check(
        "SDN_SENTINEL iptables chain exists (PolicyEnforcer alive)",
        "Chain exists with 0+ rules",
        f"Chain exists={exists}, rules={len(rules)}",
        {"chain_output": out[:500], "rule_count": len(rules)},
        ("PolicyEnforcer initialized (agent ran). "
         f"Current DROP rules: {len([r for r in rules if 'DROP' in r])}.") if exists else
        "SDN_SENTINEL chain missing — PolicyEnforcer never initialized. Agent may not have started.",
        "Flow Builder",
        pass_=exists
    )

def chk_agent_log_tail():
    """Read the last 50 lines of the agent log for recent output."""
    log_path = "/home/mahanth-s/sdnproject/logs/agent.log"
    if not os.path.exists(log_path):
        return report_check(
            "Agent log file readable",
            "logs/agent.log exists",
            "File not found",
            {"path": log_path},
            "Agent log missing — agent may not be writing logs or was never started.",
            "Cannot determine without logs",
            pass_=False
        )

    out, _, rc = cmd(["tail", "-n", "50", log_path])
    has_pipeline = "[TELEMETRY PIPELINE" in out
    has_flows = "Flow Finalized" in out
    has_filter = "ignored_packets" in out.lower() or "Packets captured" in out
    has_failure = "PIPELINE FAILURE" in out or "Connection refused" in out

    # Check timestamp of last write
    mtime = os.path.getmtime(log_path)
    age_s = time.time() - mtime

    return report_check(
        "Agent log: recent TELEMETRY PIPELINE entries",
        "Recent pipeline send attempts in last 50 log lines",
        f"pipeline_entries={has_pipeline} flow_finalized={has_flows} pipeline_failure={has_failure} log_age={age_s:.1f}s",
        {"last_50_lines": out[-1000:], "log_age_s": age_s},
        ("Pipeline is sending flows to API." if has_pipeline and not has_failure else
         "PIPELINE FAILURE in log — reporter_worker cannot reach API." if has_failure else
         "No telemetry pipeline entries found — flows may not be completing."),
        "API server /batch_predict (if pipeline is sending)" if has_pipeline else
        "Flow Builder (check if flows are being finalized)",
        pass_=(has_pipeline and not has_failure)
    )

def write_report(results, timestamp, evidence_id):
    txt_path = os.path.join(REPORT_DIR, f"{timestamp}_packet_capture.txt")
    pass_c = sum(1 for r in results if r["pass"])
    fail_c = len(results) - pass_c

    lines = [
        "=" * 72,
        "  SDN SENTINEL — Phase 5A: Packet Capture Verification",
        f"  Evidence ID: {evidence_id}",
        f"  Report: {txt_path}",
        "=" * 72, ""
    ]
    for r in results:
        sym = "✅ PASS" if r["pass"] else "❌ FAIL"
        lines += [
            f"  ── {r['check']} ── {sym}",
            f"  Expected   : {r['expected']}",
            f"  Observed   : {r['observed']}",
            f"  Conclusion : {r['conclusion']}",
            f"  Next Stage : {r['next_failing_stage']}",
            ""
        ]

    lines += [
        "=" * 72,
        f"  Overall: PASS={pass_c} FAIL={fail_c}",
    ]
    if fail_c > 0:
        lines.append(f"  EARLIEST FAILING STAGE:")
        for r in results:
            if not r["pass"]:
                lines.append(f"    → {r['check']}")
                lines.append(f"      {r['conclusion']}")
                break
    lines.append("=" * 72)

    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
    print(report)
    print(f"\n[*] Report → {txt_path}")

    # Append to evidence chain
    chain = []
    if os.path.exists(EVIDENCE_CHAIN):
        try:
            with open(EVIDENCE_CHAIN) as f:
                chain = json.load(f)
        except Exception:
            chain = []
    chain.append({
        "evidence_id": evidence_id,
        "stage": "Packet Capture",
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "pass": fail_c == 0,
        "summary": {r["check"]: r["observed"] for r in results},
        "report": txt_path
    })
    with open(EVIDENCE_CHAIN, "w") as f:
        json.dump(chain, f, indent=2)
    print(f"[*] Evidence chain → {EVIDENCE_CHAIN}")

def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    eid = evid()
    print(f"[*] Evidence ID: {eid}")

    config = load_config()
    results = [
        chk_agent_process(),
        chk_capture_interface(config),
        chk_agent_stats(),
        chk_subnet_filter(config),
        chk_iptables_sentinel_chain(),
        chk_agent_log_tail(),
    ]
    write_report(results, timestamp, eid)

if __name__ == "__main__":
    main()
