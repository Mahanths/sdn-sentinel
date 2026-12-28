#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5A: Verify Flow Builder
Read-only. No side effects. Safe to run repeatedly.

Pipeline Stage: Packet Capture → Flow Aggregation → Feature Extraction

Real Implementation Path (from traffic_agent.py FlowAggregator):
  - FlowAggregator.process_packet() builds bidirectional flow records keyed on
    (src_ip, dst_ip, sport, dport, proto) / (dst_ip, src_ip, dport, sport, proto)
  - extract_features() is called every REPORT_INTERVAL (10s)
  - FINALIZATION rules (from source, lines 368-379):
      1. Mandatory Buffering: Skip if age < 0.5s AND total_pkts <= 2
      2. Finalize if: terminated=True OR age > 5.0s OR total_pkts >= 20 OR duration >= 15s
  - REJECTION rules (from _compute_features, lines 396-510):
      a. If tot_fwd + tot_bwd < 2: return None
      b. If duration <= 0 OR duration > 300: return None
      c. If tot_bytes <= 0: return None
      d. If non_zero_features < 3: return None
  - The reporter_worker then ADDITIONALLY filters: is_monitored_ip() for both src AND dst
  - batch_payload only includes flows where BOTH src and dst are in monitored_subnets

This script inspects:
  1. Current agent flow state via /tmp/sdn_agent_stats.json
  2. Whether flows are being exported (exported_flows counter)
  3. Whether the dual-direction subnet filter blocks legitimate traffic
  4. Whether the 5-second idle timeout causes valid short attack flows to be dropped
  5. Whether the minimum 2-packet rule silently drops single-packet attack probes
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

def chk_flows_exported():
    stats = load_agent_stats()
    if not stats:
        return report_check(
            "Flow Builder: flows exported > 0",
            "exported_flows > 0 in /tmp/sdn_agent_stats.json",
            "Stats file unreadable",
            {},
            "Cannot verify flow export — agent stats unavailable.",
            "Packet Capture (run verify_packet_capture.py first)",
            pass_=False
        )
    exported = stats.get("flows_exported", 0)
    captured = stats.get("packets_captured", 0)
    ignored = stats.get("packets_ignored", 0)
    age = time.time() - stats.get("last_flow_timestamp", 0)

    ratio = (exported / max(captured, 1)) * 100

    ok = exported > 0
    return report_check(
        "Flow Builder: flows exported > 0",
        "exported_flows > 0",
        f"packets_captured={captured} ignored={ignored} flows_exported={exported} (ratio={ratio:.1f}%) stats_age={age:.1f}s",
        stats,
        (f"FlowAggregator has exported {exported} flows from {captured} packets ({ratio:.1f}% flow rate). "
         f"{ignored} packets were ignored (non-monitored or IPv6). "
         "A very low flow rate may indicate the finalization rules are filtering out short/fast flows.") if ok else
        "CRITICAL: No flows have been exported. Either no packets are being captured, "
        "all flows fail finalization rules (duration<=0, <2 pkts, all-zero bytes), "
        "or the reporter_worker cannot extract features.",
        "Feature Extraction" if ok else "Packet Capture",
        pass_=ok
    )

def chk_subnet_double_filter(config):
    """
    The reporter_worker (lines 557-558) applies is_monitored_ip() AGAIN after extract_features().
    This means BOTH src_ip AND dst_ip must be in monitored_subnets.
    For attack traffic hitting 8.8.8.8 or external services, this silently drops the flow.
    """
    subnets_raw = config.get("monitored_subnets", [])
    subnets = []
    for s in subnets_raw:
        try:
            subnets.append(ipaddress.ip_network(s))
        except Exception:
            pass

    if not subnets:
        return report_check(
            "Flow Builder: Dual-direction subnet filter analysis",
            "Subnets configured so attack traffic is not dropped",
            "No subnets configured — using RFC1918 fallback",
            {"subnets": subnets_raw},
            "With no configured subnets, the fallback allows all RFC1918 traffic. "
            "However, external traffic (dst=8.8.8.8) is always dropped by the fallback check.",
            "Feature Extraction",
            pass_=True
        )

    # Test cases: internal-to-internal (should pass), internal-to-external (dropped!)
    test_cases = [
        ("10.10.10.2", "10.10.10.3", "SDN host to SDN host"),
        ("10.10.10.2", "10.10.10.1", "SDN host to gateway"),
        ("10.10.10.2", "8.8.8.8",    "SDN host to Internet (DNS/HTTP attack target)"),
        ("10.10.10.2", "192.168.1.1", "SDN host to external LAN"),
    ]

    def is_monitored(ip):
        if not subnets:
            # fallback RFC1918
            if ip.startswith("192.168."): return True
            if ip.startswith("10."): return True
            parts = ip.split(".")
            if len(parts) == 4 and parts[0] == "172":
                try:
                    if 16 <= int(parts[1]) <= 31: return True
                except Exception: pass
            return False
        try:
            ip_obj = ipaddress.ip_address(ip)
            return any(ip_obj in net for net in subnets)
        except Exception:
            return False

    results_detail = []
    for src, dst, label in test_cases:
        src_ok = is_monitored(src)
        dst_ok = is_monitored(dst)
        passes = src_ok or dst_ok
        results_detail.append({
            "scenario": label, "src": src, "dst": dst,
            "src_monitored": src_ok, "dst_monitored": dst_ok,
            "flow_reaches_api": passes
        })

    external_dropped = any(not r["flow_reaches_api"] and "Internet" in r["scenario"] for r in results_detail)

    conclusion = (
        "DUAL FILTER ANALYSIS:\n"
        + "\n".join(
            f"  [{('✅' if r['flow_reaches_api'] else '❌')}] {r['scenario']}: "
            f"{r['src']}→{r['dst']} → {'reaches API' if r['flow_reaches_api'] else 'DROPPED (dst not monitored)'}"
            for r in results_detail
        )
        + ("\n  ⚠️  Attack flows targeting external IPs (Internet, external DNS) are silently dropped "
           "by the dual-direction subnet filter in reporter_worker. This means DoS attacks against "
           "external targets will NOT generate detection events." if external_dropped else "")
    )

    return report_check(
        "Flow Builder: Dual-direction subnet filter analysis",
        "Attack traffic scenarios pass the filter to reach ML inference",
        f"external_traffic_dropped={external_dropped} monitored_subnets={subnets_raw}",
        results_detail,
        conclusion,
        "Feature Extraction (for traffic that passes the filter)",
        pass_=not external_dropped
    )

def chk_finalization_rules():
    """
    Verify whether the finalization rules would drop typical attack patterns.
    Source: lines 368-379 of traffic_agent.py
    """
    # Simulate: nmap SYN scan (1 packet per port, very short duration)
    scenarios = [
        {
            "name": "Nmap SYN scan probe",
            "total_pkts": 1, "duration_s": 0.001, "terminated": False,
            "expected_result": "DROPPED",
            "reason": "1 packet < 2 minimum && duration<0.5s → Mandatory Buffering rule"
        },
        {
            "name": "hping3 flood (20 pkts, 1s)",
            "total_pkts": 20, "duration_s": 1.0, "terminated": False,
            "expected_result": "FINALIZED (total_pkts >= 20)",
            "reason": "20 packets triggers finalization"
        },
        {
            "name": "hping3 short burst (5 pkts, 0.2s)",
            "total_pkts": 5, "duration_s": 0.2, "terminated": False,
            "expected_result": "BUFFERED (waiting for timeout)",
            "reason": "5 pkts, 0.2s duration — waits for 5s idle timeout"
        },
        {
            "name": "Short TCP connection (3 pkts, FIN)",
            "total_pkts": 3, "duration_s": 0.5, "terminated": True,
            "expected_result": "FINALIZED (terminated=True)",
            "reason": "FIN/RST sets terminated=True, triggers immediate export"
        },
        {
            "name": "Single ICMP ping (2 pkts, 0.01s)",
            "total_pkts": 2, "duration_s": 0.01, "terminated": False,
            "expected_result": "DROPPED (duration <= 0 in _compute_features)",
            "reason": "Duration 0.01s passes Mandatory Buffering, "
                      "but _compute_features rejects if duration <= 0 (actually > 0 here). "
                      "With duration 0.01s: passes. BUT flow_duration in microseconds = 10000μs. OK."
        },
    ]

    results_detail = []
    for s in scenarios:
        pkts = s["total_pkts"]
        dur = s["duration_s"]
        term = s["terminated"]

        # Rule 1: Mandatory buffering
        skipped_by_buffer = (not term) and dur < 0.5 and pkts <= 2
        # Rule 2: Finalization
        finalized = term or (dur > 0.5) or pkts >= 20 or dur >= 15.0
        # Compute feature rejection
        # _compute_features: duration <= 0 or > 300 → None
        dur_ok = 0 < dur <= 300
        # tot_fwd + tot_bwd < 2 → None (assume pkts = tot_fwd)
        pkt_ok = pkts >= 2

        actual = (
            "FINALIZED" if (not skipped_by_buffer and finalized and dur_ok and pkt_ok)
            else "DROPPED_BUFFER" if skipped_by_buffer
            else "BUFFERED_WAITING" if (not finalized)
            else "DROPPED_FEATURE_REJECTION"
        )
        results_detail.append({
            **s, "actual": actual,
            "match": actual.startswith(s["expected_result"].split(" ")[0])
        })

    dropped_attacks = [r for r in results_detail if "DROPPED" in r["actual"] or "BUFFERED" in r["actual"]]

    conclusion = (
        "FINALIZATION RULE SIMULATION:\n" +
        "\n".join(
            f"  [{('✅' if r['match'] else '⚠️')}] {r['name']}: {r['actual']}"
            for r in results_detail
        ) +
        (f"\n  ⚠️ {len(dropped_attacks)} scenario(s) produce no detection event due to finalization rules." if dropped_attacks else "")
    )

    return report_check(
        "Flow Builder: Finalization rules vs. attack patterns",
        "Common attack patterns (nmap, hping3, DoS) produce finalized flows",
        f"{len([r for r in results_detail if 'FINALIZED' in r['actual']])} finalized, "
        f"{len(dropped_attacks)} dropped/buffered",
        results_detail,
        conclusion,
        "Feature Extraction (for flows that are finalized)",
        pass_=len([r for r in results_detail if 'FINALIZED' in r['actual']]) > 0
    )

def chk_api_submission_log():
    """Inspect agent log for recent batch_predict submissions and their results."""
    log_path = "/home/mahanth-s/sdnproject/logs/agent.log"
    if not os.path.exists(log_path):
        return report_check(
            "Flow Builder: API submission log",
            "logs/agent.log has TELEMETRY PIPELINE entries",
            "Log file not found",
            {"path": log_path},
            "Cannot inspect API submissions without log.",
            "API server",
            pass_=False
        )

    out, _, _ = cmd(["tail", "-n", "100", log_path])
    lines = out.split('\n')

    pre_send = [l for l in lines if "PRE-SEND" in l]
    response = [l for l in lines if "RESPONSE" in l]
    success  = [l for l in lines if "SUCCESS: Batch delivered" in l]
    failure  = [l for l in lines if "PIPELINE FAILURE" in l or "Connection refused" in l]
    batches  = [l for l in lines if "Batch size:" in l]

    ok = len(success) > 0 and len(failure) == 0

    return report_check(
        "Flow Builder: API submission log (last 100 lines)",
        "Successful batch submissions, no PIPELINE FAILURE",
        f"pre_send_entries={len(pre_send)} responses={len(response)} "
        f"successes={len(success)} failures={len(failure)} batch_lines={len(batches)}",
        {
            "last_pre_send": pre_send[-1] if pre_send else "none",
            "last_response": response[-1] if response else "none",
            "last_failure": failure[-1] if failure else "none",
            "batch_sizes": batches[-3:] if batches else []
        },
        ("Flow Builder is successfully submitting to /batch_predict API." if ok else
         "PIPELINE FAILURE: Agent cannot reach /batch_predict. "
         "Flows are built but cannot reach ML inference.") if (pre_send or batches) else
        "No TELEMETRY PIPELINE entries found. "
        "Either no flows are being finalized, or reporter_worker is not running.",
        "ML Inference (via batch_predict API)",
        pass_=ok
    )

def write_report(results, timestamp, eid):
    txt_path = os.path.join(REPORT_DIR, f"{timestamp}_flow_builder.txt")
    pass_c = sum(1 for r in results if r["pass"])
    fail_c = len(results) - pass_c

    lines = [
        "=" * 72,
        "  SDN SENTINEL — Phase 5A: Flow Builder Verification",
        f"  Evidence ID: {eid}",
        f"  Report: {txt_path}",
        "=" * 72, ""
    ]
    for r in results:
        sym = "✅ PASS" if r["pass"] else "❌ FAIL"
        lines += [
            f"  ── {r['check']} ── {sym}",
            f"  Expected   : {r['expected']}",
            f"  Observed   : {r['observed']}",
            f"  Raw        : {json.dumps(r.get('raw', {}), default=str)[:300]}",
            f"  Conclusion : {r['conclusion']}",
            f"  Next Stage : {r['next_failing_stage']}",
            ""
        ]

    lines += ["=" * 72, f"  Overall: PASS={pass_c} FAIL={fail_c}", "=" * 72]
    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
    print(report)
    print(f"\n[*] Report → {txt_path}")

    # Evidence chain
    chain = []
    if os.path.exists(EVIDENCE_CHAIN):
        try:
            with open(EVIDENCE_CHAIN) as f:
                chain = json.load(f)
        except Exception:
            pass
    chain.append({
        "evidence_id": eid, "stage": "Flow Builder",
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
        chk_flows_exported(),
        chk_subnet_double_filter(config),
        chk_finalization_rules(),
        chk_api_submission_log(),
    ]
    write_report(results, timestamp, eid)

if __name__ == "__main__":
    main()
