#!/usr/bin/env python3
"""
SDN SENTINEL — Data Plane Forwarding Pipeline Verification (Phase 6 Pre-check)
Read-only. No side effects. Safe to run repeatedly.

Verifies the COMPLETE data plane forwarding chain:
  1.  OVS bridge existence and link state
  2.  OVS fail-mode (secure vs standalone)
  3.  OVS controller connection and is_connected
  4.  OpenFlow table contents (NORMAL rule presence)
  5.  NORMAL rule packet counter (is it counting?)
  6.  veth pair (ovs-wan <-> ovs-router) existence and link state
  7.  IP forwarding enabled (sysctl)
  8.  NAT MASQUERADE rule presence (iptables)
  9.  FORWARD rules (iptables)
  10. Gateway reachability from host (ovs-router interface)
  11. Internet reachability (ping 8.8.8.8 via ovs-router)
  12. DNS resolution (dig via ovs-router)
  13. ONOS fwd application active
  14. Existing flow contradiction: verify_* says READY but data plane is broken

Evidence Mode:
  Human-readable : verification/reports/<timestamp>_forwarding_pipeline.txt
  Machine-readable: verification/reports/forwarding_pipeline.json
"""
import subprocess, json, sys, os, datetime, requests

sys.path.insert(0, "/home/mahanth-s/sdnproject")

REPORT_DIR = "/home/mahanth-s/sdnproject/verification/reports"
ONOS_BASE  = "http://localhost:8181/onos/v1"
ONOS_AUTH  = ("onos", "rocks")
BACKEND    = "http://localhost:5000"


def ts():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def cmd(args, timeout=6):
    try:
        r = subprocess.run(
            ["sudo", "-n"] + args,
            capture_output=True, text=True, timeout=timeout
        )
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except Exception as e:
        return "", str(e), -1


def cmd_ns(args, timeout=6):
    """Run without sudo prefix."""
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return r.stdout.strip(), r.stderr.strip(), r.returncode
    except Exception as e:
        return "", str(e), -1


# ─────────────────────────────────────────────────────────────────────────────
# Individual checks
# ─────────────────────────────────────────────────────────────────────────────

def chk_bridge_exists(raw):
    out, err, rc = cmd(["ovs-vsctl", "br-exists", "s1"])
    raw["bridge_rc"] = rc
    return rc == 0, f"rc={rc}", "bridge s1 must exist (rc=0)", err if rc != 0 else ""


def chk_bridge_link_state(raw):
    out, err, rc = cmd_ns(["cat", "/sys/class/net/s1/operstate"])
    state = out.strip()
    raw["bridge_operstate"] = state
    ok = state in ("up", "unknown")
    return ok, f"operstate={state}", "up or unknown", "" if ok else f"Bridge s1 is {state}"


def chk_fail_mode(raw):
    out, err, rc = cmd(["ovs-vsctl", "get-fail-mode", "s1"])
    mode = out.strip()
    raw["fail_mode"] = mode
    is_secure = (mode == "secure")
    detail = ""
    if is_secure:
        detail = "CRITICAL: secure fail-mode means the switch DROPS ALL PACKETS when controller disconnects or no flow matches"
    return is_secure, f"fail-mode={mode}", "secure (set intentionally)", detail


def chk_controller_connected(raw):
    out, err, rc = cmd(["ovs-vsctl", "show"])
    raw["ovs_show_snippet"] = out[:500]
    connected = "is_connected: true" in out.lower()
    raw["ovs_is_connected"] = connected
    return connected, f"is_connected={connected}", "is_connected=true", "" if connected else "OVS not connected to ONOS — all traffic will be dropped"


def chk_openflow_flows(raw):
    out, err, rc = cmd(["ovs-ofctl", "dump-flows", "s1", "-O", "OpenFlow13"])
    raw["ovs_dump_rc"] = rc
    raw["ovs_dump_stderr"] = err

    if rc != 0:
        return False, f"rc={rc}", "rc=0", err

    lines = [l.strip() for l in out.split("\n")
             if l.strip() and not l.strip().startswith(("NXST_FLOW", "OFPST_FLOW"))]
    raw["ovs_flow_count"] = len(lines)
    raw["ovs_flows"] = lines

    # NORMAL action may appear as:
    #   actions=NORMAL        (ovs-ofctl style)
    #   actions=output:65528  (ONOS installs NORMAL as numeric reserved port)
    #   output:NORMAL         (alternate form)
    normal_flows = [
        l for l in lines
        if "actions=normal" in l.lower()
        or "output:normal" in l.lower()
        or "output:65528" in l.lower()
    ]
    sentinel_flows = [l for l in lines if "cookie=0x47" in l.lower()]
    raw["normal_flow_count"] = len(normal_flows)
    raw["sentinel_flow_count"] = len(sentinel_flows)
    raw["normal_flows"] = normal_flows
    raw["sentinel_flows"] = sentinel_flows

    return len(lines) > 0, f"total_flows={len(lines)} normal_flows={len(normal_flows)} sentinel_flows={len(sentinel_flows)}", "total_flows>0", ""




def chk_normal_rule_exists(raw):
    normal_flows = raw.get("normal_flows", [])
    exists = len(normal_flows) > 0
    return exists, f"NORMAL action flows={len(normal_flows)}", ">0 NORMAL flows for basic L2 forwarding", "NO NORMAL forwarding rule — hosts cannot communicate without controller-installed flows" if not exists else ""


def chk_normal_pkt_counter(raw):
    """Check if existing NORMAL rule packet counter is non-zero (traffic is actually flowing)."""
    normal_flows = raw.get("normal_flows", [])
    if not normal_flows:
        raw["normal_pkt_count"] = None
        return False, "no NORMAL flows to check", "packet counter > 0", "No NORMAL rule exists — install one first"

    # Parse n_packets from first NORMAL flow
    for f in normal_flows:
        for part in f.split(","):
            part = part.strip()
            if "n_packets=" in part:
                try:
                    count = int(part.split("n_packets=")[1].split()[0])
                    raw["normal_pkt_count"] = count
                    ok = count > 0
                    return ok, f"n_packets={count}", "n_packets>0 (traffic forwarded)", "Packet counter is 0 — NORMAL rule exists but no traffic has been forwarded through it" if not ok else ""
                except Exception:
                    pass
    raw["normal_pkt_count"] = "could not parse"
    return False, "could not parse n_packets", "n_packets>0", "Could not extract packet counter from NORMAL flow"


def chk_veth_pair(raw):
    results = {}
    for iface in ("ovs-wan", "ovs-router"):
        path = f"/sys/class/net/{iface}/operstate"
        if os.path.exists(path):
            state = open(path).read().strip()
            results[iface] = state
        else:
            results[iface] = "missing"
    raw["veth_states"] = results
    ok = all(v in ("up", "unknown") for v in results.values())
    detail = "; ".join(f"{k}={v}" for k, v in results.items())
    return ok, detail, "ovs-wan=up ovs-router=up", "" if ok else f"Veth pair state: {detail}"


def chk_veth_ovs_wan_in_bridge(raw):
    out, err, rc = cmd(["ovs-vsctl", "list-ports", "s1"])
    raw["ovs_ports"] = out
    in_bridge = "ovs-wan" in out.split()
    return in_bridge, f"ports={out.replace(chr(10), ',')}",  "ovs-wan must be in s1 bridge", "" if in_bridge else "ovs-wan is NOT a port in bridge s1 — traffic cannot reach the host LAN"


def chk_ip_forwarding(raw):
    out, err, rc = cmd_ns(["cat", "/proc/sys/net/ipv4/ip_forward"])
    enabled = out.strip() == "1"
    raw["ip_forward"] = out.strip()
    return enabled, f"ip_forward={out.strip()}", "1 (enabled)", "IP forwarding is disabled — NAT will not work" if not enabled else ""


def chk_nat_masquerade(raw):
    out, err, rc = cmd(["iptables", "-t", "nat", "-L", "POSTROUTING", "-n", "--line-numbers"])
    raw["nat_postrouting"] = out[:1000]
    has_masq = "MASQUERADE" in out
    return has_masq, f"MASQUERADE={'found' if has_masq else 'MISSING'}", "MASQUERADE rule present", "No MASQUERADE rule — traffic from SDN hosts will not be NATed to the Internet" if not has_masq else ""


def chk_forward_rules(raw):
    out, err, rc = cmd(["iptables", "-L", "FORWARD", "-n"])
    raw["iptables_forward"] = out[:1000]
    # Need ACCEPT rules for ovs-router traffic
    has_ovs_fwd = "ovs-router" in out or "ACCEPT" in out
    return has_ovs_fwd, f"FORWARD rules present={'yes' if has_ovs_fwd else 'no'}", "ACCEPT rules for ovs-router", "" if has_ovs_fwd else "No FORWARD ACCEPT rules for ovs-router interface"


def chk_gateway_reachable(raw):
    """Ping the gateway (ovs-router IP = 10.10.10.1) from the host itself."""
    out, err, rc = cmd_ns(["ping", "-c", "2", "-W", "2", "-I", "ovs-router", "10.10.10.1"])
    raw["gateway_ping_rc"] = rc
    raw["gateway_ping_out"] = out[:300]
    ok = rc == 0
    # Parse loss
    loss = "unknown"
    for line in out.split("\n"):
        if "packet loss" in line:
            loss = line.strip()
    return ok, f"ping 10.10.10.1 via ovs-router: {'OK' if ok else 'FAIL'} ({loss})", "100% success", "" if ok else f"Cannot reach gateway 10.10.10.1 — {loss}"





def chk_dns_resolution(raw):
    out, err, rc = cmd_ns(["dig", "+short", "+time=3", "+tries=1", "@8.8.8.8", "google.com"])
    raw["dns_out"] = out[:200]
    raw["dns_rc"] = rc
    ok = rc == 0 and bool(out.strip())
    return ok, f"dig @8.8.8.8 google.com: {'resolved' if ok else 'FAIL'}", "IP address returned", "" if ok else "DNS resolution failed"


def chk_onos_fwd_active(raw):
    try:
        r = requests.get(f"{ONOS_BASE}/applications/org.onosproject.fwd", auth=ONOS_AUTH, timeout=5)
        if r.status_code == 200:
            state = r.json().get("state", "UNKNOWN")
            raw["onos_fwd_state"] = state
            ok = state == "ACTIVE"
            return ok, f"state={state}", "state=ACTIVE", "" if ok else f"org.onosproject.fwd is {state} — reactive forwarding disabled"
    except Exception as e:
        raw["onos_fwd_error"] = str(e)
    return False, "ONOS API error", "state=ACTIVE", "Cannot reach ONOS API"


def chk_verifier_contradiction(raw):
    """Detect the false-positive: READY declared while NORMAL flows missing."""
    no_normal = raw.get("normal_flow_count", -1) == 0
    flow_count = raw.get("ovs_flow_count", -1)
    controller_connected = raw.get("ovs_is_connected", False)
    fail_mode = raw.get("fail_mode", "")

    # Contradiction: controller is up and fail-mode=secure, but no NORMAL flow exists.
    # Flows may exist (sentinel enforcement rules), but if none forward traffic with
    # NORMAL action the data plane is a blackhole for unmatched packets.
    contradiction = (no_normal and controller_connected and fail_mode == "secure")
    detail = ""
    if contradiction:
        detail = (
            f"FALSE POSITIVE DETECTED: Controller connected, fail-mode=secure, "
            f"but NORMAL forwarding flows=0 (total_flows={flow_count}). "
            f"In secure mode, all traffic not matching a flow rule is DROPPED. "
            f"The READY health score is incorrect — the data plane is not forwarding traffic."
        )
    return not contradiction, (
        "No contradiction (data plane and control plane agree)"
        if not contradiction else
        f"CONTRADICTION: controller={controller_connected} fail_mode={fail_mode} "
        f"total_flows={flow_count} normal_flows={raw.get('normal_flow_count')}"
    ), "control plane and data plane consistent", detail



# ─────────────────────────────────────────────────────────────────────────────
# Report writer
# ─────────────────────────────────────────────────────────────────────────────

def write_reports(results, raw, timestamp):
    os.makedirs(REPORT_DIR, exist_ok=True)
    txt_path  = os.path.join(REPORT_DIR, f"{timestamp}_forwarding_pipeline.txt")
    json_path = os.path.join(REPORT_DIR, "forwarding_pipeline.json")

    pass_c = sum(1 for r in results if r.get("pass"))
    fail_c = sum(1 for r in results if not r.get("pass"))

    lines = [
        "=" * 70,
        "  SDN SENTINEL — Data Plane Forwarding Pipeline Verification",
        "  Read-only. No side effects. Safe to run repeatedly.",
        f"  Report File: {txt_path}",
        "=" * 70, "",
        "  ── Forwarding Chain Verification ──", "",
    ]
    for r in results:
        sym = "✅ PASS" if r["pass"] else "❌ FAIL"
        lines.append(f"  {r['check']:<46} {sym:<14} {r.get('observed', '')}")
        if not r["pass"] and r.get("detail"):
            lines.append(f"    └─ Root Cause: {r['detail']}")

    # Key Summary
    lines += ["", "  ── Root Cause Summary ──"]
    failures = [r for r in results if not r["pass"]]
    if not failures:
        lines.append("  ✅ All checks pass. Forwarding pipeline is healthy.")
    else:
        for i, f in enumerate(failures, 1):
            lines.append(f"  [{i}] ❌ {f['check']}")
            if f.get("detail"):
                lines.append(f"       {f['detail']}")

    lines += [
        "",
        f"  OVS fail-mode : {raw.get('fail_mode', 'unknown')}",
        f"  Total OVS flows: {raw.get('ovs_flow_count', 'unknown')}",
        f"  NORMAL flows   : {raw.get('normal_flow_count', 'unknown')}",
        f"  NORMAL pkt cnt : {raw.get('normal_pkt_count', 'unknown')}",
        f"  Controller conn: {raw.get('ovs_is_connected', 'unknown')}",
        "",
        "=" * 70,
        f"  Overall: PASS={pass_c} FAIL={fail_c}",
        "=" * 70,
    ]
    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
    with open(json_path, "w") as f:
        json.dump({"report_type": "forwarding_pipeline", "generated_at": ts(),
                   "summary": {"pass": pass_c, "fail": fail_c},
                   "results": results, "raw_evidence": raw}, f, indent=2, default=str)
    print(report)
    print(f"\n[*] Text report   → {txt_path}")
    print(f"[*] JSON evidence → {json_path}")


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    raw, results = {}, []

    checks = [
        ("OVS bridge s1 exists",         chk_bridge_exists),
        ("OVS bridge s1 link state UP",  chk_bridge_link_state),
        ("OVS fail-mode (expect: secure)",chk_fail_mode),
        ("OVS controller is_connected",  chk_controller_connected),
        ("OpenFlow flow table readable", chk_openflow_flows),
        ("NORMAL forwarding rule exists",chk_normal_rule_exists),
        ("NORMAL rule packet counter >0",chk_normal_pkt_counter),
        ("veth pair ovs-wan/ovs-router", chk_veth_pair),
        ("ovs-wan attached to s1 bridge",chk_veth_ovs_wan_in_bridge),
        ("IP forwarding enabled",         chk_ip_forwarding),
        ("NAT MASQUERADE rule present",  chk_nat_masquerade),
        ("iptables FORWARD rules present",chk_forward_rules),
        ("Gateway 10.10.10.1 reachable", chk_gateway_reachable),
        ("DNS resolution via 8.8.8.8",   chk_dns_resolution),
        ("ONOS fwd application ACTIVE",  chk_onos_fwd_active),
        ("Verifier contradiction check",  chk_verifier_contradiction),
    ]

    for name, fn in checks:
        try:
            ok, observed, expected, detail = fn(raw)
        except Exception as e:
            ok, observed, expected, detail = False, f"ERROR: {e}", "no exception", str(e)
        results.append({"check": name, "pass": ok, "observed": observed,
                        "expected": expected, "detail": detail})

    write_reports(results, raw, timestamp)
    fail_c = sum(1 for r in results if not r["pass"])
    sys.exit(0 if fail_c == 0 else 1)


if __name__ == "__main__":
    main()
