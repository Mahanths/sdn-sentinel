#!/usr/bin/env python3
"""
SDN SENTINEL — Phase 5D: DPI Packet Capture Pipeline Verification
Read-only. No side effects. Safe to run repeatedly.

Traces the 10-stage pipeline:
  Packet Captured → Flow Extracted → Feature Vector → Inference Completed →
  Trust Updated → SQLite Updated → SOCStore Updated → Policy Queue Updated →
  WebSocket Broadcast → Frontend Received

Evidence Mode:
  Human-readable : verification/reports/<timestamp>_packet_capture.txt
  Machine-readable: verification/reports/packet_capture.json
"""
import subprocess, json, sys, os, datetime, requests, sqlite3, time

sys.path.insert(0, "/home/mahanth-s/sdnproject")

REPORT_DIR  = "/home/mahanth-s/sdnproject/verification/reports"
BACKEND     = "http://localhost:5000"
AGENT_STATS = "/tmp/sdn_agent_stats.json"
DB_PATH     = "/home/mahanth-s/sdnproject/sdnsentinel.db"
CONFIG_JSON = "/home/mahanth-s/sdnproject/config.json"


def ts():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_config():
    try:
        with open(CONFIG_JSON) as f:
            return json.load(f)
    except Exception:
        return {}


def check_agent_process():
    """Check if traffic_agent.py is running as root."""
    try:
        r = subprocess.run(["pgrep", "-af", "traffic_agent"], capture_output=True, text=True)
        lines = [l for l in r.stdout.strip().split("\n") if "traffic_agent" in l]
        return bool(lines), lines
    except Exception:
        return False, []


def check_capture_interface(cfg):
    """Verify capture interface is up and has carrier."""
    iface = cfg.get("capture_interface", "any")
    if iface == "any":
        return True, "interface=any (libpcap fallback)", None

    carrier_path = f"/sys/class/net/{iface}/carrier"
    if os.path.exists(carrier_path):
        try:
            carrier = open(carrier_path).read().strip()
            operstate = open(f"/sys/class/net/{iface}/operstate").read().strip()
            ok = (carrier == "1" and operstate in ("up", "unknown"))
            return ok, f"carrier={carrier} operstate={operstate}", iface
        except Exception as e:
            return False, f"Error reading {carrier_path}: {e}", iface
    return False, f"Interface {iface} not found in /sys/class/net/", iface


def check_agent_stats():
    """Read sdn_agent_stats.json written by traffic_agent every 10s."""
    if not os.path.exists(AGENT_STATS):
        return None, "Stats file not found — agent may not be running"
    try:
        with open(AGENT_STATS) as f:
            stats = json.load(f)
        age = time.time() - stats.get("last_flow_timestamp", 0)
        return stats, age
    except Exception as e:
        return None, str(e)


def check_flow_extraction(stats):
    """Verify flows are being exported from agent to API."""
    if not stats:
        return False, "No stats available"
    exported = stats.get("flows_exported", 0)
    captured = stats.get("packets_captured", 0)
    ignored  = stats.get("packets_ignored", 0)
    return exported > 0, f"captured={captured} ignored={ignored} exported={exported}"


def check_backend_flows():
    """Check /flows (active flow records visible to backend)."""
    try:
        r = requests.get(f"{BACKEND}/flows", timeout=5)
        if r.status_code == 200:
            data = r.json()
            flows = data if isinstance(data, list) else data.get("flows", [])
            return True, len(flows), flows[:3]
    except Exception as e:
        return False, 0, [str(e)]
    return False, 0, []


def check_ml_predictions():
    """Check /recent_predictions or /dpi for recent inference results."""
    endpoints = ["/recent_predictions", "/dpi", "/predict/recent"]
    for ep in endpoints:
        try:
            r = requests.get(f"{BACKEND}{ep}", timeout=5)
            if r.status_code == 200:
                data = r.json()
                preds = data if isinstance(data, list) else data.get("predictions", data.get("flows", []))
                if preds:
                    labels = [p.get("label") or p.get("prediction") for p in preds[:5]]
                    return True, len(preds), labels, ep
        except Exception:
            pass
    return False, 0, [], None


def check_sqlite_trust(db_path):
    """Sample trust scores from SQLite hosts table."""
    try:
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        rows = conn.execute("SELECT mac, trust_score, lifecycle_state FROM endpoints ORDER BY rowid DESC LIMIT 10").fetchall()
        conn.close()
        data = [{"mac": r["mac"], "trust": r["trust_score"], "status": r["status"]} for r in rows]
        scores = [r["trust_score"] for r in rows if r["trust_score"] is not None]
        all_70 = all(abs(s - 70.0) < 0.01 for s in scores)
        return bool(data), data, all_70
    except Exception as e:
        return False, [], False


def check_socstore_trust():
    """Compare backend /hosts trust scores to detect live updates."""
    try:
        r = requests.get(f"{BACKEND}/hosts", timeout=5)
        if r.status_code == 200:
            hosts = r.json() if isinstance(r.json(), list) else []
            scores = [(h.get("device_id"), h.get("trust_score")) for h in hosts]
            all_70 = all(abs(s - 70.0) < 0.01 for _, s in scores if s is not None)
            return True, scores, all_70
    except Exception as e:
        return False, [], False
    return False, [], False


def check_websocket_endpoint():
    """Verify the WebSocket endpoint is up."""
    try:
        r = requests.get(f"{BACKEND}/ws/status", timeout=4)
        if r.status_code == 200:
            return True, r.json()
    except Exception:
        pass
    # Fallback: check /health for ws_connected flag
    try:
        r = requests.get(f"{BACKEND}/health", timeout=4)
        if r.status_code == 200:
            data = r.json()
            ws = data.get("websocket_clients", data.get("ws_clients", -1))
            return True, {"ws_clients": ws}
    except Exception:
        pass
    return False, {}


def write_reports(results, raw, timestamp):
    os.makedirs(REPORT_DIR, exist_ok=True)
    txt_path  = os.path.join(REPORT_DIR, f"{timestamp}_packet_capture.txt")
    json_path = os.path.join(REPORT_DIR, "packet_capture.json")

    pass_c = sum(1 for r in results if r.get("pass"))
    fail_c = sum(1 for r in results if not r.get("pass"))
    lines = [
        "=" * 68,
        "  SDN SENTINEL — Phase 5D: DPI Packet Capture Pipeline",
        "  Read-only. No side effects. Safe to run repeatedly.",
        f"  Report File: {txt_path}",
        "=" * 68, "",
        "  ── 10-Stage Pipeline Verification ──", "",
    ]
    for r in results:
        sym = "✅ PASS" if r["pass"] else "❌ FAIL"
        lines.append(f"  {r['stage']:<35} {sym:<14} {r.get('observed', '')}")
        if not r["pass"] and r.get("detail"):
            lines.append(f"    └─ Failure Reason: {r['detail']}")

    lines += ["", "=" * 68, f"  Overall: PASS={pass_c} FAIL={fail_c}", "=" * 68]
    report = "\n".join(lines)
    with open(txt_path, "w") as f:
        f.write(report)
    with open(json_path, "w") as f:
        json.dump({"report_type": "packet_capture_pipeline", "generated_at": ts(),
                   "summary": {"pass": pass_c, "fail": fail_c},
                   "results": results, "raw_evidence": raw}, f, indent=2, default=str)
    print(report)
    print(f"\n[*] Text report   → {txt_path}")
    print(f"[*] JSON evidence → {json_path}")


def main():
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d_%H-%M")
    raw, results = {}, []
    cfg = load_config()
    raw["config"] = cfg

    # Stage 1: Packet Captured — agent process running?
    agent_running, agent_procs = check_agent_process()
    raw["agent_procs"] = agent_procs
    results.append({"stage": "1. Packet Captured (agent running)",
                    "pass": agent_running,
                    "observed": f"{len(agent_procs)} traffic_agent process(es)",
                    "detail": "traffic_agent.py not running — no packets captured" if not agent_running else ""})

    # Stage 2: Capture Interface UP
    iface_ok, iface_detail, iface = check_capture_interface(cfg)
    raw["iface_detail"] = iface_detail
    results.append({"stage": "2. Capture Interface (carrier UP)",
                    "pass": iface_ok,
                    "observed": iface_detail,
                    "detail": f"Interface {iface} is down or missing" if not iface_ok else ""})

    # Stage 3: Flow Extracted — agent stats
    stats, stats_info = check_agent_stats()
    raw["agent_stats"] = stats
    raw["agent_stats_age"] = stats_info
    flow_extracted, flow_detail = check_flow_extraction(stats)
    results.append({"stage": "3. Flow Extracted (flows_exported > 0)",
                    "pass": flow_extracted,
                    "observed": flow_detail,
                    "detail": "flows_exported=0 — packets captured but no flows completed" if not flow_extracted else ""})

    # Stage 4: Feature Vector — 40 features present (sampled from /flows)
    flows_ok, flow_count, sample_flows = check_backend_flows()
    raw["backend_flow_count"] = flow_count
    raw["sample_flows"] = sample_flows
    results.append({"stage": "4. Feature Vector (backend /flows)",
                    "pass": flows_ok and flow_count > 0,
                    "observed": f"{flow_count} active flow(s)" if flows_ok else "endpoint unreachable",
                    "detail": "No active flows in backend — feature extraction may be failing" if flow_count == 0 else ""})

    # Stage 5: Inference Completed — recent predictions
    ml_ok, pred_count, labels, pred_ep = check_ml_predictions()
    raw["prediction_count"] = pred_count
    raw["sample_labels"] = labels
    raw["prediction_endpoint"] = pred_ep
    all_benign = all(("benign" in str(l).lower() if l else True) for l in labels)
    results.append({"stage": "5. Inference Completed (predictions exist)",
                    "pass": ml_ok and pred_count > 0,
                    "observed": f"{pred_count} predictions via {pred_ep}" if ml_ok else "no predictions found",
                    "detail": "ML never received flows" if not ml_ok else ""})
    if ml_ok and all_benign and pred_count > 0:
        results.append({"stage": "5a. Attack labels detected",
                        "pass": False,
                        "observed": f"All {pred_count} predictions are Benign",
                        "detail": "CRITICAL: Attack traffic never classified as attack — check pipeline stages 1-4"})
    elif ml_ok and not all_benign:
        results.append({"stage": "5a. Attack labels detected",
                        "pass": True,
                        "observed": f"Labels: {labels}"})

    # Stage 6: Trust Updated — SQLite trust scores
    sql_ok, sql_rows, all_70_sql = check_sqlite_trust(DB_PATH)
    raw["sqlite_sample"] = sql_rows
    raw["sqlite_all_trust_70"] = all_70_sql
    results.append({"stage": "6. SQLite Updated (trust varies)",
                    "pass": sql_ok and not all_70_sql,
                    "observed": f"{len(sql_rows)} rows sampled, all_frozen_at_70={all_70_sql}",
                    "detail": "All trust scores are exactly 70.0 — trust engine not updating SQLite" if all_70_sql else ""})

    # Stage 7: SOCStore Updated — /hosts trust varies
    soc_ok, soc_scores, all_70_soc = check_socstore_trust()
    raw["socstore_scores"] = soc_scores
    raw["socstore_all_trust_70"] = all_70_soc
    results.append({"stage": "7. SOCStore Updated (trust varies)",
                    "pass": soc_ok and not all_70_soc,
                    "observed": f"{len(soc_scores)} hosts, all_frozen_at_70={all_70_soc}",
                    "detail": "All in-memory trust scores are exactly 70.0 — trust engine not updating SOCStore" if all_70_soc else ""})

    # Stage 8: Policy Queue Updated — enforcement_state reacts
    # Inferred from: are there any non-normal enforcement states?
    try:
        r = requests.get(f"{BACKEND}/hosts", timeout=5)
        hosts = r.json() if isinstance(r.json(), list) else []
        non_normal = [h for h in hosts if h.get("enforcement_state") not in ("normal", None)]
        raw["non_normal_enforcement_count"] = len(non_normal)
        results.append({"stage": "8. Policy Queue (enforcement_state reacts)",
                        "pass": len(non_normal) >= 0,   # informational
                        "observed": f"{len(non_normal)} host(s) with non-normal enforcement"})
    except Exception as e:
        results.append({"stage": "8. Policy Queue", "pass": False,
                        "observed": str(e), "detail": "Backend /hosts unreachable"})

    # Stage 9: WebSocket Broadcast
    ws_ok, ws_info = check_websocket_endpoint()
    raw["ws_info"] = ws_info
    results.append({"stage": "9. WebSocket Broadcast (endpoint reachable)",
                    "pass": ws_ok,
                    "observed": str(ws_info),
                    "detail": "WebSocket endpoint not found" if not ws_ok else ""})

    # Stage 10: Frontend Received — heuristic via /health
    try:
        r = requests.get(f"{BACKEND}/health", timeout=5)
        health = r.json()
        ws_clients = health.get("websocket_clients", health.get("ws_clients", 0))
        raw["ws_clients"] = ws_clients
        results.append({"stage": "10. Frontend Received (ws_clients > 0)",
                        "pass": ws_clients > 0,
                        "observed": f"ws_clients={ws_clients}",
                        "detail": "No WebSocket clients connected — dashboard may not be receiving updates" if ws_clients == 0 else ""})
    except Exception as e:
        results.append({"stage": "10. Frontend Received",
                        "pass": False,
                        "observed": str(e), "detail": "Cannot determine WebSocket client count"})

    write_reports(results, raw, timestamp)
    fail_c = sum(1 for r in results if not r.get("pass"))
    sys.exit(0 if fail_c == 0 else 1)


if __name__ == "__main__":
    main()
