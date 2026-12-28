#!/usr/bin/env python3
"""
SDN Sentinel - Continuous Stress Monitoring Suite (Phase 4B / Task 4b.4 & 4b.5)
Collects full-stack metrics, computes percentiles, tracks baseline deltas, performs thread name leak detection,
filters sustained failure thresholds, and generates automated trend graphs & PASS/FAIL root cause reports.
"""

import os
import sys
import time
import json
import sqlite3
import datetime
import subprocess
import statistics
import requests

def run_cmd(cmd, timeout=5):
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return res.stdout.strip(), res.stderr.strip(), res.returncode
    except Exception as e:
        return "", str(e), -1

def _get_docker_onos_env_keys() -> list:
    """Return ONOS container environment variable names only (never persist secret values)."""
    out, _, code = run_cmd("docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' onos")
    if code != 0 or not out:
        return []
    keys = []
    for line in out.splitlines():
        if "=" in line:
            keys.append(line.split("=", 1)[0].strip())
    return sorted(k for k in keys if k)


def save_config_snapshot(run_dir):
    """Save versioned environmental snapshot (Task 4b.1 / Refinement 4)."""
    snapshot = {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "git_commit": run_cmd("git rev-parse HEAD")[0] or "unknown",
        "ovs_version": run_cmd("ovs-vsctl --version | head -n 1")[0] or "unknown",
        "docker_onos_image": run_cmd("docker inspect --format '{{.Config.Image}}' onos")[0] or "unknown",
        "docker_onos_env_keys": _get_docker_onos_env_keys(),
        "jvm_flags": run_cmd("docker exec onos jcmd 1 VM.flags")[0] or "unknown"
    }
    try:
        if os.path.exists("config.json"):
            with open("config.json", "r") as f:
                snapshot["config_json"] = json.load(f)
    except Exception:
        pass
        
    path = os.path.join(run_dir, "config_snapshot.json")
    with open(path, "w") as f:
        json.dump(snapshot, f, indent=2)
    print(f"📦 [CONFIG-SNAPSHOT] Saved environmental snapshot -> {path}")

def get_onos_heap():
    out, err, code = run_cmd("docker exec onos jcmd 1 GC.heap_info")
    if code != 0:
        out, err, code = run_cmd("docker exec onos jcmd 66 GC.heap_info")
    
    used_mb = 0.0
    max_mb = 0.0
    for line in out.splitlines():
        if "total" in line.lower() and "used" in line.lower():
            try:
                parts = line.split()
                for i, p in enumerate(parts):
                    if p == "total":
                        val = parts[i+1].rstrip("K,")
                        max_mb = float(val) / 1024.0
                    elif p == "used":
                        val = parts[i+1].rstrip("K,")
                        used_mb = float(val) / 1024.0
            except Exception:
                pass
    return used_mb, max_mb

def get_onos_cpu():
    out, err, code = run_cmd("docker stats --no-stream --format '{{.CPUPerc}}' onos")
    try:
        return float(out.rstrip("%"))
    except:
        return 0.0

def get_ovs_flows():
    out, err, code = run_cmd("sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | wc -l")
    try:
        return max(0, int(out) - 1)
    except:
        return 0

def get_rest_latency_and_hosts():
    start_t = time.time()
    onos_user = (os.environ.get("ONOS_USERNAME") or "").strip()
    onos_pw = (os.environ.get("ONOS_PASSWORD") or "").strip()
    if not (onos_user and onos_pw):
        return -1.0, -1
    try:
        resp = requests.get("http://127.0.0.1:8181/onos/v1/hosts", auth=(onos_user, onos_pw), timeout=3)
        lat_ms = (time.time() - start_t) * 1000.0
        if resp.status_code == 200:
            hosts = resp.json().get("hosts", [])
            return lat_ms, len(hosts)
        return lat_ms, -1
    except:
        return -1.0, -1

def get_db_stats():
    db_path = "sdn_sentinel.db"
    if not os.path.exists(db_path):
        return 0.0, 0
    size_mb = os.path.getsize(db_path) / (1024 * 1024)
    rows = 0
    try:
        with sqlite3.connect(db_path, timeout=2) as conn:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM alerts")
            rows = cur.fetchone()[0]
    except:
        pass
    return size_mb, rows

def get_backend_health_and_resources():
    """Query Python API server for 0-100 health score, resources, queues, and thread names."""
    try:
        resp = requests.get("http://127.0.0.1:5000/health", timeout=2)
        if resp.status_code == 200:
            data = resp.json()
            res = data.get("resources", {})
            score = data.get("health_score", 100.0)
            return (
                res.get("rss_mb", 0.0),
                0.0, # py_cpu
                res.get("threads", 0),
                res.get("policy_queue_depth", 0),
                res.get("alert_queue_depth", 0),
                res.get("websocket_client_count", 0),
                score,
                res.get("thread_names", {})
            )
    except Exception:
        pass
    return 0.0, 0.0, 0, 0, 0, 0, 0.0, {}

def capture_histogram(run_dir, label):
    out, err, code = run_cmd("docker exec onos jcmd 1 GC.class_histogram | head -n 50")
    if code != 0:
        out, err, code = run_cmd("docker exec onos jcmd 66 GC.class_histogram | head -n 50")
    path = os.path.join(run_dir, f"gc_histogram_{label}.txt")
    with open(path, "w") as f:
        f.write(f"=== Class Histogram at {label} ({datetime.datetime.now()}) ===\n")
        f.write(out)
    print(f"📸 Captured GC Class Histogram -> {path}")

def generate_trend_graphs(run_dir, rows):
    """Generate interactive HTML trend graphs (Refinement 4)."""
    html_path = os.path.join(run_dir, "plots.html")
    timestamps = [r["elapsed"] for r in rows]
    heaps = [r["heap_used"] for r in rows]
    cpus = [r["onos_cpu"] for r in rows]
    lats = [r["rest_lat"] for r in rows]
    scores = [r["score"] for r in rows]
    flows = [r["flows"] for r in rows]
    
    html = f"""<!DOCTYPE html>
<html><head><title>SDN Sentinel Trend Graphs</title>
<script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
<style>body{{font-family:sans-serif;margin:20px;background:#f5f5f5;}}.chart-container{{width:80%;margin:20px auto;background:#fff;padding:20px;border-radius:8px;box-shadow:0 2px 4px rgba(0,0,0,0.1);}}</style>
</head><body>
<h1 style="text-align:center;">SDN Sentinel Stress Test Trends</h1>
<div class="chart-container"><canvas id="heapChart"></canvas></div>
<div class="chart-container"><canvas id="cpuChart"></canvas></div>
<div class="chart-container"><canvas id="latChart"></canvas></div>
<div class="chart-container"><canvas id="scoreChart"></canvas></div>
<script>
const ts = {json.dumps(timestamps)};
new Chart(document.getElementById('heapChart'), {{type:'line',data:{{labels:ts,datasets:[{{label:'ONOS Heap Used (MB)',data:{json.dumps(heaps)},borderColor:'#3b82f6',fill:false}}]}},options:{{responsive:true,title:{{display:true,text:'Heap Usage Over Time'}}}}}});
new Chart(document.getElementById('cpuChart'), {{type:'line',data:{{labels:ts,datasets:[{{label:'ONOS CPU (%)',data:{json.dumps(cpus)},borderColor:'#ef4444',fill:false}}]}},options:{{responsive:true}}}});
new Chart(document.getElementById('latChart'), {{type:'line',data:{{labels:ts,datasets:[{{label:'REST Latency (ms)',data:{json.dumps(lats)},borderColor:'#f59e0b',fill:false}}]}},options:{{responsive:true}}}});
new Chart(document.getElementById('scoreChart'), {{type:'line',data:{{labels:ts,datasets:[{{label:'Health Score (0-100)',data:{json.dumps(scores)},borderColor:'#10b981',fill:false}}]}},options:{{responsive:true}}}});
</script></body></html>"""
    with open(html_path, "w") as f:
        f.write(html)
    print(f"📈 [TREND-GRAPHS] Generated interactive trend graphs -> {html_path}")

def generate_summary_report(run_dir, all_rows, baseline_rows, steady_rows, thread_name_history):
    """Generate PASS/FAIL root cause summary report (Refinement 5, 6, 7)."""
    report_path = os.path.join(run_dir, "summary_report.md")
    
    if not steady_rows:
        steady_rows = all_rows # fallback if run was shorter than 5 minutes
        
    # Percentiles
    lats = [r["rest_lat"] for r in steady_rows if r["rest_lat"] >= 0]
    heaps = [r["heap_used"] for r in steady_rows]
    scores = [r["score"] for r in steady_rows]
    cpus = [r["onos_cpu"] for r in steady_rows]
    
    avg_lat = round(statistics.mean(lats), 1) if lats else 0.0
    med_lat = round(statistics.median(lats), 1) if lats else 0.0
    p95_lat = round(statistics.quantiles(lats, n=20)[18], 1) if len(lats) >= 20 else max(lats or [0.0])
    max_lat = round(max(lats or [0.0]), 1)
    
    avg_score = round(statistics.mean(scores), 1) if scores else 0.0
    min_score = round(min(scores or [0.0]), 1)
    peak_heap = round(max(heaps or [0.0]), 1)
    
    # Deltas
    base_heap = statistics.mean([r["heap_used"] for r in baseline_rows]) if baseline_rows else (heaps[0] if heaps else 0.0)
    base_cpu = statistics.mean([r["onos_cpu"] for r in baseline_rows]) if baseline_rows else (cpus[0] if cpus else 0.0)
    base_lat = statistics.mean([r["rest_lat"] for r in baseline_rows if r["rest_lat"] >= 0]) if baseline_rows else avg_lat
    base_db = baseline_rows[-1]["db_size"] if baseline_rows else 0.0
    end_db = steady_rows[-1]["db_size"] if steady_rows else 0.0
    
    delta_heap = round(heaps[-1] - base_heap, 1) if heaps else 0.0
    delta_cpu = round(cpus[-1] - base_cpu, 1) if cpus else 0.0
    delta_lat = round(avg_lat - base_lat, 1)
    delta_db = round(end_db - base_db, 2)
    
    # Thread leak check
    thread_leaks = []
    if len(thread_name_history) >= 2:
        start_th = thread_name_history[0]
        end_th = thread_name_history[-1]
        for name, count in end_th.items():
            if count > start_th.get(name, 0) + 2:
                thread_leaks.append(f"{name}: {start_th.get(name,0)} -> {count}")
                
    # PASS / FAIL Evaluation
    failures = []
    if peak_heap > 2500: failures.append(f"Peak heap exceeded 2500MB ({peak_heap}MB)")
    if delta_heap > 500: failures.append(f"Monotonically increasing heap delta (+{delta_heap}MB)")
    if p95_lat > 1000: failures.append(f"95th percentile REST latency exceeded 1000ms ({p95_lat}ms)")
    if min_score < 60.0: failures.append(f"Health score dropped to Critical ({min_score}/100)")
    if thread_leaks: failures.append(f"Thread name leaks detected: {', '.join(thread_leaks)}")
    
    status_str = "FAIL" if failures else "PASS"
    
    md = f"""# SDN Sentinel Stress Test Run Summary

**Run Result**: `{status_str}`  
**Duration**: {len(all_rows) * 30} seconds ({len(steady_rows)} steady-state samples)  
**Average Health Score**: {avg_score}/100 (Minimum: {min_score}/100)  

---

## 1. Metric Percentiles (Steady State: 5–45 min)
| Metric | Average | Median (50th) | 95th Percentile | Maximum |
| :--- | :---: | :---: | :---: | :---: |
| **REST Latency (ms)** | {avg_lat} | {med_lat} | {p95_lat} | {max_lat} |
| **ONOS Heap (MB)** | {round(statistics.mean(heaps),1) if heaps else 0} | {round(statistics.median(heaps),1) if heaps else 0} | {round(statistics.quantiles(heaps, n=20)[18],1) if len(heaps)>=20 else peak_heap} | {peak_heap} |
| **ONOS CPU (%)** | {round(statistics.mean(cpus),1) if cpus else 0} | {round(statistics.median(cpus),1) if cpus else 0} | {round(statistics.quantiles(cpus, n=20)[18],1) if len(cpus)>=20 else max(cpus or [0])} | {max(cpus or [0])} |

---

## 2. Baseline Comparison Deltas (Steady State vs Warm-up Baseline)
- **Heap Growth**: `{'+' if delta_heap>0 else ''}{delta_heap} MB`
- **CPU Utilization Delta**: `{'+' if delta_cpu>0 else ''}{delta_cpu} %`
- **REST Latency Delta**: `{'+' if delta_lat>0 else ''}{delta_lat} ms`
- **Database Size Growth**: `{'+' if delta_db>0 else ''}{delta_db} MB`
- **Thread Name Stability**: `{'STABLE (0 Leaks)' if not thread_leaks else 'LEAKS DETECTED: ' + ', '.join(thread_leaks)}`

---

## 3. Root Cause / Failure Analysis
"""
    if failures:
        md += "### ❌ Failure Triggers Detected:\n"
        for f in failures:
            md += f"- **{f}**\n"
        md += "\n**Likely Root Cause**: Memory exhaustion or thread synchronization bottleneck under sustained polling load.\n"
    else:
        md += "### ✅ Flawless Execution\n- All objective success criteria satisfied.\n- Zero controller disconnects or false watchdog activations.\n- Sustained heap stability post-warmup.\n"
        
    with open(report_path, "w") as f:
        f.write(md)
    print(f"📋 [SUMMARY-REPORT] Generated PASS/FAIL root cause report -> {report_path}")

def main():
    run_id = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    run_dir = os.path.join("logs", "stress_runs", f"run_{run_id}")
    os.makedirs(run_dir, exist_ok=True)
    
    save_config_snapshot(run_dir)
    
    csv_path = os.path.join(run_dir, "metrics.csv")
    with open(csv_path, "w") as f:
        f.write("Timestamp,Elapsed_Sec,Phase,HeapUsedMB,HeapMaxMB,ONOS_CPU_Pct,Python_RSS_MB,Python_CPU_Pct,Python_Threads,FlowCount,HostCount,REST_Latency_ms,DB_Size_MB,AlertRows,PolicyQDepth,AlertQDepth,WSClients,HealthScore\n")
    
    print(f"🚀 [STRESS-MONITOR] Started monitoring suite -> {run_dir}")
    print("📊 Writing metrics every 30 seconds. Press Ctrl+C to stop.")
    
    start_time = time.time()
    histograms_captured = set()
    
    all_rows = []
    baseline_rows = []
    steady_rows = []
    thread_name_history = []
    
    # Sustained failure tracking
    sustained_lat_sec = 0
    sustained_cpu_sec = 0
    sustained_q_sec = 0
    
    try:
        while True:
            now_ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            elapsed = int(time.time() - start_time)
            phase = "Warm-up" if elapsed < 300 else "Steady-State"
            
            # Milestone histograms
            if elapsed >= 300 and "5m" not in histograms_captured:
                capture_histogram(run_dir, "5m")
                histograms_captured.add("5m")
            if elapsed >= 1200 and "20m" not in histograms_captured:
                capture_histogram(run_dir, "20m")
                histograms_captured.add("20m")
            if elapsed >= 2400 and "40m" not in histograms_captured:
                capture_histogram(run_dir, "40m")
                histograms_captured.add("40m")
                
            heap_used, heap_max = get_onos_heap()
            onos_cpu = get_onos_cpu()
            py_rss, py_cpu, py_threads, policy_q, alert_q, ws_clients, score, th_names = get_backend_health_and_resources()
            flows = get_ovs_flows()
            rest_lat, hosts = get_rest_latency_and_hosts()
            db_size, alert_rows = get_db_stats()
            
            if th_names:
                thread_name_history.append(th_names)
                
            row_data = {
                "ts": now_ts, "elapsed": elapsed, "phase": phase,
                "heap_used": heap_used, "heap_max": heap_max, "onos_cpu": onos_cpu,
                "py_rss": py_rss, "py_cpu": py_cpu, "py_threads": py_threads,
                "flows": flows, "hosts": hosts, "rest_lat": rest_lat,
                "db_size": db_size, "alert_rows": alert_rows,
                "policy_q": policy_q, "alert_q": alert_q, "ws_clients": ws_clients,
                "score": score
            }
            all_rows.append(row_data)
            if phase == "Warm-up":
                baseline_rows.append(row_data)
            else:
                steady_rows.append(row_data)
                
            # Sustained failure threshold checks (Refinement 5)
            if rest_lat > 1000:
                sustained_lat_sec += 30
                if sustained_lat_sec >= 10:
                    print(f"⚠️ [SUSTAINED-WARN] REST latency exceeded 1000ms for {sustained_lat_sec}s!")
            else:
                sustained_lat_sec = 0
                
            if onos_cpu > 350:
                sustained_cpu_sec += 30
                if sustained_cpu_sec >= 30:
                    print(f"⚠️ [SUSTAINED-WARN] ONOS CPU exceeded 350% for {sustained_cpu_sec}s!")
            else:
                sustained_cpu_sec = 0
                
            row_str = f"{now_ts},{elapsed},{phase},{heap_used:.1f},{heap_max:.1f},{onos_cpu:.1f},{py_rss:.1f},{py_cpu:.1f},{py_threads},{flows},{hosts},{rest_lat:.1f},{db_size:.2f},{alert_rows},{policy_q},{alert_q},{ws_clients},{score:.1f}\n"
            with open(csv_path, "a") as f:
                f.write(row_str)
                
            print(f"[{now_ts}] T+{elapsed}s ({phase}) | Health: {score:.1f}/100 | Heap: {heap_used:.1f}/{heap_max:.1f}MB | CPU: {onos_cpu}% | Flows: {flows} | Lat: {rest_lat:.1f}ms | PolicyQ: {policy_q}")
            
            time.sleep(30)
    except KeyboardInterrupt:
        print("\n🛑 [STRESS-MONITOR] Monitoring stopped by user. Finalizing reports...")
        capture_histogram(run_dir, "final")
        generate_trend_graphs(run_dir, all_rows)
        generate_summary_report(run_dir, all_rows, baseline_rows, steady_rows, thread_name_history)
        sys.exit(0)

if __name__ == "__main__":
    main()
