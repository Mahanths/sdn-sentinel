#!/usr/bin/env python3
import os
import sys
import time
import json
import subprocess
import requests
import datetime

RUNTIME_DIR = "runtime_monitor"
BASELINE_DIR = f"{RUNTIME_DIR}/baseline_snapshot"
TRIGGER_DIR = f"{RUNTIME_DIR}/trigger_snapshot"
RECOVERY_DIR = f"{RUNTIME_DIR}/recovery_snapshot"

def run_cmd(cmd):
    try:
        return subprocess.check_output(cmd, shell=True, stderr=subprocess.STDOUT, universal_newlines=True).strip()
    except subprocess.CalledProcessError as e:
        return e.output.strip()

def get_json(url, auth=None):
    try:
        r = requests.get(url, auth=auth, timeout=3)
        if r.status_code == 200:
            return r.json()
        return None
    except:
        return None

def capture_snapshot(out_dir):
    os.makedirs(out_dir, exist_ok=True)
    onos_auth = ('onos', 'rocks')
    for ep in ['devices', 'hosts', 'flows', 'meters']:
        data = get_json(f"http://localhost:8181/onos/v1/{ep}", auth=onos_auth)
        with open(f"{out_dir}/onos_{ep}.json", "w") as f:
            json.dump(data or {}, f, indent=2)
    
    cmds = {
        "ovs_show.txt": "ovs-vsctl show",
        "ovs_flows.txt": "ovs-ofctl dump-flows s1 -O OpenFlow13",
        "ip_addr.txt": "ip addr",
        "ip_route.txt": "ip route",
        "ip_rule.txt": "ip rule",
        "iptables_filter.txt": "iptables -L -v -n",
        "iptables_nat.txt": "iptables -t nat -L -v -n",
        "docker_ps.txt": "docker ps",
        "disk.txt": "df -h"
    }
    for fname, cmd in cmds.items():
        with open(f"{out_dir}/{fname}", "w") as f:
            f.write(run_cmd(cmd))

    run_cmd(f"docker logs --tail 500 onos > {out_dir}/onos_log.txt")
    if os.path.exists("backend.log"):
        run_cmd(f"tail -n 500 backend.log > {out_dir}/backend_log.txt")
    if os.path.exists("telemetry.log"):
        run_cmd(f"tail -n 500 telemetry.log > {out_dir}/telemetry_log.txt")

def get_process_stats(name_grep):
    out = run_cmd(f"ps aux | grep '{name_grep}' | grep -v grep | awk '{{print $2, $3, $6}}'")
    if not out:
        return None
    parts = out.split('\n')[0].split()
    if len(parts) >= 3:
        pid = parts[0]
        try:
            threads = run_cmd(f"cat /proc/{pid}/status | grep Threads | awk '{{print $2}}'")
            fds = run_cmd(f"ls /proc/{pid}/fd | wc -l")
            return {"pid": int(pid), "cpu": float(parts[1]), "rss_kb": int(parts[2]), "threads": int(threads), "fds": int(fds)}
        except:
            return {"pid": int(pid), "cpu": float(parts[1]), "rss_kb": int(parts[2])}
    return None

def main():
    if os.geteuid() != 0:
        print("Please run as root (sudo python3 scripts/monitor_stability.py)")
        sys.exit(1)
        
    for d in [RUNTIME_DIR, BASELINE_DIR, TRIGGER_DIR, RECOVERY_DIR]:
        os.makedirs(d, exist_ok=True)
        
    print("Capturing Baseline Snapshot...")
    capture_snapshot(BASELINE_DIR)
    print("Baseline Captured. Starting polling every 30s...")
    
    start_time = time.time()
    sample = 0
    first_trigger = False
    recovered = False
    
    prev_state = {}
    events = []
    
    with open(f"{RUNTIME_DIR}/runtime_stability.jsonl", "w") as f_out, \
         open(f"{RUNTIME_DIR}/timeline.md", "w") as tl_out:
         
        tl_out.write("# Stability Timeline\n\n")
        tl_out.write(f"- **{datetime.datetime.now().isoformat()}**: Project Started / Baseline Healthy\n")
        tl_out.flush()

        while True:
            sample += 1
            now = datetime.datetime.now().isoformat()
            uptime = int(time.time() - start_time)
            
            onos_auth = ('onos', 'rocks')
            devs = get_json("http://localhost:8181/onos/v1/devices", auth=onos_auth)
            hosts = get_json("http://localhost:8181/onos/v1/hosts", auth=onos_auth)
            flows = get_json("http://localhost:8181/onos/v1/flows", auth=onos_auth)
            
            dev_avail = False
            if devs and 'devices' in devs:
                dev_avail = any(d.get('available', False) for d in devs['devices'])
            
            host_count = len(hosts['hosts']) if hosts and 'hosts' in hosts else 0
            flow_count = len(flows['flows']) if flows and 'flows' in flows else 0
            
            ovs_show = run_cmd("ovs-vsctl show")
            is_connected = "is_connected: true" in ovs_show
            
            mirror_rx = run_cmd("cat /sys/class/net/mirror0/statistics/rx_packets")
            mirror_rx = int(mirror_rx) if mirror_rx.isdigit() else 0
            
            gw_ping = run_cmd("ping -c 1 -W 1 8.8.8.8")
            internet_ok = "1 received" in gw_ping or "1 packets received" in gw_ping
            
            dash_health = get_json("http://localhost:5000/health")
            dash_status = dash_health.get("status", "Offline") if dash_health else "Offline"
            
            p_onos = get_process_stats("onos")
            p_api = get_process_stats("api_server.py")
            p_telemetry = get_process_stats("telemetry")
            
            root_disk = run_cmd("df / | tail -1 | awk '{print $5}'")
            
            anomalies = []
            if not is_connected: anomalies.append("OVS disconnected from controller")
            if not dev_avail: anomalies.append("ONOS device unavailable")
            if not internet_ok: anomalies.append("Internet 8.8.8.8 unreachable")
            if dash_status not in ["Healthy", "Normal", "Online"]: anomalies.append(f"Dashboard state: {dash_status}")
            
            metrics = {
                "timestamp": now,
                "uptime": uptime,
                "sample": sample,
                "onos": {"dev_avail": dev_avail, "host_count": host_count, "flow_count": flow_count},
                "ovs": {"is_connected": is_connected},
                "mirror_rx": mirror_rx,
                "internet_ok": internet_ok,
                "dashboard": dash_status,
                "disk_usage": root_disk,
                "processes": {"onos": p_onos, "api": p_api, "telemetry": p_telemetry}
            }
            
            if prev_state:
                metrics["deltas"] = {
                    "host_count": host_count - prev_state["onos"]["host_count"],
                    "flow_count": flow_count - prev_state["onos"]["flow_count"],
                    "mirror_rx": mirror_rx - prev_state["mirror_rx"]
                }
                if prev_state["dashboard"] != dash_status:
                    evt = f"Dashboard transitioned from {prev_state['dashboard']} to {dash_status}"
                    events.append({"time": now, "event": evt})
                    tl_out.write(f"- **{now}**: {evt}\n")
                    tl_out.flush()
                if prev_state["ovs"]["is_connected"] != is_connected:
                    evt = f"OVS connection changed to {is_connected}"
                    events.append({"time": now, "event": evt})
                    tl_out.write(f"- **{now}**: {evt}\n")
                    tl_out.flush()
                if prev_state["onos"]["dev_avail"] != dev_avail:
                    evt = f"ONOS device availability changed to {dev_avail}"
                    events.append({"time": now, "event": evt})
                    tl_out.write(f"- **{now}**: {evt}\n")
                    tl_out.flush()
                
                if internet_ok and metrics["deltas"]["mirror_rx"] == 0:
                    anomalies.append("Mirror RX packets stopped increasing")
            
            prev_state = metrics
            
            f_out.write(json.dumps(metrics) + "\n")
            f_out.flush()
            
            if anomalies and not first_trigger:
                first_trigger = True
                print(f"\n[!] ANOMALY DETECTED at {now} (Uptime {uptime}s) [!]")
                for a in anomalies: print(f"  - {a}")
                
                tl_out.write(f"- **{now}**: First anomaly detected: {anomalies[0]}\n")
                for a in anomalies:
                    tl_out.write(f"  - {a}\n")
                tl_out.flush()
                
                print("Capturing Trigger Snapshot...")
                capture_snapshot(TRIGGER_DIR)
                
                with open(f"{RUNTIME_DIR}/summary.md", "w") as sum_f:
                    sum_f.write(f"# Runtime Stability Summary\n\n")
                    sum_f.write(f"**First Anomaly:** {now} (Uptime {uptime}s)\n")
                    sum_f.write(f"**First Failing Subsystem:** {anomalies[0]}\n")
                    sum_f.write(f"**Symptoms:** {', '.join(anomalies)}\n")
                    sum_f.write("\n*Monitoring will continue to watch for recovery.*\n")
                    
            elif first_trigger and not recovered and not anomalies:
                recovered = True
                print(f"\n[+] SYSTEM RECOVERED at {now} [+]")
                tl_out.write(f"- **{now}**: System recovered naturally or manually\n")
                tl_out.flush()
                
                capture_snapshot(RECOVERY_DIR)
                with open(f"{RUNTIME_DIR}/events.json", "w") as ev_f:
                    json.dump(events, ev_f, indent=2)
            
            time.sleep(30)

if __name__ == "__main__":
    main()
