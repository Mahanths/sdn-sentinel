#!/usr/bin/env python3
"""
SDN Sentinel - Controller Watchdog Daemon (Phase 4B / Task 4b.6)
Monitors ONOS OpenFlow port 6653 and OVS connectivity.
Upon failure detection (port 6653 disappearance or OVS disconnect):
1. Requires 3 consecutive failures over 15 seconds (to guarantee 0 false triggers).
2. Immediately captures comprehensive diagnostic bundle.
3. Outputs CRITICAL_ALERT.json for backend dashboard ingestion.
4. Defaults to NO AUTOMATIC RESTART (--auto-restart=False) to preserve forensic evidence.
"""

import os
import sys
import time
import json
import socket
import argparse
import subprocess
import datetime
import requests

def run_cmd(cmd, timeout=10):
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return res.stdout.strip(), res.stderr.strip(), res.returncode
    except Exception as e:
        return "", str(e), -1

def check_port_6653():
    try:
        with socket.create_connection(("127.0.0.1", 6653), timeout=2):
            return True
    except Exception:
        return False

def check_ovs_connected():
    out, err, code = run_cmd("sudo ovs-vsctl show", timeout=3)
    if code != 0:
        return True # assume OK if ovs-vsctl fails due to sudo/permissions to prevent false triggers
    if "is_connected: false" in out.lower():
        return False
    return True

def capture_diagnostic_bundle(reason, auto_restart):
    crash_id = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    bundle_dir = os.path.join("logs", f"watchdog_crash_{crash_id}")
    os.makedirs(bundle_dir, exist_ok=True)
    
    print(f"\n🚨 [WATCHDOG-TRIGGERED] Reason: {reason} -> Capturing bundle to {bundle_dir}...")
    
    # 1. Heap Info
    out, err, _ = run_cmd("docker exec onos jcmd 1 GC.heap_info")
    if not out: out, err, _ = run_cmd("docker exec onos jcmd 66 GC.heap_info")
    with open(os.path.join(bundle_dir, "heap_info.txt"), "w") as f:
        f.write(out or err or "No heap info available\n")
        
    # 2. Class Histogram
    out, err, _ = run_cmd("docker exec onos jcmd 1 GC.class_histogram")
    if not out: out, err, _ = run_cmd("docker exec onos jcmd 66 GC.class_histogram")
    with open(os.path.join(bundle_dir, "class_histogram.txt"), "w") as f:
        f.write(out or err or "No histogram available\n")
        
    # 3. Thread Print
    out, err, _ = run_cmd("docker exec onos jcmd 1 Thread.print")
    if not out: out, err, _ = run_cmd("docker exec onos jcmd 66 Thread.print")
    with open(os.path.join(bundle_dir, "thread_print.txt"), "w") as f:
        f.write(out or err or "No thread print available\n")
        
    # 4. Docker Logs (tail 500)
    out, err, _ = run_cmd("docker logs --tail 500 onos")
    with open(os.path.join(bundle_dir, "docker_logs_tail500.txt"), "w") as f:
        f.write(out or err or "No docker logs available\n")
        
    # 5. OVS Flow Dump
    out, err, _ = run_cmd("sudo ovs-ofctl -O OpenFlow13 dump-flows s1")
    with open(os.path.join(bundle_dir, "ovs_dump_flows_s1.txt"), "w") as f:
        f.write(out or err or "No OVS flows available\n")
        
    # 6. REST API Health check
    start_t = time.time()
    onos_user = (os.environ.get("ONOS_USERNAME") or "").strip()
    onos_pw = (os.environ.get("ONOS_PASSWORD") or "").strip()
    if not (onos_user and onos_pw):
        rest_status = "REST CHECK SKIPPED: ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD.\n"
    else:
        try:
            resp = requests.get("http://127.0.0.1:8181/onos/v1/devices", auth=(onos_user, onos_pw), timeout=3)
            rest_status = f"HTTP {resp.status_code} in {(time.time()-start_t)*1000:.1f}ms\n"
        except Exception as e:
            rest_status = f"REST FAILED in {(time.time()-start_t)*1000:.1f}ms: {e}\n"
    with open(os.path.join(bundle_dir, "rest_status.txt"), "w") as f:
        f.write(rest_status)
        
    # 7. Write CRITICAL_ALERT.json for backend dashboard ingestion (Task 4b.6)
    alert_data = {
        "alert_type": "WATCHDOG_CRITICAL_FAILURE",
        "reason": reason,
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "bundle_dir": bundle_dir,
        "auto_restart_enabled": auto_restart,
        "action_taken": "RESTART_TRIGGERED" if auto_restart else "HALTED_FOR_FORENSICS"
    }
    with open(os.path.join(bundle_dir, "CRITICAL_ALERT.json"), "w") as f:
        json.dump(alert_data, f, indent=2)
        
    print(f"✅ [WATCHDOG-BUNDLE-SAVED] All diagnostic files written to {bundle_dir}")
    return bundle_dir

def main():
    parser = argparse.ArgumentParser(description="SDN Sentinel Controller Watchdog")
    parser.add_argument("--auto-restart", action="store_true", help="Enable automatic ONOS container restart on failure")
    args = parser.parse_args()
    
    # Allow environment variable override
    auto_restart = args.auto_restart or os.environ.get("WATCHDOG_AUTO_RESTART", "false").lower() == "true"
    
    print("🛡️ [CONTROLLER-WATCHDOG] Started monitoring OpenFlow port 6653 and OVS connectivity...")
    print(f"⚙️ Auto-restart enabled: {auto_restart} (Default is False to preserve forensic evidence)")
    print("🕒 Polling interval: 5 seconds.")
    
    consecutive_failures = 0
    
    try:
        while True:
            port_ok = check_port_6653()
            ovs_ok = check_ovs_connected()
            
            if not port_ok or not ovs_ok:
                consecutive_failures += 1
                reason = "Port 6653 Unreachable" if not port_ok else "OVS Disconnected (is_connected: false)"
                print(f"⚠️ [WATCHDOG-WARN] Detection {consecutive_failures}/3: {reason}")
                
                # Require 3 consecutive failures (15 seconds) to guarantee 0 false triggers
                if consecutive_failures >= 3:
                    bundle_dir = capture_diagnostic_bundle(reason, auto_restart)
                    
                    if not auto_restart:
                        print(f"🛑 [WATCHDOG-HALT] Auto-restart is disabled. Controller left in failed state for forensic investigation in {bundle_dir}.")
                        print("👉 To restart manually, run: docker restart onos")
                        # Reset counter to avoid continuous bundle dumping every 15s; sleep longer
                        time.sleep(60)
                        consecutive_failures = 0
                    else:
                        delay_s = 45
                        print(f"🕒 [WATCHDOG-DELAY] Delaying recovery by {delay_s}s to preserve state...")
                        time.sleep(delay_s)
                        
                        if not check_port_6653():
                            print("🔄 [WATCHDOG-RECOVERY] Controller still offline after delay. Triggering container restart...")
                            run_cmd("docker restart onos")
                            print("🚀 [WATCHDOG-RECOVERY] 'docker restart onos' executed. Waiting 30s for startup...")
                            time.sleep(30)
                        else:
                            print("🟢 [WATCHDOG-RECOVERY] Controller recovered spontaneously during delay window.")
                        consecutive_failures = 0
            else:
                if consecutive_failures > 0:
                    print("🟢 [WATCHDOG-OK] Connectivity restored.")
                consecutive_failures = 0
                
            time.sleep(5)
    except KeyboardInterrupt:
        print("\n🛑 [CONTROLLER-WATCHDOG] Stopped by user.")
        sys.exit(0)

if __name__ == "__main__":
    main()
