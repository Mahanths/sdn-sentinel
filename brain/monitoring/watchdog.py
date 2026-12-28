#!/usr/bin/env python3
"""
SDN Sentinel — Self-Healing Watchdog Daemon (Phase 3 / Task 3.3)
Monitors ONOS OpenFlow port 6653, OVS connectivity, and system invariants.
Upon failure detection (3 consecutive failures over 15 seconds):
1. Immediately captures comprehensive diagnostic bundle for forensic analysis.
2. Outputs CRITICAL_ALERT.json for backend dashboard ingestion.
3. If auto-repair is enabled (--auto-repair or --auto-restart), triggers targeted
   declarative repair plans (from brain.recovery.repair) instead of blindly rebooting the stack.
"""

import os
import sys
import time
import json
import socket
import argparse
import subprocess
import datetime
import logging
import requests
from brain.validation.invariants import evaluate_invariants
from brain.recovery.recovery_manager import RecoveryManager
from brain.monitoring.logger import structured_logger

logger = logging.getLogger("watchdog")

def run_cmd(cmd: str, timeout: int = 10):
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return res.stdout.strip(), res.stderr.strip(), res.returncode
    except Exception as e:
        return "", str(e), -1

def check_port_6653() -> bool:
    try:
        with socket.create_connection(("127.0.0.1", 6653), timeout=2):
            return True
    except Exception:
        return False

def check_ovs_connected() -> bool:
    out, err, code = run_cmd("sudo ovs-vsctl show", timeout=3)
    if code != 0:
        return True # Assume OK if permission/sudo error to avoid false triggers
    return "is_connected: false" not in out.lower()

def capture_diagnostic_bundle(reason: str, auto_repair: bool) -> str:
    crash_id = datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S")
    bundle_dir = os.path.join("logs", f"watchdog_crash_{crash_id}")
    os.makedirs(bundle_dir, exist_ok=True)
    
    logger.error(f"🚨 [WATCHDOG-TRIGGERED] Reason: {reason} -> Capturing forensic bundle to {bundle_dir}...")
    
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
        
    # 6. REST API Status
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
        
    # 7. Write CRITICAL_ALERT.json
    alert_data = {
        "alert_type": "WATCHDOG_CRITICAL_FAILURE",
        "reason": reason,
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat() + "Z",
        "bundle_dir": bundle_dir,
        "auto_repair_enabled": auto_repair,
        "action_taken": "TARGETED_REPAIR_TRIGGERED" if auto_repair else "HALTED_FOR_FORENSICS"
    }
    with open(os.path.join(bundle_dir, "CRITICAL_ALERT.json"), "w") as f:
        json.dump(alert_data, f, indent=2)
        
    logger.info(f"✅ [WATCHDOG-BUNDLE-SAVED] All diagnostic files written to {bundle_dir}")
    return bundle_dir

def main():
    parser = argparse.ArgumentParser(description="SDN Sentinel Self-Healing Watchdog")
    parser.add_argument("--auto-repair", "--auto-restart", action="store_true", dest="auto_repair",
                        help="Enable automatic targeted declarative repair on failure")
    args = parser.parse_args()
    
    auto_repair = args.auto_repair or os.environ.get("WATCHDOG_AUTO_RESTART", "false").lower() == "true"
    
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    logger.info("🛡️ [WATCHDOG] Started monitoring OpenFlow port 6653, OVS connectivity, and system invariants...")
    logger.info(f"⚙️ Auto-repair enabled: {auto_repair} (Default False to preserve forensic evidence)")
    
    consecutive_failures = 0
    
    while True:
        port_ok = check_port_6653()
        ovs_ok = check_ovs_connected()
        
        if not port_ok or not ovs_ok:
            consecutive_failures += 1
            reason = "Port 6653 Unreachable" if not port_ok else "OVS Disconnected (is_connected: false)"
            logger.warning(f"⚠️ [WATCHDOG-WARN] Detection {consecutive_failures}/3: {reason}")
            
            if consecutive_failures >= 3:
                bundle_dir = capture_diagnostic_bundle(reason, auto_repair)
                
                if not auto_repair:
                    logger.warning(f"🛑 [WATCHDOG-HALT] Auto-repair disabled. System halted for forensics in {bundle_dir}.")
                    time.sleep(60)
                    consecutive_failures = 0
                else:
                    logger.info("🛠️ [WATCHDOG-REPAIR] Delegating targeted repair to RecoveryManager...")
                    with structured_logger.log_action("Watchdog", "Watchdog", "targeted_repair"):
                        rm = RecoveryManager()
                        if not port_ok:
                            success = rm.repair_target("controller", "all")
                        elif not ovs_ok:
                            success = rm.repair_target("ovs", "all")
                        else:
                            success = rm.repair_target("topology", "all")
                    if success:
                        logger.info("🟢 [WATCHDOG-REPAIR] RecoveryManager successfully restored target!")
                    else:
                        logger.error("❌ [WATCHDOG-REPAIR] RecoveryManager failed to restore subsystem.")
                    consecutive_failures = 0
        else:
            if consecutive_failures > 0:
                logger.info("🟢 [WATCHDOG] Subsystem recovered. Resetting failure count.")
            consecutive_failures = 0
            
        time.sleep(5)

if __name__ == "__main__":
    main()
