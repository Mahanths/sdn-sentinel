#!/usr/bin/env python3
"""
SDN Sentinel — Phase 2 Verification: Infrastructure Diagnostics
verification/infrastructure/verify_infrastructure.py

Read-only. No side effects. Safe to run repeatedly.
Never modifies ONOS, OVS, database, config, or services.
Writes timestamped report to verification/reports/.
"""

import os
import sys
import json
import time
import subprocess
import urllib.request
import urllib.error
from datetime import datetime, timezone
from typing import Dict, Any, List, Tuple

_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJECT_ROOT = os.path.abspath(os.path.join(_HERE, "..", ".."))
sys.path.insert(0, _PROJECT_ROOT)

REPORTS_DIR = os.path.join(_PROJECT_ROOT, "verification", "reports")
os.makedirs(REPORTS_DIR, exist_ok=True)

def run_cmd(cmd: List[str], timeout: int = 4) -> Tuple[int, str, str]:
    try:
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return res.returncode, res.stdout.strip(), res.stderr.strip()
    except Exception as e:
        return -1, "", str(e)

def fetch_json(url: str, timeout: int = 4) -> Tuple[int, Any, str]:
    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8", errors="replace")), "OK"
    except Exception as e:
        return 0, None, str(e)

def main():
    timestamp_str = datetime.now().strftime("%Y-%m-%d_%H-%M")
    report_file = os.path.join(REPORTS_DIR, f"{timestamp_str}_infrastructure.txt")
    
    lines: List[str] = []
    def log(msg: str = ""):
        print(msg)
        lines.append(msg)
        
    log("====================================================================")
    log("  SDN SENTINEL — Phase 2: Infrastructure Diagnostics Verification")
    log("  Read-only. No side effects. Safe to run repeatedly.")
    log(f"  Report File: verification/reports/{os.path.basename(report_file)}")
    log("====================================================================\n")
    
    results: List[Tuple[str, str, str]] = [] # (Name, Status, Detail)
    
    # 1. Check runtime/sdn_state.json (File existence and staleness)
    sdn_state_path = os.path.join(_PROJECT_ROOT, "runtime", "sdn_state.json")
    sdn_state = {}
    if os.path.exists(sdn_state_path):
        try:
            with open(sdn_state_path, "r") as f:
                sdn_state = json.load(f)
            last_check = sdn_state.get("last_check", "")
            # Check staleness
            is_stale = False
            age_msg = f"last_check={last_check}"
            try:
                if last_check:
                    # Parse ISO timestamp
                    dt = datetime.fromisoformat(last_check.replace("Z", "+00:00"))
                    age_s = (datetime.now(timezone.utc) - dt).total_seconds()
                    age_msg = f"last_check={last_check} ({int(age_s)}s ago)"
                    if age_s > 300: # Older than 5 minutes
                        is_stale = True
            except Exception:
                pass
            
            results.append(("State File (runtime/sdn_state.json)", "WARNING" if is_stale else "PASS", f"Loaded | {age_msg} | overall={sdn_state.get('overall_status')}"))
        except Exception as e:
            results.append(("State File (runtime/sdn_state.json)", "FAIL", f"Error reading: {e}"))
    else:
        results.append(("State File (runtime/sdn_state.json)", "FAIL", "File does not exist"))
        
    # 2. Direct OVS Bridge s1 Verification
    rc, stdout, stderr = run_cmd(["sudo", "ovs-vsctl", "br-exists", "s1"])
    if rc == 0:
        # Check kernel link state
        rc_ip, out_ip, _ = run_cmd(["ip", "link", "show", "s1"])
        if "state UP" in out_ip or "state UNKNOWN" in out_ip:
            results.append(("OVS Bridge (s1) Kernel State", "PASS", "Bridge s1 exists and link state is UP/ACTIVE"))
        else:
            results.append(("OVS Bridge (s1) Kernel State", "WARNING", f"Bridge s1 exists but link state is DOWN/UNKNOWN: {out_ip.split('state')[1].split()[0] if 'state' in out_ip else 'check link'}"))
    else:
        results.append(("OVS Bridge (s1) Kernel State", "FAIL", "Bridge s1 does not exist in OVS"))
        
    # 3. Direct OVS Controller Connection Verification
    rc_ctrl, out_ctrl, _ = run_cmd(["sudo", "ovs-vsctl", "get", "Controller", "s1", "is_connected"])
    if rc_ctrl == 0 and "true" in out_ctrl.lower():
        results.append(("OVS OpenFlow Controller Connection", "PASS", "s1 is connected to ONOS (is_connected: true)"))
    else:
        # Fallback check list controller
        rc_list, out_list, _ = run_cmd(["sudo", "ovs-vsctl", "show"])
        if "is_connected: true" in out_list:
            results.append(("OVS OpenFlow Controller Connection", "PASS", "s1 is connected to ONOS (verified via ovs-vsctl show)"))
        else:
            results.append(("OVS OpenFlow Controller Connection", "FAIL", f"s1 not connected to controller | out={out_ctrl}"))

    # 4. Capture Interface & Carrier Check
    config_path = os.path.join(_PROJECT_ROOT, "config.json")
    iface = "enx00e04c3a1890"
    if os.path.exists(config_path):
        try:
            with open(config_path, "r") as f:
                iface = json.load(f).get("capture_interface", iface)
        except Exception:
            pass
            
    rc_if, out_if, _ = run_cmd(["ip", "link", "show", iface])
    if rc_if == 0:
        # Check carrier
        carrier_path = f"/sys/class/net/{iface}/carrier"
        carrier_val = "0"
        if os.path.exists(carrier_path):
            try:
                with open(carrier_path, "r") as cf:
                    carrier_val = cf.read().strip()
            except Exception:
                pass
        
        # Check if attached to s1
        rc_ports, out_ports, _ = run_cmd(["sudo", "ovs-vsctl", "list-ports", "s1"])
        is_attached = iface in out_ports.splitlines()
        
        results.append(("Capture Interface Existence", "PASS", f"Interface '{iface}' present in Linux kernel"))
        results.append(("Capture Interface Link Carrier", "PASS" if carrier_val == "1" else "WARNING", f"carrier={carrier_val} ('1'=UP, '0'=DOWN)"))
        results.append(("OVS Bridge Port Attachment", "PASS" if is_attached else "WARNING", f"Interface '{iface}' attached to bridge s1: {is_attached}"))
    else:
        results.append(("Capture Interface Existence", "FAIL", f"Interface '{iface}' not found in kernel!"))
        results.append(("Capture Interface Link Carrier", "UNKNOWN", f"Cannot check carrier for missing interface '{iface}'"))
        results.append(("OVS Bridge Port Attachment", "UNKNOWN", f"Cannot check OVS attachment for missing interface '{iface}'"))

    # 5. IP Forwarding & NAT Check
    ip_fwd = "0"
    if os.path.exists("/proc/sys/net/ipv4/ip_forward"):
        try:
            with open("/proc/sys/net/ipv4/ip_forward", "r") as pf:
                ip_fwd = pf.read().strip()
        except Exception:
            pass
    results.append(("Linux Kernel IP Forwarding", "PASS" if ip_fwd == "1" else "FAIL", f"/proc/sys/net/ipv4/ip_forward = {ip_fwd}"))
    
    # 6. Backend /health Infrastructure Telemetry Check
    status_code, health_body, _ = fetch_json("http://localhost:5000/health")
    if status_code == 200 and isinstance(health_body, dict):
        infra = health_body.get("infrastructure", {})
        dp = health_body.get("data_plane", {})
        
        reported_attach = infra.get("bridge_port_attached", "UNKNOWN")
        reported_carrier = infra.get("link_carrier", "UNKNOWN")
        reported_bridge_up = infra.get("ovs_bridge_up", "UNKNOWN")
        
        results.append(("Backend Infrastructure Telemetry", "PASS" if infra else "WARNING", f"bridge_attached={reported_attach} | carrier={reported_carrier} | bridge_up={reported_bridge_up}"))
        
        # Cross-check truth vs telemetry
        rc_ports, out_ports, _ = run_cmd(["sudo", "ovs-vsctl", "list-ports", "s1"])
        actual_attached = iface in out_ports.splitlines()
        if reported_attach != "UNKNOWN" and bool(reported_attach) != actual_attached:
            results.append(("Telemetry vs Kernel Accuracy", "FAIL", f"CONTRADICTION: Backend reports bridge_port_attached={reported_attach}, but actual kernel/OVS state is {actual_attached}!"))
        else:
            results.append(("Telemetry vs Kernel Accuracy", "PASS", f"Backend telemetry matches live kernel state ({actual_attached})"))
    else:
        results.append(("Backend Infrastructure Telemetry", "FAIL", f"Failed to query http://localhost:5000/health (HTTP {status_code})"))
        results.append(("Telemetry vs Kernel Accuracy", "UNKNOWN", "Cannot compare without backend health response"))

    # Print Summary Table
    log("\n  ── Verification Results ──")
    counts = {"PASS": 0, "WARNING": 0, "FAIL": 0, "UNKNOWN": 0}
    for name, status, detail in results:
        counts[status] = counts.get(status, 0) + 1
        icon = "✅" if status == "PASS" else ("⚠️" if status == "WARNING" else ("❌" if status == "FAIL" else "❓"))
        dots = "." * (45 - len(name))
        log(f"  {name} {dots} {icon} {status:<7}  {detail}")
        
    log("\n====================================================================")
    log(f"  Overall Summary: PASS : {counts['PASS']} | WARNING : {counts['WARNING']} | FAIL : {counts['FAIL']} | UNKNOWN : {counts['UNKNOWN']}")
    log("====================================================================\n")
    
    try:
        with open(report_file, "w") as rf:
            rf.write("\n".join(lines) + "\n")
        log(f"[*] Report successfully saved to: {report_file}")
    except Exception as e:
        log(f"[!] Failed to save report: {e}")

if __name__ == "__main__":
    main()
