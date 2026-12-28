#!/usr/bin/env python3
"""
SDN Sentinel - Active Stress & Resilience Test Runner (Phase 5B / Task 5b.1)
Executes 4 race-condition and resilience scenarios alongside monitor_sdn_stress.py:
1. Scenario A: Rapid Policy Cycling (block -> quarantine -> rate_limit -> normal)
2. Scenario B: ARP / Discovery Floods & Burst Polling
3. Scenario C: OVS Reconnect Resilience & Recovery Time KPIs
4. Scenario D: REST API Burst Load Degradation Testing

Records enforcement success rate KPIs and recovery resilience KPIs.
"""

import os
import sys
import time
import json
import random
import argparse
import datetime
import subprocess
import requests
from concurrent.futures import ThreadPoolExecutor

def run_cmd(cmd, timeout=5):
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return res.stdout.strip(), res.stderr.strip(), res.returncode
    except Exception as e:
        return "", str(e), -1

class StressScenarioRunner:
    def __init__(self, duration_sec=2700):
        self.duration_sec = duration_sec
        self.start_time = time.time()
        self.kpis = {
            "enforcement_attempts": 0,
            "enforcement_success": 0,
            "enforcement_failed": 0,
            "enforcement_timeout": 0,
            "ovs_reconnect_tests": 0,
            "ovs_reconnect_times_sec": [],
            "flow_restore_times_sec": [],
            "rest_burst_tests": 0,
            "rest_burst_success_rate": 0.0
        }
        self.log_dir = os.path.join("logs", "stress_scenarios_" + datetime.datetime.now().strftime("%Y-%m-%d_%H%M%S"))
        os.makedirs(self.log_dir, exist_ok=True)
        self.log_file = os.path.join(self.log_dir, "scenario_execution.log")
        self.kpi_file = os.path.join(self.log_dir, "kpi_summary.json")

    def log(self, msg):
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        formatted = f"[{ts}] {msg}"
        print(formatted)
        with open(self.log_file, "a") as f:
            f.write(formatted + "\n")

    def save_kpis(self):
        with open(self.kpi_file, "w") as f:
            json.dump(self.kpis, f, indent=2)

    def scenario_a_rapid_policy_cycling(self):
        """Scenario A: Rapid Policy Cycling across simulated hosts."""
        macs = [f"00:00:00:00:00:0{i}" for i in range(1, 6)]
        target_mac = random.choice(macs)
        actions = ["block", "quarantine", "normal"]
        action = random.choice(actions)
        
        self.log(f"⚡ [SCENARIO-A] Sending rapid policy action: {action} -> {target_mac}")
        self.kpis["enforcement_attempts"] += 1
        
        try:
            payload = {"mac": target_mac, "action": action, "reason": "STRESS_TEST_CYCLE"}
            resp = requests.post("http://127.0.0.1:5000/api/v1/enforce", json=payload, timeout=4)
            if resp.status_code in (200, 202):
                self.kpis["enforcement_success"] += 1
                self.log(f"✅ [SCENARIO-A] Enforcement successful ({resp.status_code})")
            else:
                self.kpis["enforcement_failed"] += 1
                self.log(f"⚠️ [SCENARIO-A] Enforcement failed (HTTP {resp.status_code})")
        except requests.exceptions.Timeout:
            self.kpis["enforcement_timeout"] += 1
            self.log("⏱️ [SCENARIO-A] Enforcement attempt timed out!")
        except Exception as e:
            self.kpis["enforcement_failed"] += 1
            self.log(f"❌ [SCENARIO-A] Enforcement error: {e}")
        self.save_kpis()

    def scenario_b_discovery_floods(self):
        """Scenario B: Simulate burst discovery / topology polling."""
        self.log("🌊 [SCENARIO-B] Executing burst REST topology & host polling...")
        urls = [
            "http://127.0.0.1:8181/onos/v1/hosts",
            "http://127.0.0.1:8181/onos/v1/devices",
            "http://127.0.0.1:8181/onos/v1/flows/of:0000000000000001"
        ]
        success = 0
        for url in urls:
            try:
                r = requests.get(url, auth=("onos", "rocks"), timeout=3)
                if r.status_code == 200: success += 1
            except:
                pass
        self.log(f"🌊 [SCENARIO-B] Burst polling completed ({success}/{len(urls)} OK)")

    def scenario_c_ovs_reconnect_resilience(self):
        """Scenario C: Simulate OVS controller disconnection and measure recovery KPIs."""
        self.log("🔧 [SCENARIO-C] Simulating OVS controller disconnection (del-controller s1)...")
        self.kpis["ovs_reconnect_tests"] += 1
        
        run_cmd("sudo ovs-vsctl del-controller s1")
        time.sleep(3)
        
        start_reconnect = time.time()
        self.log("🔄 [SCENARIO-C] Reconnecting OVS controller (set-controller s1 tcp:127.0.0.1:6653)...")
        run_cmd("sudo ovs-vsctl set-controller s1 tcp:127.0.0.1:6653")
        
        # Measure time until connected
        connected = False
        reconnect_time = -1.0
        for _ in range(30):
            out, _, code = run_cmd("sudo ovs-vsctl show")
            if code == 0 and "is_connected: true" in out.lower():
                connected = True
                reconnect_time = round(time.time() - start_reconnect, 2)
                break
            time.sleep(0.5)
            
        if connected:
            self.kpis["ovs_reconnect_times_sec"].append(reconnect_time)
            self.log(f"✅ [SCENARIO-C] OVS reconnected in {reconnect_time}s!")
            
            # Measure time until first flow installation
            start_flow = time.time()
            flow_installed = False
            for _ in range(20):
                out, _, _ = run_cmd("sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | wc -l")
                try:
                    if int(out) > 1:
                        flow_installed = True
                        flow_time = round(time.time() - start_flow, 2)
                        self.kpis["flow_restore_times_sec"].append(flow_time)
                        self.log(f"✅ [SCENARIO-C] Flows restored in {flow_time}s!")
                        break
                except:
                    pass
                time.sleep(0.5)
            if not flow_installed:
                self.log("⚠️ [SCENARIO-C] Flows did not restore within 10s!")
        else:
            self.log("❌ [SCENARIO-C] OVS failed to reconnect within 15s!")
        self.save_kpis()

    def scenario_d_rest_degradation(self):
        """Scenario D: Concurrent burst REST loading on backend API."""
        self.log("💥 [SCENARIO-D] Launching 20 concurrent dashboard health & resource probes...")
        self.kpis["rest_burst_tests"] += 1
        
        def hit_health():
            try:
                r = requests.get("http://127.0.0.1:5000/health", timeout=2)
                return r.status_code == 200
            except:
                return False
                
        with ThreadPoolExecutor(max_workers=10) as executor:
            results = list(executor.map(lambda _: hit_health(), range(20)))
            
        ok_count = sum(1 for r in results if r)
        rate = round((ok_count / 20.0) * 100.0, 1)
        self.log(f"💥 [SCENARIO-D] Burst probes completed: {ok_count}/20 OK ({rate}%)")
        self.kpis["rest_burst_success_rate"] = rate
        self.save_kpis()

    def run(self):
        self.log(f"🚀 Started Active Stress Scenario Runner for {self.duration_sec}s...")
        elapsed = 0
        ovs_test_done = False
        
        try:
            while elapsed < self.duration_sec:
                elapsed = int(time.time() - self.start_time)
                
                # Execute Scenario A every 15s
                if elapsed % 15 == 0:
                    self.scenario_a_rapid_policy_cycling()
                    
                # Execute Scenario B every 45s
                if elapsed > 0 and elapsed % 45 == 0:
                    self.scenario_b_discovery_floods()
                    
                # Execute Scenario D every 90s
                if elapsed > 0 and elapsed % 90 == 0:
                    self.scenario_d_rest_degradation()
                    
                # Execute Scenario C once around T+15m (900s) or T+2m (120s) if test is short
                trigger_time = 900 if self.duration_sec >= 1800 else 120
                if elapsed >= trigger_time and not ovs_test_done:
                    self.scenario_c_ovs_reconnect_resilience()
                    ovs_test_done = True
                    
                time.sleep(1)
        except KeyboardInterrupt:
            self.log("🛑 Stress scenario runner interrupted by user.")
            
        self.log("🏁 Active Stress Scenarios completed!")
        self.print_summary()

    def print_summary(self):
        total_att = self.kpis["enforcement_attempts"]
        succ_pct = round((self.kpis["enforcement_success"] / max(1, total_att)) * 100.0, 1)
        fail_pct = round((self.kpis["enforcement_failed"] / max(1, total_att)) * 100.0, 1)
        to_pct = round((self.kpis["enforcement_timeout"] / max(1, total_att)) * 100.0, 1)
        
        avg_reconn = round(sum(self.kpis["ovs_reconnect_times_sec"]) / max(1, len(self.kpis["ovs_reconnect_times_sec"])), 2)
        max_reconn = max(self.kpis["ovs_reconnect_times_sec"] or [0.0])
        
        print("\n=======================================================")
        print("          SDN Sentinel Active Stress KPIs              ")
        print("=======================================================")
        print(f"Enforcement Attempts: {total_att}")
        print(f"  -> Success Rate:   {succ_pct}% ({self.kpis['enforcement_success']})")
        print(f"  -> Failed Rate:    {fail_pct}% ({self.kpis['enforcement_failed']})")
        print(f"  -> Timeout Rate:   {to_pct}% ({self.kpis['enforcement_timeout']})")
        print("-------------------------------------------------------")
        print(f"OVS Reconnect Tests: {self.kpis['ovs_reconnect_tests']}")
        print(f"  -> Avg Reconnect:  {avg_reconn}s")
        print(f"  -> Max Reconnect:  {max_reconn}s")
        print("=======================================================\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SDN Sentinel Active Stress Runner")
    parser.add_argument("--duration", type=int, default=2700, help="Duration in seconds (default: 2700s / 45m)")
    args = parser.parse_args()
    
    runner = StressScenarioRunner(duration_sec=args.duration)
    runner.run()
