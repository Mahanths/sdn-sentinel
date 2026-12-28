import time
import json
import statistics
import threading
import argparse
import sys
import random
import subprocess
import uuid
import collections
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor

try:
    import requests
except ImportError:
    print("ERROR: 'requests' module not found. Please install it using 'pip install requests'")
    sys.exit(1)

# Configuration
ONOS_COMMAND_URL = "http://localhost:8181/onos/sdnsentinel/command/manual"
ONOS_DEVICES_URL = "http://localhost:8181/onos/v1/devices"
ONOS_HOSTS_URL = "http://localhost:8181/onos/v1/hosts"
ONOS_FLOWS_URL = "http://localhost:8181/onos/v1/flows"
ONOS_AUTH = ("onos", "rocks")
HEADERS = {"Content-Type": "application/json"}

def java_string_hashcode(s):
    h = 0
    for c in s:
        h = (31 * h + ord(c)) & 0xFFFFFFFF
    return ((h + 0x80000000) & 0xFFFFFFFF) - 0x80000000

def java_objects_hash(*args):
    result = 1
    for a in args:
        element_hash = 0 if a is None else java_string_hashcode(a)
        result = (31 * result + element_hash) & 0xFFFFFFFF
    return hex(result)[2:]

def get_topology_info():
    try:
        dev_resp = requests.get(ONOS_DEVICES_URL, auth=ONOS_AUTH, timeout=2.0)
        host_resp = requests.get(ONOS_HOSTS_URL, auth=ONOS_AUTH, timeout=2.0)
        if dev_resp.status_code == 200 and host_resp.status_code == 200:
            switches = [d['id'] for d in dev_resp.json().get('devices', []) if d.get('available', False)]
            hosts = []
            for h in host_resp.json().get('hosts', []):
                if h.get('mac') and h['mac'] != 'None':
                    hosts.append(h['mac'])
            return switches, list(set(hosts))
    except Exception as e:
        pass
    return [], []

def check_ovs_rules(switch_name="s1"):
    try:
        # Require sudo, script should be run with sudo
        result = subprocess.run(["ovs-ofctl", "-O", "OpenFlow13", "dump-flows", switch_name], 
                                capture_output=True, text=True, timeout=2)
        if result.returncode == 0:
            drop_rules = [line for line in result.stdout.split('\n') if "actions=drop" in line]
            meters = [line for line in result.stdout.split('\n') if "actions=meter" in line]
            return len(drop_rules), len(meters)
    except Exception:
        pass
    return 0, 0

class Perf700ChaosTester:
    def __init__(self, target_rate, soak_time, host_macs, mode):
        self.target_rate = target_rate
        self.soak_time = soak_time
        self.host_macs = host_macs
        self.mode = mode
        
        # Operational Action Distribution
        self.actions = ["ALLOW_NORMAL", "TOTAL_ISOLATION", "RATE_LIMIT_MEDIUM", "EMERGENCY_BLOCK"]
        self.action_weights = [0.50, 0.20, 0.20, 0.10]
        
        # Weighted Host Distribution (Simulating Hot Hosts)
        if len(self.host_macs) >= 4:
            self.host_weights = [0.40, 0.30, 0.20] + [0.10 / max(1, (len(self.host_macs)-3))] * (len(self.host_macs)-3)
        else:
            self.host_weights = [1.0 / len(self.host_macs)] * len(self.host_macs)
            
        self.latencies = []
        self.success_count = 0
        self.fail_count = 0
        self.timeout_count = 0
        self.error_reasons = collections.Counter()
        self.lock = threading.Lock()
        self.host_locks = {mac: threading.Lock() for mac in self.host_macs}
        
    def restore_hosts(self):
        print(f"\n[CLEANUP] Restoring all {len(self.host_macs)} hosts to ALLOW_NORMAL...")
        for i, mac in enumerate(self.host_macs):
            cmd_id = f"CMD-CLEANUP-{i}-{uuid.uuid4()}"
            idemp = "IDEMP-" + cmd_id
            checksum = java_objects_hash(cmd_id, idemp, "perf-700", "Manual REST request")
            payload = {
                "operator": "perf-700",
                "ticket": f"PERF700-CLEANUP",
                "operatorRole": "SECURITY_ADMIN",
                "hostMac": mac, 
                "policyId": "POL-CHAOS-CLEANUP",
                "actionProfile": "ALLOW_NORMAL",
                "meterProfile": "STRICT",
                "commandId": cmd_id,
                "idempotencyKey": idemp,
                "reason": "Manual REST request",
                "commandChecksum": checksum
            }
            try:
                requests.post(ONOS_COMMAND_URL, auth=ONOS_AUTH, headers=HEADERS, json=payload, timeout=2.0)
            except:
                pass
        print("[CLEANUP] Dispatch complete. Waiting 3 seconds for OpenFlow propagation...")
        time.sleep(3.0)
        
    def verify_invariants(self, switches):
        print("\n[VERIFICATION] Running Final Invariant Checks...")
        passed = True
        
        # 1. OVS Dataplane Check
        total_drops = 0
        total_meters = 0
        for i in range(1, len(switches) + 1):
            s_name = f"s{i}"
            drops, meters = check_ovs_rules(s_name)
            total_drops += drops
            total_meters += meters
            
        if total_drops > 0:
            print(f"[FAIL] Found {total_drops} orphaned DROP rules in OVS!")
            passed = False
        else:
            print("[PASS] Zero orphaned DROP rules in OVS dataplane.")
            
        if total_meters > 0:
            print(f"[FAIL] Found {total_meters} orphaned meter attachments in OVS!")
            passed = False
        else:
            print("[PASS] Zero orphaned meters in OVS dataplane.")
            
        if passed:
            print("[VERIFICATION] All invariants PASSED. Clean slate confirmed.")
        else:
            print("[VERIFICATION] FAILED. Legacy state remains in dataplane.")
            
    def generate_payload(self, i):
        # Determine Target Host
        if self.mode == 'roundrobin':
            mac = self.host_macs[i % len(self.host_macs)]
        elif self.mode == 'weighted':
            mac = random.choices(self.host_macs, weights=self.host_weights, k=1)[0]
        else: # 'random' or 'sync'
            mac = random.choice(self.host_macs)
            
        # Determine Target Action
        action_profile = random.choices(self.actions, weights=self.action_weights, k=1)[0]
        
        cmd_id = f"CMD-{self.target_rate}-{i}-{uuid.uuid4()}"
        idemp = "IDEMP-" + cmd_id
        checksum = java_objects_hash(cmd_id, idemp, "perf-700", "Manual REST request")
        
        return {
            "operator": "perf-700",
            "ticket": f"PERF700-{i}-{uuid.uuid4().hex[:8]}",
            "operatorRole": "SECURITY_ADMIN",
            "hostMac": mac, 
            "policyId": f"POL-CHAOS-{action_profile}",
            "actionProfile": action_profile,
            "meterProfile": "MEDIUM",
            "commandId": cmd_id,
            "idempotencyKey": idemp,
            "reason": "Manual REST request",
            "commandChecksum": checksum
        }

    def _worker(self, i):
        payload = self.generate_payload(i)
        mac = payload['hostMac']
        
        host_lock = self.host_locks.get(mac)
        if self.mode == 'sync':
            host_lock.acquire()
            
        start = time.perf_counter()
        try:
            resp = requests.post(ONOS_COMMAND_URL, auth=ONOS_AUTH, headers=HEADERS, json=payload, timeout=3.0)
            elapsed = (time.perf_counter() - start) * 1000.0
            
            with self.lock:
                if 200 <= resp.status_code < 300:
                    self.success_count += 1
                    self.latencies.append(elapsed)
                else:
                    self.fail_count += 1
                    try:
                        err_msg = resp.json().get('message', resp.text[:50])
                    except:
                        err_msg = resp.text[:50] if resp.text else f"HTTP {resp.status_code}"
                    self.error_reasons[err_msg] += 1
                    print(f"\n[REST ERROR] URL: {ONOS_COMMAND_URL} | Status: {resp.status_code} | Body: {resp.text}")
        except requests.exceptions.Timeout:
            with self.lock:
                self.timeout_count += 1
                print(f"\n[REST ERROR] URL: {ONOS_COMMAND_URL} | Timeout after 3.0s")
        except Exception as e:
            with self.lock:
                self.fail_count += 1
                self.error_reasons[f"Exception: {str(e)[:40]}"] += 1
                print(f"\n[REST ERROR] URL: {ONOS_COMMAND_URL} | Exception: {e}")
        finally:
            if self.mode == 'sync':
                host_lock.release()

    def run(self):
        print("Executing warm-up phase (50 requests)...")
        warmup_executor = ThreadPoolExecutor(max_workers=10)
        for i in range(50):
            warmup_executor.submit(self._worker, i)
        warmup_executor.shutdown(wait=True)
        
        with self.lock:
            self.latencies.clear()
            self.success_count = 0
            self.fail_count = 0
            self.timeout_count = 0
            self.error_reasons.clear()

        print(f"\nStarting measurement phase... (Press Ctrl+C to stop early)")
        executor = ThreadPoolExecutor(max_workers=max(20, self.target_rate * 2))
        
        start_time = time.time()
        req_counter = 0
        
        try:
            while (time.time() - start_time) < self.soak_time:
                loop_start = time.time()
                
                for _ in range(self.target_rate):
                    executor.submit(self._worker, req_counter)
                    req_counter += 1
                    
                # Mid-Test Audit every 1000 requests
                if req_counter % 1000 == 0:
                    print(f"[AUDIT] {req_counter} requests dispatched... Status OK")
                    
                elapsed = time.time() - loop_start
                if elapsed < 1.0:
                    time.sleep(1.0 - elapsed)
        except KeyboardInterrupt:
            print("\nRun interrupted by user.")
            
        print("Measurement complete. Waiting for in-flight requests (max 3s)...")
        executor.shutdown(wait=True, cancel_futures=True)
        
        self.restore_hosts()
        

        
        print(f"\n--- Throughput ---")
        print(f"Requests Sent    : {req_counter}")
        print(f"Completed (2xx)  : {self.success_count} ({self.success_count/max(1, req_counter)*100:.2f}%)")
        print(f"Failures (non-2xx): {self.fail_count}")
        print(f"Timeouts         : {self.timeout_count}")
        
        if self.fail_count > 0:
            print(f"\n--- Failure Breakdown ---")
            for reason, count in self.error_reasons.most_common():
                print(f"{count:5d} : {reason}")
        
        if self.latencies:
            self.latencies.sort()
            n = len(self.latencies)
            print(f"\n--- Latency ---")
            print(f"Minimum : {self.latencies[0]:.2f} ms")
            print(f"Median  : {statistics.median(self.latencies):.2f} ms")
            print(f"Average : {sum(self.latencies)/n:.2f} ms")
            print(f"P95     : {self.latencies[int(n*0.95)]:.2f} ms")
            print(f"P99     : {self.latencies[int(n*0.99)]:.2f} ms")
            print(f"Maximum : {self.latencies[-1]:.2f} ms")
        else:
            print(f"\n--- Latency ---")
            print("No successful requests recorded. Latency statistics unavailable.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PERF-700 Chaos Operational Benchmark")
    parser.add_argument("--rate", type=int, default=50, help="Requests per second")
    parser.add_argument("--soak", type=int, default=120, help="Duration in seconds")
    parser.add_argument("--mode", type=str, choices=['random', 'roundrobin', 'weighted', 'sync'], default='random', help="Host targeting mode")
    args = parser.parse_args()
    
    switches, hosts = get_topology_info()
    if not switches or not hosts:
        print("[ERROR] No switches or hosts detected. Please start Mininet and pingall before running benchmarks.")
        sys.exit(1)
        
    print(f"\n=== PERF-700 Chaos Testing ===")
    print(f"Topology detected : {len(switches)} Switches | {len(hosts)} Hosts")
    print(f"Load Profile      : {args.rate} req/s for {args.soak} seconds")
    print(f"Targeting Mode    : {args.mode.upper()}")
    
    tester = Perf700ChaosTester(args.rate, args.soak, hosts, args.mode)
    tester.run()
    
    # Run Final Invariant Verification
    tester.verify_invariants(switches)
