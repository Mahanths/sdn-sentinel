import time
import json
import statistics
import threading
import argparse
import sys
import random
import subprocess
import uuid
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
ONOS_AUTH = ("onos", "rocks")
HEADERS = {"Content-Type": "application/json"}

def get_topology_info():
    """Queries ONOS for topology size and real MAC addresses."""
    try:
        switches_resp = requests.get(ONOS_DEVICES_URL, auth=ONOS_AUTH, timeout=2.0)
        hosts_resp = requests.get(ONOS_HOSTS_URL, auth=ONOS_AUTH, timeout=2.0)
        
        switches = 0
        if switches_resp.status_code == 200:
            switches = len(switches_resp.json().get('devices', []))
            
        macs = []
        if hosts_resp.status_code == 200:
            hosts_data = hosts_resp.json().get('hosts', [])
            macs = [h.get('mac') for h in hosts_data if h.get('mac')]
            
        return switches, len(macs), macs
    except Exception as e:
        print(f"[WARN] Failed to read topology from ONOS: {e}")
        return -1, -1, []

def get_java_pid():
    try:
        output = subprocess.check_output("jps -l | grep org.apache.karaf.main.Main", shell=True, text=True).strip()
        if output:
            return output.split()[0]
    except Exception:
        pass
    try:
        output = subprocess.check_output("ps aux | grep java | grep karaf | grep -v grep", shell=True, text=True).strip().split('\n')[0]
        return output.split()[1]
    except Exception:
        return None

def collect_metrics(pid):
    """Collects CPU and Heap metrics."""
    metrics = {
        "cpu": {"value": 0.0, "valid": "INVALID"},
        "heap_mb": {"value": 0.0, "valid": "INVALID"},
        "threads": {"value": 0, "valid": "INVALID"}
    }
    if pid:
        try:
            ps_out = subprocess.check_output(f"ps -p {pid} -o %cpu,rss,nlwp", shell=True, text=True).strip().split('\n')
            if len(ps_out) > 1:
                parts = ps_out[1].strip().split()
                metrics["cpu"] = {"value": float(parts[0]), "valid": "VALID"}
                metrics["threads"] = {"value": int(parts[2]), "valid": "VALID"}
        except Exception:
            pass
        try:
            jstat_out = subprocess.check_output(f"jstat -gc {pid}", shell=True, text=True).strip().split('\n')
            if len(jstat_out) > 1:
                headers = jstat_out[0].split()
                values = jstat_out[1].split()
                data = dict(zip(headers, values))
                heap_kb = float(data.get("S0U", 0)) + float(data.get("S1U", 0)) + float(data.get("EU", 0)) + float(data.get("OU", 0))
                metrics["heap_mb"] = {"value": heap_kb / 1024.0, "valid": "VALID"}
        except Exception:
            pass
    return metrics

class Perf601ScalabilityTester:
    def __init__(self, target_rate, soak_time, host_macs, pid):
        self.target_rate = target_rate
        self.soak_time = soak_time
        self.host_macs = host_macs
        self.pid = pid
        self.latencies = []
        self.success_count = 0
        self.fail_count = 0
        self.timeout_count = 0
        self.lock = threading.Lock()
        self.metric_history = []
        
    def restore_hosts(self):
        print(f"\n[CLEANUP] Restoring all {len(self.host_macs)} hosts to ALLOW_NORMAL...")
        for i, mac in enumerate(self.host_macs):
            payload = {
                "operator": "perf-601",
                "ticket": f"PERF601-CLEANUP",
                "operatorRole": "SECURITY_ADMIN",
                "hostMac": mac, 
                "policyId": "POL-SCALE-CLEANUP",
                "actionProfile": "ALLOW_NORMAL",
                "meterProfile": "STRICT",
                "commandId": f"CMD-CLEANUP-{i}-{uuid.uuid4()}"
            }
            try:
                requests.post(ONOS_COMMAND_URL, auth=ONOS_AUTH, headers=HEADERS, json=payload, timeout=2.0)
            except:
                pass
        print("[CLEANUP] Complete. Topology is restored.")
        
    def generate_payload(self, i):
        # Use round-robin distribution to guarantee all hosts are evenly stressed
        host_count = len(self.host_macs)
        mac = self.host_macs[i % host_count]
        
        # Alternate actions per full cycle to force state transitions rather than idempotency checks
        cycle = i // host_count
        action_profile = "TOTAL_ISOLATION" if (cycle % 2 == 0) else "ALLOW_NORMAL"
        
        return {
            "operator": "perf-601",
            "ticket": f"PERF601-{i}-{uuid.uuid4().hex[:8]}",
            "operatorRole": "SECURITY_ADMIN",
            "hostMac": mac, 
            "policyId": f"POL-SCALE-{action_profile}",
            "actionProfile": action_profile,
            "meterProfile": "STRICT",
            "commandId": f"CMD-{self.target_rate}-{i}-{uuid.uuid4()}"
        }

    def _worker(self, i):
        start = time.perf_counter()
        try:
            resp = requests.post(ONOS_COMMAND_URL, auth=ONOS_AUTH, headers=HEADERS, json=self.generate_payload(i), timeout=3.0)
            elapsed = (time.perf_counter() - start) * 1000
            
            with self.lock:
                if resp.status_code in [200, 202]:
                    self.success_count += 1
                    self.latencies.append(elapsed)
                else:
                    self.fail_count += 1
        except requests.exceptions.Timeout:
            with self.lock:
                self.timeout_count += 1
        except Exception:
            with self.lock:
                self.fail_count += 1

    def run_warmup(self, executor, count=50):
        print(f"Executing warm-up phase ({count} requests)...")
        for i in range(count):
            executor.submit(self._worker, i)
        executor.shutdown(wait=True)
        # Discard stats
        self.latencies = []
        self.success_count = 0
        self.fail_count = 0
        self.timeout_count = 0

    def run(self, switches, hosts):
        print(f"\n=== PERF-601 Scalability Testing ===")
        print(f"Topology detected : {switches} Switches | {hosts} Hosts")
        print(f"Load Profile      : {self.target_rate} req/s for {self.soak_time} seconds")
        
        warmup_executor = ThreadPoolExecutor(max_workers=10)
        self.run_warmup(warmup_executor, 50)
        
        print("\nStarting measurement phase... (Press Ctrl+C to stop early)")
        executor = ThreadPoolExecutor(max_workers=max(20, self.target_rate * 2))
        start_time = time.time()
        req_count = 50
        last_metric_poll = 0
        
        try:
            while time.time() - start_time < self.soak_time:
                loop_start = time.perf_counter()
                
                # Metric Polling
                if time.time() - last_metric_poll > 10:
                    metrics = collect_metrics(self.pid)
                    self.metric_history.append(metrics)
                    last_metric_poll = time.time()
                
                for _ in range(self.target_rate):
                    executor.submit(self._worker, req_count)
                    req_count += 1
                    
                elapsed = time.perf_counter() - loop_start
                sleep_time = 1.0 - elapsed
                if sleep_time > 0:
                    time.sleep(sleep_time)
                    
        except KeyboardInterrupt:
            print("\nRun interrupted by user.")
            
        print("Measurement complete. Waiting for in-flight requests (max 3s)...")
        executor.shutdown(wait=True)
        
        # Ensure topology is cleanly restored for the next run
        self.restore_hosts()
        
        self.report()
        return self.export_json(switches, hosts)

    def report(self):
        print("\n--- Throughput ---")
        total = self.success_count + self.fail_count + self.timeout_count
        success_rate = (self.success_count / total * 100) if total > 0 else 0
        print(f"Requests Sent    : {total}")
        print(f"Completed (2xx)  : {self.success_count} ({success_rate:.2f}%)")
        print(f"Failures (5xx/4xx): {self.fail_count}")
        print(f"Timeouts         : {self.timeout_count}")
        
        print("\n--- Latency ---")
        if self.latencies:
            self.latencies.sort()
            avg = statistics.mean(self.latencies)
            median = statistics.median(self.latencies)
            mn = min(self.latencies)
            mx = max(self.latencies)
            stdev = statistics.stdev(self.latencies) if len(self.latencies) > 1 else 0
            
            try:
                p95 = statistics.quantiles(self.latencies, n=100)[94]
                p99 = statistics.quantiles(self.latencies, n=100)[98]
            except AttributeError:
                p95 = self.latencies[int(len(self.latencies)*0.95)]
                p99 = self.latencies[int(len(self.latencies)*0.99)]
            
            print(f"Minimum : {mn:.2f} ms")
            print(f"Median  : {median:.2f} ms")
            print(f"Average : {avg:.2f} ms")
            print(f"P95     : {p95:.2f} ms")
            print(f"P99     : {p99:.2f} ms")
            print(f"Maximum : {mx:.2f} ms")
            print(f"StdDev  : {stdev:.2f} ms")

    def export_json(self, switches, hosts):
        if not self.latencies:
            return None
            
        self.latencies.sort()
        try:
            p95 = statistics.quantiles(self.latencies, n=100)[94]
            p99 = statistics.quantiles(self.latencies, n=100)[98]
        except AttributeError:
            p95 = self.latencies[int(len(self.latencies)*0.95)]
            p99 = self.latencies[int(len(self.latencies)*0.99)]
            
        total = self.success_count + self.fail_count + self.timeout_count
        
        data = {
            "metadata": {
                "benchmark_id": "PERF-601",
                "confidence": "MEASURED",
                "timestamp": datetime.utcnow().isoformat() + "Z"
            },
            "topology": {
                "switches": switches,
                "hosts": hosts
            },
            "load": {
                "rate": self.target_rate,
                "duration": self.soak_time
            },
            "throughput": {
                "sent": total,
                "success": self.success_count,
                "success_rate_percent": (self.success_count / total * 100) if total > 0 else 0
            },
            "latency": {
                "min": min(self.latencies),
                "median": statistics.median(self.latencies),
                "avg": statistics.mean(self.latencies),
                "p95": p95,
                "p99": p99,
                "max": max(self.latencies),
                "stdev": statistics.stdev(self.latencies) if len(self.latencies) > 1 else 0
            },
            "resource_telemetry": self.metric_history
        }
        return data

def main():
    parser = argparse.ArgumentParser(description="SDN Sentinel PERF-601 Scalability Tester")
    parser.add_argument("--rate", type=int, default=50, help="Stable request rate (default 50 req/s)")
    parser.add_argument("--soak", type=int, default=120, help="Soak time in seconds (default 120s)")
    args = parser.parse_args()
    
    switches, hosts, macs = get_topology_info()
    if switches <= 0 or not macs:
        print("[ERROR] No switches or hosts detected. Please start Mininet and pingall before running benchmarks.")
        sys.exit(1)
        
    pid = get_java_pid()
    if pid:
        # Check permissions for JVM attach
        try:
            subprocess.check_output(f"jstat -gc {pid}", shell=True, text=True, stderr=subprocess.STDOUT)
        except subprocess.CalledProcessError as e:
            if "Operation not permitted" in e.output or "Could not attach" in e.output:
                print("\n[CRITICAL ERROR] jstat cannot attach to the JVM (Operation not permitted).")
                print("  -> SOLUTION: Rerun this script with sudo: 'sudo python3 benchmark_perf601.py ...'")
                sys.exit(1)
    
    tester = Perf601ScalabilityTester(args.rate, args.soak, macs, pid)
    res = tester.run(switches, hosts)
    
    if res:
        switches = res['topology']['switches']
        hosts = res['topology']['hosts']
        filename = f"perf601_S{switches}_H{hosts}.json"
        with open(filename, "w") as f:
            json.dump(res, f, indent=2)
        print(f"\nScalability test exported to {filename}")

if __name__ == "__main__":
    main()
