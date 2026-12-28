import time
import json
import statistics
import threading
import argparse
import sys
import subprocess
from concurrent.futures import ThreadPoolExecutor

try:
    import requests
except ImportError:
    print("ERROR: 'requests' module not found. Please install it using 'pip install requests'")
    sys.exit(1)

# Configuration
ONOS_URL = "http://localhost:8181/onos/sdnsentinel/command/manual"
HEALTH_URL = "http://localhost:8181/onos/sdnsentinel/health"
ONOS_AUTH = ("onos", "rocks")
HEADERS = {"Content-Type": "application/json"}

def get_onos_metrics():
    """Polls OS-level metrics for the ONOS JVM process."""
    try:
        pid = subprocess.check_output("pgrep -f karaf", shell=True, text=True).strip().split('\n')[0]
        if not pid: return None, None, None
        ps_out = subprocess.check_output(f"ps -p {pid} -o %cpu,rss,nlwp", shell=True, text=True).strip().split('\n')
        if len(ps_out) > 1:
            parts = ps_out[1].strip().split()
            cpu = float(parts[0])
            rss_mb = int(parts[1]) / 1024
            threads = int(parts[2])
            return cpu, rss_mb, threads
    except Exception:
        pass
    return None, None, None

class Perf401StressTester:
    def __init__(self, target_rate, soak_time):
        self.target_rate = target_rate
        self.soak_time = soak_time
        self.latencies = []
        self.success_count = 0
        self.fail_count = 0
        self.timeout_count = 0
        self.lock = threading.Lock()
        
        self.cpu_samples = []
        self.mem_samples = []
        self.thread_samples = []
        
    def generate_payload(self, i):
        mac_suffix = f"{(i % 10):02x}"
        return {
            "operator": "perf-401",
            "ticket": f"PERF401-{self.target_rate}-{i}",
            "operatorRole": "SECURITY_ADMIN",
            "hostMac": f"00:00:00:00:00:{mac_suffix}", 
            "policyId": "POL-STRESS",
            "actionProfile": "TOTAL_ISOLATION",
            "meterProfile": "STRICT",
            "commandId": f"CMD-{self.target_rate}-{i}"
        }

    def _worker(self, i):
        start = time.perf_counter()
        try:
            resp = requests.post(ONOS_URL, auth=ONOS_AUTH, headers=HEADERS, json=self.generate_payload(i), timeout=3.0)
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

    def run(self):
        print(f"\n=== PERF-401 Stress Step: {self.target_rate} req/sec ===")
        print(f"Soak Time: {self.soak_time} seconds")
        
        executor = ThreadPoolExecutor(max_workers=max(20, self.target_rate * 2))
        start_time = time.time()
        
        req_count = 0
        last_metric_poll = 0
        
        print("Starting stress generation... (Press Ctrl+C to stop this step early)")
        try:
            while time.time() - start_time < self.soak_time:
                loop_start = time.perf_counter()
                
                # Metric Polling every 5 seconds
                if time.time() - last_metric_poll > 5:
                    cpu, mem, threads = get_onos_metrics()
                    if cpu is not None:
                        self.cpu_samples.append(cpu)
                        self.mem_samples.append(mem)
                        self.thread_samples.append(threads)
                    last_metric_poll = time.time()
                
                for _ in range(self.target_rate):
                    executor.submit(self._worker, req_count)
                    req_count += 1
                    
                elapsed = time.perf_counter() - loop_start
                sleep_time = 1.0 - elapsed
                if sleep_time > 0:
                    time.sleep(sleep_time)
                else:
                    print(f"  [WARN] Request generation fell behind by {-sleep_time:.2f}s! Thread pool maxed out.")
                    
        except KeyboardInterrupt:
            print("\nStep interrupted by user.")
            
        print("Soak complete. Waiting for in-flight requests (max 3s)...")
        executor.shutdown(wait=True)
        
        if self.fail_count > 0 or self.timeout_count > 0:
            print("  [ABORT CONDITION] Failures or Timeouts detected! System is degrading.")
            
        self.report()
        return self.export_json()

    def report(self):
        print("\n--- Throughput ---")
        total = self.success_count + self.fail_count + self.timeout_count
        print(f"Requests Sent    : {total}")
        print(f"Completed (2xx)  : {self.success_count}")
        print(f"Failures (5xx/4xx): {self.fail_count}")
        print(f"Timeouts         : {self.timeout_count}")
        
        print("\n--- Latency ---")
        if self.latencies:
            self.latencies.sort()
            avg = statistics.mean(self.latencies)
            p95 = self.latencies[int(len(self.latencies)*0.95)]
            p99 = self.latencies[int(len(self.latencies)*0.99)]
            mx = max(self.latencies)
            
            print(f"Average : {avg:.2f} ms")
            print(f"P95     : {p95:.2f} ms")
            print(f"P99     : {p99:.2f} ms")
            print(f"Maximum : {mx:.2f} ms")
            
        print("\n--- Resources (Avg) ---")
        if self.cpu_samples:
            print(f"CPU usage      : {statistics.mean(self.cpu_samples):.1f}%")
            print(f"Memory (RSS)   : {statistics.mean(self.mem_samples):.1f} MB")
            print(f"JVM Threads    : {statistics.mean(self.thread_samples):.0f}")

    def export_json(self):
        if not self.latencies:
            return None
            
        self.latencies.sort()
        data = {
            "rate": self.target_rate,
            "throughput": {
                "sent": self.success_count + self.fail_count + self.timeout_count,
                "success": self.success_count,
                "fail": self.fail_count,
                "timeout": self.timeout_count
            },
            "latency": {
                "avg": statistics.mean(self.latencies),
                "p95": self.latencies[int(len(self.latencies)*0.95)],
                "p99": self.latencies[int(len(self.latencies)*0.99)]
            },
            "resources": {
                "cpu_avg": statistics.mean(self.cpu_samples) if self.cpu_samples else 0,
                "mem_mb_avg": statistics.mean(self.mem_samples) if self.mem_samples else 0,
                "threads_avg": statistics.mean(self.thread_samples) if self.thread_samples else 0
            }
        }
        return data

def main():
    parser = argparse.ArgumentParser(description="SDN Sentinel PERF-401 Stress Tester")
    parser.add_argument("--soak", type=int, default=300, help="Soak time per step in seconds")
    parser.add_argument("--rates", type=str, default="200,250,300,350,400,450,500", help="Comma-separated target rates")
    args = parser.parse_args()
    
    rates = [int(r) for r in args.rates.split(",")]
    all_results = []
    
    for rate in rates:
        tester = Perf401StressTester(rate, args.soak)
        res = tester.run()
        if res:
            all_results.append(res)
            
            # Abort condition logic
            success_rate = res['throughput']['success'] / res['throughput']['sent']
            if success_rate < 0.999:
                print(f"\n[CRITICAL] System breaking point identified at {rate} req/sec!")
                print(f"Success rate dropped to {success_rate*100:.2f}%. Aborting further stress testing.")
                break
                
        print("\n[Cooldown] Waiting 10 seconds before next step...")
        time.sleep(10)
        
    with open("perf401_summary.md", "w") as f:
        f.write("# PERF-401 Stress Testing Summary\n\n")
        f.write("| Rate | Success % | P95 Latency | CPU % | Memory (MB) | Threads |\n")
        f.write("| ---: | --------: | ----------: | ----: | ----------: | ------: |\n")
        for r in all_results:
            success_pct = (r['throughput']['success'] / r['throughput']['sent']) * 100
            f.write(f"| {r['rate']} | {success_pct:.1f}% | {r['latency']['p95']:.2f} ms | {r['resources']['cpu_avg']:.1f}% | {r['resources']['mem_mb_avg']:.0f} | {r['resources']['threads_avg']:.0f} |\n")
            
    print("\nStress testing complete. Summary exported to perf401_summary.md")

if __name__ == "__main__":
    main()
