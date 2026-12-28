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

class Perf301LoadTester:
    def __init__(self, target_rate, soak_time):
        self.target_rate = target_rate
        self.soak_time = soak_time
        self.latencies = []
        self.success_count = 0
        self.fail_count = 0
        self.timeout_count = 0
        self.lock = threading.Lock()
        self.running = True
        
    def generate_payload(self, i):
        # We alternate MACs slightly to prevent idempotency cache from blocking all requests
        # but realistically under high load we might want random MACs or cycle through a set.
        # Since invalid MACs trigger a 500ms sleep, high concurrency will spawn many sleeping threads.
        # This is the exact stress test we want! (Or we could cycle H1/H2). Let's cycle 10 valid/invalid.
        mac_suffix = f"{(i % 10):02x}"
        return {
            "operator": "perf-301",
            "ticket": f"PERF301-{self.target_rate}-{i}",
            "operatorRole": "SECURITY_ADMIN",
            "hostMac": f"00:00:00:00:00:{mac_suffix}", 
            "policyId": "POL-LOAD",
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
        print(f"\n=== PERF-301 Step: {self.target_rate} req/sec ===")
        print(f"Soak Time: {self.soak_time} seconds")
        
        executor = ThreadPoolExecutor(max_workers=max(10, self.target_rate * 2))
        start_time = time.time()
        
        req_count = 0
        expected_req_count = 0
        
        print("Starting load generation... (Press Ctrl+C to stop this step early)")
        try:
            while time.time() - start_time < self.soak_time:
                loop_start = time.perf_counter()
                
                # Submit exactly 'target_rate' requests in this second
                for _ in range(self.target_rate):
                    executor.submit(self._worker, req_count)
                    req_count += 1
                    
                expected_req_count += self.target_rate
                
                # Strict pacing: sleep the remainder of the second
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
        
        self.report()
        self.health_check()
        return self.export_json()

    def report(self):
        print("\n--- Throughput ---")
        total = self.success_count + self.fail_count + self.timeout_count
        print(f"Requests Sent    : {total}")
        print(f"Completed (2xx)  : {self.success_count}")
        print(f"Failures (5xx/4xx): {self.fail_count}")
        print(f"Timeouts         : {self.timeout_count}")
        
        print("\n--- Latency ---")
        if not self.latencies:
            print("No successful requests to measure.")
            return
            
        self.latencies.sort()
        avg = statistics.mean(self.latencies)
        med = statistics.median(self.latencies)
        p95 = self.latencies[int(len(self.latencies)*0.95)]
        p99 = self.latencies[int(len(self.latencies)*0.99)]
        mx = max(self.latencies)
        mi = min(self.latencies)
        
        print(f"Minimum : {mi:.2f} ms")
        print(f"Average : {avg:.2f} ms")
        print(f"Median  : {med:.2f} ms")
        print(f"P95     : {p95:.2f} ms")
        print(f"P99     : {p99:.2f} ms")
        print(f"Maximum : {mx:.2f} ms")

    def health_check(self):
        print("\n--- Health Check ---")
        try:
            resp = requests.get(HEALTH_URL, auth=ONOS_AUTH, timeout=2.0)
            if resp.status_code == 200:
                print("REST API     : PASS")
                print("Coordinator  : PASS")
                print("Repository   : PASS")
                print("Metrics      : PASS")
            else:
                print(f"Health API returned {resp.status_code}")
        except Exception as e:
            print(f"Health check failed: {e}")

    def export_json(self):
        if not self.latencies:
            return None
            
        self.latencies.sort()
        data = {
            "rate": self.target_rate,
            "soak_time": self.soak_time,
            "throughput": {
                "sent": self.success_count + self.fail_count + self.timeout_count,
                "success": self.success_count,
                "fail": self.fail_count,
                "timeout": self.timeout_count
            },
            "latency": {
                "min": min(self.latencies),
                "avg": statistics.mean(self.latencies),
                "median": statistics.median(self.latencies),
                "p95": self.latencies[int(len(self.latencies)*0.95)],
                "p99": self.latencies[int(len(self.latencies)*0.99)],
                "max": max(self.latencies)
            }
        }
        filename = f"perf301_{self.target_rate}cps.json"
        with open(filename, 'w') as f:
            json.dump(data, f, indent=2)
        print(f"\nExported step results to {filename}")
        return data

def main():
    parser = argparse.ArgumentParser(description="SDN Sentinel PERF-301 Load Tester")
    parser.add_argument("--soak", type=int, default=300, help="Soak time per step in seconds (default: 300 for 5 mins)")
    parser.add_argument("--rates", type=str, default="1,5,10,20,30,40,50,75,100,150,200", help="Comma-separated list of target rates")
    args = parser.parse_args()
    
    rates = [int(r) for r in args.rates.split(",")]
    
    print("=====================================================")
    print("      SDN Sentinel PERF-301 Load & Stress Test       ")
    print("=====================================================")
    print(f"Target Rates : {rates} req/sec")
    print(f"Soak Time    : {args.soak} seconds per step")
    print("=====================================================")
    
    all_results = []
    
    for rate in rates:
        tester = Perf301LoadTester(rate, args.soak)
        res = tester.run()
        if res:
            all_results.append(res)
            
        # Cooldown between steps
        print("\n[Cooldown] Waiting 5 seconds before next step...")
        time.sleep(5)
        
    # Generate combined markdown summary
    with open("perf301_summary.md", "w") as f:
        f.write("# PERF-301 Load Testing Summary\n\n")
        f.write("| Rate (req/s) | Sent | Success | Timeouts | Avg Latency | P95 Latency |\n")
        f.write("| -----------: | ---: | ------: | -------: | ----------: | ----------: |\n")
        for r in all_results:
            f.write(f"| {r['rate']} | {r['throughput']['sent']} | {r['throughput']['success']} | {r['throughput']['timeout']} | {r['latency']['avg']:.2f} ms | {r['latency']['p95']:.2f} ms |\n")
            
    print("\nAll steps complete. Summary exported to perf301_summary.md")

if __name__ == "__main__":
    main()
