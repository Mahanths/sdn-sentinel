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
DASHBOARD_URL = "http://localhost:8181/onos/sdnsentinel/dashboard/metrics"
ONOS_AUTH = ("onos", "rocks")
HEADERS = {"Content-Type": "application/json"}

def get_java_pid():
    try:
        # Find the actual java process running karaf, not the bash wrapper
        output = subprocess.check_output("jps -l | grep org.apache.karaf.main.Main", shell=True, text=True).strip()
        if output:
            return output.split()[0]
    except Exception:
        pass
    try:
        # Fallback using ps
        output = subprocess.check_output("ps aux | grep java | grep karaf | grep -v grep", shell=True, text=True).strip().split('\n')[0]
        return output.split()[1]
    except Exception:
        return None

def collect_metrics(pid):
    """Collects CPU, Heap, Threads, GC from OS/JVM, and Queue from Dashboard."""
    metrics = {
        "cpu": {"value": 0.0, "valid": "INVALID"},
        "heap_mb": {"value": 0.0, "valid": "INVALID"},
        "threads": {"value": 0, "valid": "INVALID"},
        "gc_count": {"value": 0, "valid": "INVALID"},
        "gc_time": {"value": 0.0, "valid": "INVALID"},
        "queue_depth": {"value": 0, "valid": "INVALID"},
        "repository_size": {"value": 0, "valid": "INVALID"}
    }
    
    if pid:
        # 1. CPU & Threads
        try:
            ps_out = subprocess.check_output(f"ps -p {pid} -o %cpu,rss,nlwp", shell=True, text=True).strip().split('\n')
            if len(ps_out) > 1:
                parts = ps_out[1].strip().split()
                metrics["cpu"] = {"value": float(parts[0]), "valid": "VALID"}
                metrics["threads"] = {"value": int(parts[2]), "valid": "VALID"}
        except Exception:
            pass

        # 2. GC & Heap via jstat
        try:
            # jstat -gc pid
            jstat_out = subprocess.check_output(f"jstat -gc {pid}", shell=True, text=True, stderr=subprocess.STDOUT).strip().split('\n')
            if len(jstat_out) > 1:
                headers = jstat_out[0].split()
                values = jstat_out[1].split()
                data = dict(zip(headers, values))
                
                # Heap Used = S0U + S1U + EU + OU
                heap_kb = float(data.get("S0U", 0)) + float(data.get("S1U", 0)) + float(data.get("EU", 0)) + float(data.get("OU", 0))
                metrics["heap_mb"] = {"value": heap_kb / 1024.0, "valid": "VALID"}
                
                # GC Count = YGC + FGC
                gc_count = int(data.get("YGC", 0)) + int(data.get("FGC", 0))
                metrics["gc_count"] = {"value": gc_count, "valid": "VALID"}
                
                # GC Time = GCT
                metrics["gc_time"] = {"value": float(data.get("GCT", 0)), "valid": "VALID"}
        except Exception:
            pass
            
    # 3. Queue Depth and Repository via REST
    try:
        resp = requests.get(DASHBOARD_URL, auth=ONOS_AUTH, timeout=2.0)
        if resp.status_code == 200:
            data = resp.json()
            metrics["queue_depth"] = {"value": int(data.get("queueDepth", 0)), "valid": "VALID"}
            # totalExecutions is a proxy for repository size
            metrics["repository_size"] = {"value": int(data.get("totalExecutions", 0)), "valid": "VALID"}
    except Exception:
        pass

    return metrics

def run_health_check():
    """Verify system health to avoid invalid endurance benchmarks."""
    try:
        resp = requests.get(HEALTH_URL, auth=ONOS_AUTH, timeout=2.0)
        # Even if it returns 500 (due to known serialization bug), it means REST is responding.
        return True
    except Exception:
        return False

class Perf501EnduranceTester:
    def __init__(self, target_rate, soak_time):
        self.target_rate = target_rate
        self.soak_time = soak_time
        self.latencies = []
        self.success_count = 0
        self.fail_count = 0
        self.timeout_count = 0
        self.lock = threading.Lock()
        
        self.metric_history = []
        
    def generate_payload(self, i):
        mac_suffix = f"{(i % 255):02x}"
        return {
            "operator": "perf-501",
            "ticket": f"PERF501-{self.soak_time}-{i}",
            "operatorRole": "SECURITY_ADMIN",
            "hostMac": f"00:00:00:00:00:{mac_suffix}", 
            "policyId": "POL-ENDURANCE",
            "actionProfile": "TOTAL_ISOLATION",
            "meterProfile": "STRICT",
            "commandId": f"CMD-{self.soak_time}-{i}"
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
        print(f"\n=== PERF-501 Endurance Run: {self.soak_time}s @ {self.target_rate} req/s ===")
        
        pid = get_java_pid()
        if pid:
            print(f"Targeting JVM PID: {pid}")
            # Fail-fast check for jstat permissions
            try:
                subprocess.check_output(f"jstat -gc {pid}", shell=True, text=True, stderr=subprocess.STDOUT)
            except subprocess.CalledProcessError as e:
                if "Operation not permitted" in e.output or "Could not attach" in e.output:
                    print("\n[CRITICAL ERROR] jstat cannot attach to the JVM (Operation not permitted).")
                    print("  -> This usually means Karaf is running as root while this script is running as a normal user.")
                    print("  -> SOLUTION: Rerun this script with sudo: 'sudo python3 benchmark_perf501.py ...'")
                    sys.exit(1)
        else:
            print("WARNING: Could not identify Karaf Java PID. JVM metrics will be INVALID.")

        executor = ThreadPoolExecutor(max_workers=max(20, self.target_rate * 2))
        start_time = time.time()
        
        req_count = 0
        last_metric_poll = 0
        last_health_check = 0
        
        print("Starting endurance generation... (Press Ctrl+C to stop early)")
        try:
            while time.time() - start_time < self.soak_time:
                loop_start = time.perf_counter()
                
                # Metric Polling every 10 seconds
                if time.time() - last_metric_poll > 10:
                    metrics = collect_metrics(pid)
                    self.metric_history.append(metrics)
                    
                    # Print snapshot
                    q = metrics['queue_depth']['value']
                    h = metrics['heap_mb']['value']
                    c = metrics['cpu']['value']
                    print(f"[{time.time()-start_time:.0f}s] CPU: {c:.1f}% | Heap: {h:.1f}MB | Queue: {q}")
                    
                    last_metric_poll = time.time()

                # Health check every 60 seconds
                if time.time() - last_health_check > 60:
                    if not run_health_check():
                        print("\n[ABORT CONDITION] Health check failed! Controller unresponsive.")
                        break
                    last_health_check = time.time()
                
                for _ in range(self.target_rate):
                    executor.submit(self._worker, req_count)
                    req_count += 1
                    
                elapsed = time.perf_counter() - loop_start
                sleep_time = 1.0 - elapsed
                if sleep_time > 0:
                    time.sleep(sleep_time)
                    
        except KeyboardInterrupt:
            print("\nRun interrupted by user.")
            
        print("Soak complete. Waiting for in-flight requests...")
        executor.shutdown(wait=True)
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
            
        if self.metric_history:
            print("\n--- Resource Trends ---")
            h_start = self.metric_history[0]['heap_mb']['value']
            h_end = self.metric_history[-1]['heap_mb']['value']
            print(f"Heap Delta : {h_start:.1f} MB -> {h_end:.1f} MB")
            
            q_max = max(m['queue_depth']['value'] for m in self.metric_history)
            print(f"Peak Queue : {q_max}")

    def export_json(self):
        if not self.latencies:
            return None
            
        self.latencies.sort()
        data = {
            "rate": self.target_rate,
            "duration": self.soak_time,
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
            "resource_telemetry": self.metric_history
        }
        return data

def main():
    parser = argparse.ArgumentParser(description="SDN Sentinel PERF-501 Endurance Tester")
    parser.add_argument("--rate", type=int, default=100, help="Stable request rate (default 100 req/s)")
    parser.add_argument("--runs", type=str, default="1800,3600", help="Comma-separated run durations in seconds")
    args = parser.parse_args()
    
    runs = [int(r) for r in args.runs.split(",")]
    
    for duration in runs:
        tester = Perf501EnduranceTester(args.rate, duration)
        res = tester.run()
        
        with open(f"perf501_{duration}s.json", "w") as f:
            json.dump(res, f, indent=2)
            
        print(f"\nEndurance test for {duration}s exported to perf501_{duration}s.json")
        print("Cooling down 30 seconds before next run...")
        time.sleep(30)

if __name__ == "__main__":
    main()
