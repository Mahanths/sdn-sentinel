import requests
import time
import statistics
import json
from datetime import datetime

# SDN Sentinel Benchmark Configuration
# PERF-101: REST API Baseline Latency

ONOS_URL = "http://localhost:8181/onos/sdnsentinel/command/manual"
ONOS_AUTH = ("onos", "rocks")
HEADERS = {"Content-Type": "application/json"}

def generate_payload(iteration):
    return {
        "operator": "benchmark-runner",
        "ticket": f"PERF-101-{iteration}",
        "operatorRole": "SECURITY_ADMIN",
        "hostMac": f"00:00:00:00:00:{iteration:02x}",  # Unique MACs to avoid idempotency cache blocks
        "policyId": "POL-BENCHMARK-01",
        "actionProfile": "TOTAL_ISOLATION",
        "meterProfile": "STRICT"
    }

def run_benchmark():
    print("=== PERF-101 REST API Baseline Benchmark ===")
    print("Target SLA: < 60ms")
    
    # 1. Warm-up Phase
    print("\n[1/3] Executing Warm-up Phase (20 requests)...")
    for i in range(20):
        try:
            requests.post(ONOS_URL, auth=ONOS_AUTH, headers=HEADERS, json=generate_payload(i))
            time.sleep(0.05) # Give slight breathing room
        except Exception as e:
            pass # Ignore warm-up errors
    
    # 2. Measurement Phase
    print("\n[2/3] Executing Measurement Phase (200 requests)...")
    latencies = []
    success_count = 0
    fail_count = 0
    
    for i in range(20, 220):
        start_time = time.perf_counter()
        try:
            response = requests.post(ONOS_URL, auth=ONOS_AUTH, headers=HEADERS, json=generate_payload(i), timeout=2.0)
            end_time = time.perf_counter()
            
            if response.status_code in [200, 202]:
                latency_ms = (end_time - start_time) * 1000
                latencies.append(latency_ms)
                success_count += 1
            else:
                fail_count += 1
        except Exception as e:
            fail_count += 1
            
        time.sleep(0.1) # Strict "no load" pacing - 1 request per 100ms
        
    # 3. Statistical Analysis
    print("\n[3/3] Statistical Analysis:")
    if not latencies:
        print("ERROR: No successful measurements recorded!")
        return
        
    latencies.sort()
    avg_lat = statistics.mean(latencies)
    med_lat = statistics.median(latencies)
    min_lat = min(latencies)
    max_lat = max(latencies)
    std_dev = statistics.stdev(latencies) if len(latencies) > 1 else 0
    p95 = latencies[int(len(latencies) * 0.95)]
    p99 = latencies[int(len(latencies) * 0.99)]
    
    print("-" * 40)
    print(f"Total Requests : {len(latencies) + fail_count}")
    print(f"Success Count  : {success_count}")
    print(f"Failure Count  : {fail_count}")
    print("-" * 40)
    print(f"Minimum        : {min_lat:.2f} ms")
    print(f"Average        : {avg_lat:.2f} ms")
    print(f"Median         : {med_lat:.2f} ms")
    print(f"95th Percentile: {p95:.2f} ms")
    print(f"99th Percentile: {p99:.2f} ms")
    print(f"Maximum        : {max_lat:.2f} ms")
    print(f"Standard Dev   : {std_dev:.2f} ms")
    print("-" * 40)
    
    status = "PASS" if p95 < 60.0 else "FAIL"
    print(f"SLA Target     : < 60.00 ms")
    print(f"P95 Evaluation : {status}")
    print("=" * 40)
    
if __name__ == "__main__":
    run_benchmark()
