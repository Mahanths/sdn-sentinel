#!/usr/bin/env python3
"""
Performance Benchmark (perf700) for Telemetry Service Latency
Monitors telemetry-service logs for JSON metrics and asserts latencies.
"""

import sys
import json
import time
import subprocess
import statistics

def run():
    print("=== Telemetry Performance Benchmark ===")
    print("Please ensure TelemetryService is running and receiving traffic (e.g. via hping3 in Mininet).")
    print("Listening for TelemetryMetrics JSON logs for 30 seconds...")

    process = subprocess.Popen(["sudo", "journalctl", "-u", "telemetry-service.service", "-f", "-n", "0"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

    end_time = time.time() + 30
    
    assembly_latencies = []
    qual_latencies = []
    ml_latencies = []

    try:
        while time.time() < end_time:
            line = process.stdout.readline()
            if not line:
                continue
            if "METRICS:" in line:
                try:
                    json_str = line.split("METRICS:")[1].strip()
                    metrics = json.loads(json_str)
                    
                    if "latencies" in metrics:
                        lats = metrics["latencies"]
                        if "avgFlowAssemblyTimeUs" in lats:
                            assembly_latencies.append(lats["avgFlowAssemblyTimeUs"])
                        if "avgQualificationTimeUs" in lats:
                            qual_latencies.append(lats["avgQualificationTimeUs"])
                        if "avgMlInferenceTimeUs" in lats:
                            ml_latencies.append(lats["avgMlInferenceTimeUs"])
                except Exception as e:
                    print(f"Error parsing metrics: {e}")
    finally:
        process.terminate()

    print("\n--- Benchmark Results ---")
    
    def print_stats(name, data):
        if not data:
            print(f"{name}: No data collected.")
            return
        avg = sum(data) / len(data)
        mx = max(data)
        p95 = statistics.quantiles(data, n=100)[94] if len(data) >= 100 else mx
        p99 = statistics.quantiles(data, n=100)[98] if len(data) >= 100 else mx
        
        print(f"{name}:")
        print(f"  Avg: {avg:.2f} us")
        print(f"  P95: {p95:.2f} us")
        print(f"  P99: {p99:.2f} us")
        print(f"  Max: {mx:.2f} us")
        
        if avg > 1000:
            print(f"  [!] WARNING: Average exceeds 1ms (1000us) threshold!")
        else:
            print(f"  [OK] Latency within limits.")

    print_stats("Flow Assembly Time", assembly_latencies)
    print_stats("Tiny Flow Qualification Time", qual_latencies)
    print_stats("ML Inference Time", ml_latencies)

if __name__ == "__main__":
    run()
