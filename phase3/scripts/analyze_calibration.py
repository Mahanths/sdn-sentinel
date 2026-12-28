import os
import json
import numpy as np

RAW_DIR = "phase3/calibration/raw"

def analyze_scenario(scenario_file):
    print(f"\n=====================================")
    print(f"ANALYZING: {scenario_file}")
    print(f"=====================================")
    
    with open(os.path.join(RAW_DIR, scenario_file), 'r') as f:
        data = [json.loads(line) for line in f if line.strip()]
        
    if not data:
        print("No data found.")
        return
        
    # Group by requested rate
    rates = {}
    for obs in data:
        meta = obs.get("experiment_metadata", {})
        rate = meta.get("rate_pps", "Unknown")
        if rate not in rates:
            rates[rate] = []
        rates[rate].append(obs)
        
    for rate, obs_list in rates.items():
        print(f"\n--- Requested Rate: {rate} pps ---")
        print(f"Total Observation Windows: {len(obs_list)}")
        
        metrics = {
            "pps": [],
            "bps": [],
            "tcp_pps": [],
            "udp_pps": [],
            "tcp_bps": [],
            "udp_bps": [],
            "syn_pps": [],
            "unique_src_ips": [],
            "unique_dst_ports": []
        }
        
        for obs in obs_list:
            victims = obs.get("victims", [])
            if not victims:
                continue
            victim = victims[0]
            metrics["pps"].append(victim.get("packets_per_sec", 0))
            metrics["bps"].append(victim.get("bytes_per_sec", 0))
            metrics["tcp_pps"].append(victim.get("tcp_packets_per_sec", 0))
            metrics["udp_pps"].append(victim.get("udp_packets_per_sec", 0))
            metrics["tcp_bps"].append(victim.get("tcp_bytes_per_sec", 0))
            metrics["udp_bps"].append(victim.get("udp_bytes_per_sec", 0))
            metrics["syn_pps"].append(victim.get("syn_per_sec", 0))
            metrics["unique_src_ips"].append(victim.get("unique_src_ips", 0))
            metrics["unique_dst_ports"].append(victim.get("unique_dst_ports", 0))
            
        # Calculate stats
        print(f"{'Metric':<20} | {'Min':<8} | {'Median':<8} | {'Mean':<8} | {'P95':<8} | {'P99':<8} | {'Max':<8}")
        print("-" * 80)
        for metric, values in metrics.items():
            if not values:
                continue
            arr = np.array(values)
            _min = np.min(arr)
            _median = np.median(arr)
            _mean = np.mean(arr)
            _p95 = np.percentile(arr, 95)
            _p99 = np.percentile(arr, 99)
            _max = np.max(arr)
            print(f"{metric:<20} | {_min:<8.1f} | {_median:<8.1f} | {_mean:<8.1f} | {_p95:<8.1f} | {_p99:<8.1f} | {_max:<8.1f}")
        
        # Calculate persistence
        # How many times does it hit conditions? For simplicity we just show distributions.

if __name__ == "__main__":
    if not os.path.exists(RAW_DIR):
        print("Raw directory not found.")
        sys.exit(1)
        
    for file in sorted(os.listdir(RAW_DIR)):
        if file.endswith(".jsonl"):
            analyze_scenario(file)
