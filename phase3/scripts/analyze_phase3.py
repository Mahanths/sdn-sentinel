#!/usr/bin/env python3
import json
import argparse
from collections import defaultdict
import os

def main():
    parser = argparse.ArgumentParser(description="Analyze Phase 3 Data")
    parser.add_argument("--results-dir", default="/home/mahanth-s/sdnproject/phase3/results", help="Results directory")
    args = parser.parse_args()

    jsonl_path = os.path.join(args.results_dir, "volumetric_observations.jsonl")
    
    if not os.path.exists(jsonl_path):
        print(f"❌ File not found: {jsonl_path}")
        return

    stats = defaultdict(list)

    with open(jsonl_path, "r") as f:
        for line in f:
            if not line.strip(): continue
            try:
                obs = json.loads(line)
                for v in obs.get("victims", []):
                    stats["syn_per_sec"].append(v.get("syn_per_sec", 0))
                    stats["packets_per_sec"].append(v.get("packets_per_sec", 0))
                    stats["bytes_per_sec"].append(v.get("bytes_per_sec", 0))
                    stats["unique_src_ips"].append(v.get("unique_src_ips", 0))
                    stats["unique_dst_ports"].append(v.get("unique_dst_ports", 0))
                    
            except Exception as e:
                pass

    print("📊 Phase 3 Raw Observation Stats")
    print("=" * 60)
    for k, v in stats.items():
        if not v: continue
        avg = sum(v) / len(v)
        m = max(v)
        print(f"{k.ljust(25)} : Avg = {avg:.2f}, Max = {m}")

if __name__ == "__main__":
    main()
