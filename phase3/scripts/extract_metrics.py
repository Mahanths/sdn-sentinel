import json
import statistics
import datetime
import glob
import dateutil.parser

jsonl_file = "phase3/results/volumetric_observations.jsonl"

# Read metadata files to get precise time ranges
experiments = {}
for meta_file in glob.glob("phase3/results/metadata_*.json"):
    try:
        with open(meta_file, "r") as f:
            data = json.load(f)
            exp_type = data.get("experiment_type")
            start = dateutil.parser.isoparse(data["start_time"]).timestamp() * 1000
            end = dateutil.parser.isoparse(data["end_time"]).timestamp() * 1000
            # Keep the latest run for each experiment type
            if exp_type not in experiments or experiments[exp_type]["start"] < start:
                experiments[exp_type] = {"start": start, "end": end, "observations": []}
    except Exception as e:
        pass

try:
    with open(jsonl_file, "r") as f:
        for line in f:
            if line.strip():
                obs = json.loads(line.strip())
                ts = obs.get("timestamp_ms", 0)
                for exp_type, bounds in experiments.items():
                    if bounds["start"] - 5000 <= ts <= bounds["end"] + 5000:
                        bounds["observations"].append(obs)
except FileNotFoundError:
    pass

for exp_type in ["idle", "iperf", "http", "fixed-syn", "random-syn", "udp", "port-scan"]:
    if exp_type not in experiments:
        continue
    cluster = experiments[exp_type]["observations"]
    print(f"\n================ {exp_type.upper()} ================")
    print(f"Windows: {len(cluster)}")
    
    metrics = {
        "packets_per_sec": [],
        "bytes_per_sec": [],
        "syn_per_sec": [],
        "ack_per_sec": [],
        "unique_src_ips": [],
        "unique_dst_ports": []
    }
    
    queue_depth = []
    packet_drops = []
    key_drops = []
    
    for obs in cluster:
        tel = obs.get("telemetry", {})
        queue_depth.append(tel.get("queue_depth", 0))
        packet_drops.append(tel.get("volumetric_packet_drops", 0))
        key_drops.append(tel.get("aggregation_keys_dropped", 0))
        
        # Consider 10.0.0.2 for most, maybe 10.0.0.103 for early ones
        for victim in obs.get("victims", []):
            if victim.get("dst_ip") in ("10.0.0.2", "10.0.0.103"):
                for m in metrics:
                    metrics[m].append(victim.get(m, 0))
                    
    for m, vals in metrics.items():
        if not vals:
            continue
        vals.sort()
        count = len(vals)
        mi = min(vals)
        ma = max(vals)
        mean = sum(vals) / count
        median = statistics.median(vals)
        p95 = vals[int(count * 0.95)] if count > 0 else 0
        p99 = vals[int(count * 0.99)] if count > 0 else 0
        print(f"{m:20} : Min={mi:<10} Median={median:<10} Mean={mean:<10.2f} P95={p95:<10} P99={p99:<10} Max={ma:<10}")
        
    if packet_drops:
        q_avg = sum(queue_depth) / len(queue_depth)
        drops_total = packet_drops[-1] - packet_drops[0] if len(packet_drops) > 1 else packet_drops[0]
        keys_total = key_drops[-1] - key_drops[0] if len(key_drops) > 1 else key_drops[0]
        print(f"\nQueue & Drops:")
        print(f"Avg Queue Depth: {q_avg:.2f}")
        print(f"Volumetric Packet Drops (in this cluster approx): {drops_total}")
        print(f"Aggregation Keys Dropped: {keys_total}")
        processed = sum(metrics["packets_per_sec"])
        total_captured = processed + drops_total
        coverage = (processed / total_captured * 100) if total_captured > 0 else 100
        print(f"Estimated Processed: {processed}")
        print(f"Estimated Dropped  : {drops_total}")
        print(f"Coverage           : {coverage:.2f}%")

