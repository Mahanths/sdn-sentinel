import json
import glob
import dateutil.parser

jsonl_file = "phase3/results/volumetric_observations.jsonl"

experiments = {}
for meta_file in glob.glob("phase3/results/metadata_*.json"):
    try:
        with open(meta_file, "r") as f:
            data = json.load(f)
            exp_type = data.get("experiment_type")
            start = dateutil.parser.isoparse(data["start_time"]).timestamp() * 1000
            end = dateutil.parser.isoparse(data["end_time"]).timestamp() * 1000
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
except Exception:
    pass

for exp_type in ["idle", "iperf", "http", "fixed-syn", "random-syn", "udp", "port-scan"]:
    if exp_type not in experiments:
        continue
    cluster = experiments[exp_type]["observations"]
    print(f"\n================ {exp_type.upper()} ================")
    
    last_drops = None
    estimated_syns = []
    
    for obs in cluster:
        tel = obs.get("telemetry", {})
        drops = tel.get("volumetric_packet_drops", 0)
        
        drops_delta = 0
        if last_drops is not None and drops >= last_drops:
            drops_delta = drops - last_drops
        last_drops = drops
        
        # calculate processed
        processed = 0
        syns = 0
        for victim in obs.get("victims", []):
            if victim.get("dst_ip") in ("10.0.0.2", "10.0.0.103"):
                processed += victim.get("packets_per_sec", 0)
                syns += victim.get("syn_per_sec", 0)
                
        if processed > 0:
            ratio = (processed + drops_delta) / processed
            est_syn = syns * ratio
            estimated_syns.append(est_syn)
            
    if estimated_syns:
        estimated_syns.sort()
        print(f"Est SYN/sec: Min={min(estimated_syns):.1f} Med={estimated_syns[len(estimated_syns)//2]:.1f} Max={max(estimated_syns):.1f}")
        
