import json
import math
import sys

def compute_features(flow):
    flow_id = flow["flow_id"]
    packets = flow["packets"]
    
    if not packets:
        return [0.0] * 40
        
    start_time = packets[0]["timestamp"]
    last_time = start_time
    
    fwd_count = 0
    bwd_count = 0
    fwd_bytes = 0
    bwd_bytes = 0
    
    fwd_header_len = 0
    bwd_header_len = 0
    fwd_psh = 0
    bwd_psh = 0
    fwd_urg = 0
    bwd_urg = 0
    
    fwd_pkt_mean = 0.0
    fwd_pkt_m2 = 0.0
    fwd_pkt_min = float('inf')
    fwd_pkt_max = float('-inf')
    
    bwd_pkt_mean = 0.0
    bwd_pkt_m2 = 0.0
    bwd_pkt_min = float('inf')
    bwd_pkt_max = float('-inf')
    
    flow_pkt_mean = 0.0
    flow_pkt_m2 = 0.0
    flow_pkt_min = float('inf')
    flow_pkt_max = float('-inf')
    
    flow_iat_mean = 0.0
    flow_iat_m2 = 0.0
    flow_iat_min = float('inf')
    flow_iat_max = float('-inf')
    
    fwd_iat_mean = 0.0
    fwd_iat_m2 = 0.0
    fwd_iat_min = float('inf')
    fwd_iat_max = float('-inf')
    last_fwd_time = -1
    
    bwd_iat_mean = 0.0
    bwd_iat_m2 = 0.0
    bwd_iat_min = float('inf')
    bwd_iat_max = float('-inf')
    last_bwd_time = -1

    for i, pkt in enumerate(packets):
        t = pkt["timestamp"]
        length = pkt["length"]
        header = pkt["headerLength"]
        psh = pkt["psh"]
        urg = pkt["urg"]
        is_fwd = (pkt["direction"] == "forward")
        
        # Flow IAT
        if i > 0:
            iat = max(0, t - last_time)
            flow_iat_min = min(flow_iat_min, iat)
            flow_iat_max = max(flow_iat_max, iat)
            
            delta = iat - flow_iat_mean
            flow_iat_mean += delta / i
            delta2 = iat - flow_iat_mean
            flow_iat_m2 += delta * delta2
            
        # Flow Pkt Len
        flow_pkt_min = min(flow_pkt_min, length)
        flow_pkt_max = max(flow_pkt_max, length)
        delta = length - flow_pkt_mean
        flow_pkt_mean += delta / (i + 1)
        delta2 = length - flow_pkt_mean
        flow_pkt_m2 += delta * delta2
        
        if is_fwd:
            if last_fwd_time != -1:
                fwd_iat = max(0, t - last_fwd_time)
                fwd_iat_min = min(fwd_iat_min, fwd_iat)
                fwd_iat_max = max(fwd_iat_max, fwd_iat)
                delta = fwd_iat - fwd_iat_mean
                fwd_iat_mean += delta / fwd_count
                delta2 = fwd_iat - fwd_iat_mean
                fwd_iat_m2 += delta * delta2
            last_fwd_time = t
            
            fwd_count += 1
            fwd_bytes += length
            fwd_header_len += header
            if psh: fwd_psh += 1
            if urg: fwd_urg += 1
            
            fwd_pkt_min = min(fwd_pkt_min, length)
            fwd_pkt_max = max(fwd_pkt_max, length)
            delta = length - fwd_pkt_mean
            fwd_pkt_mean += delta / fwd_count
            delta2 = length - fwd_pkt_mean
            fwd_pkt_m2 += delta * delta2
        else:
            if last_bwd_time != -1:
                bwd_iat = max(0, t - last_bwd_time)
                bwd_iat_min = min(bwd_iat_min, bwd_iat)
                bwd_iat_max = max(bwd_iat_max, bwd_iat)
                delta = bwd_iat - bwd_iat_mean
                bwd_iat_mean += delta / bwd_count
                delta2 = bwd_iat - bwd_iat_mean
                bwd_iat_m2 += delta * delta2
            last_bwd_time = t
            
            bwd_count += 1
            bwd_bytes += length
            bwd_header_len += header
            if psh: bwd_psh += 1
            if urg: bwd_urg += 1
            
            bwd_pkt_min = min(bwd_pkt_min, length)
            bwd_pkt_max = max(bwd_pkt_max, length)
            delta = length - bwd_pkt_mean
            bwd_pkt_mean += delta / bwd_count
            delta2 = length - bwd_pkt_mean
            bwd_pkt_m2 += delta * delta2
            
        last_time = t
        
    duration_ms = last_time - start_time
    duration_sec = duration_ms / 1000.0 if duration_ms > 0 else 0.0001
    
    total_pkts = fwd_count + bwd_count
    total_bytes = fwd_bytes + bwd_bytes
    
    features = [0.0] * 40
    
    # 0: Flow Duration (ms -> us)
    features[0] = float(duration_ms) * 1000.0
    
    # 1-4: Basic counts
    features[1] = float(fwd_count)
    features[2] = float(bwd_count)
    features[3] = float(fwd_bytes)
    features[4] = float(bwd_bytes)
    
    # 5-8: Fwd Packet Length
    features[5] = float(fwd_pkt_max) if fwd_count > 0 else 0.0
    features[6] = float(fwd_pkt_min) if fwd_count > 0 else 0.0
    features[7] = float(fwd_pkt_mean) if fwd_count > 0 else 0.0
    features[8] = math.sqrt(fwd_pkt_m2 / (fwd_count - 1)) if fwd_count > 1 else 0.0
    
    # 9-12: Bwd Packet Length
    features[9] = float(bwd_pkt_max) if bwd_count > 0 else 0.0
    features[10] = float(bwd_pkt_min) if bwd_count > 0 else 0.0
    features[11] = float(bwd_pkt_mean) if bwd_count > 0 else 0.0
    features[12] = math.sqrt(bwd_pkt_m2 / (bwd_count - 1)) if bwd_count > 1 else 0.0
    
    # 13-14: Flow Rates
    features[13] = float(total_bytes) / duration_sec
    features[14] = float(total_pkts) / duration_sec
    
    # 15-18: Flow IAT (ms -> us)
    features[15] = flow_iat_mean * 1000.0 if total_pkts > 1 else 0.0
    features[16] = math.sqrt(flow_iat_m2 / (total_pkts - 2)) * 1000.0 if total_pkts > 2 else 0.0
    features[17] = float(flow_iat_max) * 1000.0 if total_pkts > 1 else 0.0
    features[18] = float(flow_iat_min) * 1000.0 if total_pkts > 1 else 0.0
    
    # 19-23: Fwd IAT (ms -> us)
    features[19] = float(last_fwd_time - start_time) * 1000.0 if last_fwd_time != -1 else 0.0
    features[20] = fwd_iat_mean * 1000.0 if fwd_count > 1 else 0.0
    features[21] = math.sqrt(fwd_iat_m2 / (fwd_count - 2)) * 1000.0 if fwd_count > 2 else 0.0
    features[22] = float(fwd_iat_max) * 1000.0 if fwd_count > 1 else 0.0
    features[23] = float(fwd_iat_min) * 1000.0 if fwd_count > 1 else 0.0
    
    # 24-28: Bwd IAT (ms -> us)
    features[24] = float(last_bwd_time - start_time) * 1000.0 if last_bwd_time != -1 else 0.0
    features[25] = bwd_iat_mean * 1000.0 if bwd_count > 1 else 0.0
    features[26] = math.sqrt(bwd_iat_m2 / (bwd_count - 2)) * 1000.0 if bwd_count > 2 else 0.0
    features[27] = float(bwd_iat_max) * 1000.0 if bwd_count > 1 else 0.0
    features[28] = float(bwd_iat_min) * 1000.0 if bwd_count > 1 else 0.0
    
    # 29-32: Flags
    features[29] = float(fwd_psh)
    features[30] = float(bwd_psh)
    features[31] = float(fwd_urg)
    features[32] = float(bwd_urg)
    
    # 33-34: Header lengths
    features[33] = float(fwd_header_len)
    features[34] = float(bwd_header_len)
    
    # 35-36: Directional Rates
    features[35] = float(fwd_count) / duration_sec
    features[36] = float(bwd_count) / duration_sec
    
    # 37-39: Global Packet Lengths
    features[37] = float(flow_pkt_min) if total_pkts > 0 else 0.0
    features[38] = float(flow_pkt_max) if total_pkts > 0 else 0.0
    features[39] = float(flow_pkt_mean) if total_pkts > 0 else 0.0
    
    return features

if __name__ == "__main__":
    with open("test_flows.json", "r") as f:
        flows = json.load(f)
        
    out = {}
    for flow in flows:
        out[flow["flow_id"]] = compute_features(flow)
        
    with open("expected_features.json", "w") as f:
        json.dump(out, f, indent=2)
    
    print("expected_features.json generated successfully!")
