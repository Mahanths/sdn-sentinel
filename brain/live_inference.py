#!/usr/bin/env python3
import os
import sys

sys.path.insert(0, '/home/mahanth-s/.local/lib/python3.12/site-packages')
sys.path.insert(0, '/home/mahanth-s/sdnproject')

import json
import time
import socket
import argparse
import subprocess
from datetime import datetime
import numpy as np
import xgboost as xgb
import joblib
import math
import pandas as pd

import dpkt
from brain.unified_feature_extractor import UnifiedFeatureExtractor, PacketRecord

FEATURES_SCHEMA = [
    "PktLen", "IPHdrLen", "TransHdrLen", "Proto",
    "IsSYN", "IsACK", "IsRST", "IsPSH",
    "TCPWin", "TTL", "PktCount", "Dur", "FwdCount", "BwdCount",
    "Bytes", "MinLen", "MaxLen", "MeanLen",
    "VarLen", "MeanIAT", "MaxIAT", "MinIAT",
    "FwdPSH", "BwdPSH", "W_PktsPerSec", "W_BytesPerSec",
    "W_UniqueSrcIP", "W_UniqueSrcPort", "W_NewFlows",
    "W_1PktRatio", "W_SYNPerSec", "W_SYNRatio",
    "W_ACKPerSec", "W_RSTPerSec", "W_UDPPerSec", "W_ICMPPerSec",
    "W_UniqueDstPort", "W_Entropy", "W_FlowDensity", "W_ICMPRatio"
]

class VolumetricInferenceEngine:
    """
    Phase 4 Canonical Volumetric ML Inference Engine.
    Authoritative boundary for IF -> XGBoost 41-feature evaluation.
    """
    def __init__(self, base_dir="/home/mahanth-s/sdnproject/phase4/data/training/models", threshold=0.850):
        self.base_dir = base_dir
        self.threshold = threshold
        self.if_model_path = os.path.join(self.base_dir, "isolation_forest", "isolation_forest.pkl")
        self.xgb41_model_path = os.path.join(self.base_dir, "xgboost", "xgboost_hybrid_41.json")
        
        self.if_model = None
        self.xgb41 = None
        self.is_loaded = False
        
    def load_models(self):
        self.if_model = joblib.load(self.if_model_path)
        self.xgb41 = xgb.XGBClassifier()
        self.xgb41.load_model(self.xgb41_model_path)
        self.is_loaded = True
        
    def predict(self, features):
        """
        Accepts exactly 40 Volumetric features in canonical order.
        Returns (if_score, xgb_probability, decision)
        """
        if not self.is_loaded:
            raise RuntimeError("Models not loaded")
            
        x_40_df = pd.DataFrame([features], columns=FEATURES_SCHEMA).replace([np.inf, -np.inf], np.nan).fillna(0.0)
        if_score = float(self.if_model.decision_function(x_40_df)[0])
        if not math.isfinite(if_score):
            if_score = 0.0
        
        features_41 = x_40_df.iloc[0].tolist() + [if_score]
        x_41 = np.array([features_41], dtype=float)
        
        prob = float(self.xgb41.predict_proba(x_41)[0][1])
        if not math.isfinite(prob):
            prob = 0.0
        prob = max(0.0, min(1.0, prob))
        decision = "ATTACK" if prob >= self.threshold else "BENIGN"
        
        return if_score, prob, decision


def get_mac_str(mac_bytes):
    return ':'.join('%02x' % b for b in mac_bytes)

def main():
    parser = argparse.ArgumentParser(description="Live ML Inference Validation")
    parser.add_argument("--interface", type=str, default="enx00e04c3a1890", help="Capture interface")
    parser.add_argument("--duration", type=int, default=60, help="Duration to run the experiment in seconds")
    parser.add_argument("--exp-id", type=str, required=True, help="Experiment ID (e.g., LIVE-001)")
    parser.add_argument("--traffic-type", type=str, required=True, help="Description of the traffic type")
    parser.add_argument("--out-dir", type=str, default="/home/mahanth-s/sdnproject/phase4/data/live_validation")
    args = parser.parse_args()
    
    os.makedirs(args.out_dir, exist_ok=True)
    out_jsonl_path = os.path.join(args.out_dir, f"{args.exp_id}_inference_records.jsonl")
    out_jsonl = open(out_jsonl_path, 'w')
    
    print("[*] Loading Frozen Models...")
    inference_engine = VolumetricInferenceEngine()
    inference_engine.load_models()
    print("  [+] Models loaded successfully.")
    
    extractor = UnifiedFeatureExtractor(window_duration=1.0, flow_timeout=120.0)
    
    cmd = ["tcpdump", "-i", args.interface, "-s", "0", "-U", "-w", "-"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    
    start_time = time.time()
    
    stat_tracker = {
        "experiment_id": args.exp_id,
        "traffic_type": args.traffic_type,
        "start_time": datetime.now().isoformat(),
        "interface": args.interface,
        "total_packets_observed": 0,
        "total_bytes_observed": 0,
        "total_inference_windows": 0,
        "windows_classified_ATTACK": 0,
        "windows_classified_BENIGN": 0,
        "min_if_score": float('inf'),
        "max_if_score": float('-inf'),
        "min_xgb_prob": 1.0,
        "max_xgb_prob": 0.0,
        "latencies_ms": []
    }
    
    print(f"\n==================================================")
    print(f"[*] Starting Live ML Inference Validation")
    print(f"[*] Interface: {args.interface}")
    print(f"[*] Experiment: {args.exp_id} ({args.traffic_type})")
    print(f"[*] Duration: {args.duration}s")
    print(f"==================================================\n")
    
    try:
        pcap = dpkt.pcap.Reader(proc.stdout)
        
        for ts, buf in pcap:
            if time.time() - start_time > args.duration:
                break
                
            stat_tracker["total_packets_observed"] += 1
            stat_tracker["total_bytes_observed"] += len(buf)
            
            try:
                eth = dpkt.ethernet.Ethernet(buf)
                if not isinstance(eth.data, dpkt.ip.IP) and not isinstance(eth.data, dpkt.ip6.IP6):
                    continue
                    
                ip = eth.data
                if isinstance(ip, dpkt.ip.IP):
                    src_ip = socket.inet_ntoa(ip.src)
                    dst_ip = socket.inet_ntoa(ip.dst)
                    protocol = ip.p
                    ip_header_length = ip.hl * 4
                    ttl = ip.ttl
                else:
                    src_ip = socket.inet_ntop(socket.AF_INET6, ip.src)
                    dst_ip = socket.inet_ntop(socket.AF_INET6, ip.dst)
                    protocol = ip.nxt
                    ip_header_length = 40
                    ttl = ip.hlim
                    
                packet_length = len(buf)
                src_port = 0
                dst_port = 0
                tcp_flags = 0
                tcp_window = 0
                transport_header_length = 0
                
                if isinstance(ip.data, dpkt.tcp.TCP):
                    tcp = ip.data
                    src_port = tcp.sport
                    dst_port = tcp.dport
                    tcp_flags = tcp.flags
                    tcp_window = tcp.win
                    transport_header_length = tcp.off * 4
                elif isinstance(ip.data, dpkt.udp.UDP):
                    udp = ip.data
                    src_port = udp.sport
                    dst_port = udp.dport
                    transport_header_length = 8
                elif isinstance(ip.data, dpkt.icmp.ICMP) or isinstance(ip.data, dpkt.icmp6.ICMP6):
                    transport_header_length = 8
                
                pkt = PacketRecord(
                    timestamp=float(ts), src_ip=src_ip, dst_ip=dst_ip,
                    protocol=protocol, src_port=src_port, dst_port=dst_port,
                    packet_length=packet_length, ip_header_length=ip_header_length,
                    transport_header_length=transport_header_length,
                    tcp_flags=tcp_flags, tcp_window=tcp_window, ttl=ttl
                )
                
                t0 = time.time()
                
                features, meta = extractor.observe_packet(pkt)
                
                valid = True
                for val in features:
                    if math.isnan(val) or math.isinf(val):
                        valid = False
                        break
                        
                if not valid or len(features) != 40:
                    continue
                    
                if sum(features) == 0:
                    continue
                
                if_score, prob, decision = inference_engine.predict(features)
                
                latency_ms = (time.time() - t0) * 1000.0
                
                stat_tracker["total_inference_windows"] += 1
                if decision == "ATTACK":
                    stat_tracker["windows_classified_ATTACK"] += 1
                else:
                    stat_tracker["windows_classified_BENIGN"] += 1
                    
                stat_tracker["min_if_score"] = min(stat_tracker["min_if_score"], if_score)
                stat_tracker["max_if_score"] = max(stat_tracker["max_if_score"], if_score)
                stat_tracker["min_xgb_prob"] = min(stat_tracker["min_xgb_prob"], prob)
                stat_tracker["max_xgb_prob"] = max(stat_tracker["max_xgb_prob"], prob)
                stat_tracker["latencies_ms"].append(latency_ms)
                
                direction = "fwd" if (meta['src_ip'] == meta['initiator_ip'] and meta['src_port'] == meta['initiator_port']) else "bwd"
                record = {
                    "timestamp": datetime.fromtimestamp(float(ts)).isoformat(),
                    "protocol": int(protocol),
                    "flow_id": meta['flow_id'],
                    "src_ip": meta['src_ip'],
                    "src_port": int(meta['src_port']),
                    "dst_ip": meta['dst_ip'],
                    "dst_port": int(meta['dst_port']),
                    "flow_initiator_ip": meta['initiator_ip'],
                    "flow_initiator_port": int(meta['initiator_port']),
                    "direction": direction,
                    "packet_count": int(meta['packet_count']),
                    "features": dict(zip(FEATURES_SCHEMA, features)),
                    "if_score": if_score,
                    "xgboost_probability": prob,
                    "threshold": inference_engine.threshold,
                    "decision": decision,
                    "latency_ms": latency_ms
                }
                out_jsonl.write(json.dumps(record) + "\\n")
                out_jsonl.flush()
                
                if stat_tracker["total_inference_windows"] % 500 == 1:
                    print(f"\nExperiment: {args.exp_id}")
                    print(f"Traffic: {args.traffic_type}")
                    print(f"Observed packets: {stat_tracker['total_packets_observed']}")
                    print(f"Flow: {src_ip}:{src_port} -> {dst_ip}:{dst_port}")
                    print(f"IF score:\n    {if_score:.4f}")
                    print(f"XGBoost probability:\n    {prob:.4f}")
                    print(f"Threshold:\n    {inference_engine.threshold:.4f}")
                    print(f"Decision:\n    {decision}")
                    print(f"Inference latency:\n    {latency_ms:.1f} ms")
                    
            except dpkt.dpkt.NeedData:
                pass
            except dpkt.dpkt.UnpackError:
                pass
            except Exception as e:
                pass
                
    except KeyboardInterrupt:
        pass
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=2)
        except:
            proc.kill()
            
    stat_tracker["end_time"] = datetime.now().isoformat()
    if stat_tracker["latencies_ms"]:
        stat_tracker["median_latency_ms"] = np.median(stat_tracker["latencies_ms"])
        stat_tracker["max_latency_ms"] = max(stat_tracker["latencies_ms"])
    else:
        stat_tracker["median_latency_ms"] = 0
        stat_tracker["max_latency_ms"] = 0
        
    del stat_tracker["latencies_ms"]
    
    out_jsonl.close()
    
    out_json = os.path.join(args.out_dir, f"{args.exp_id}_report.json")
    with open(out_json, 'w') as f:
        json.dump(stat_tracker, f, indent=2)
        
    print(f"\n==================================================")
    print(f"[+] Experiment {args.exp_id} Complete.")
    print(f"Total packets observed: {stat_tracker['total_packets_observed']}")
    print(f"Total inference windows: {stat_tracker['total_inference_windows']}")
    print(f"Classified ATTACK: {stat_tracker['windows_classified_ATTACK']}")
    print(f"Classified BENIGN: {stat_tracker['windows_classified_BENIGN']}")
    print(f"Median Latency: {stat_tracker['median_latency_ms']:.2f} ms")
    print(f"==================================================\n")
    
if __name__ == "__main__":
    main()
