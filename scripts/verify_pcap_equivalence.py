#!/usr/bin/env python3
import os
import subprocess
import pandas as pd
import numpy as np
import argparse
import sys
import re

def parse_args():
    parser = argparse.ArgumentParser(description="Verify SDN Sentinel PCAP Equivalence with CICFlowMeter")
    parser.add_argument("--pcap", required=True, help="Path to PCAP file to test")
    parser.add_argument("--cic-jar", default="/home/mahanth-s/CICFlowMeter-master/target/CICFlowMeterV3-0.0.4-SNAPSHOT.jar")
    parser.add_argument("--jnetpcap-dir", default="/home/mahanth-s/CICFlowMeter-master/jnetpcap/linux/jnetpcap-1.4.r1425")
    parser.add_argument("--runtime-jar", default="/home/mahanth-s/sdnproject/telemetry-service/target/telemetry-service-1.0-SNAPSHOT-jar-with-dependencies.jar")
    parser.add_argument("--out-dir", default="/tmp/equivalence_test")
    return parser.parse_args()

def run_cicflowmeter(pcap_path, cic_jar, jnetpcap_dir, out_dir):
    print(f"[*] Running CICFlowMeter on {pcap_path}...")
    cic_out = os.path.join(out_dir, "cic_out")
    os.makedirs(cic_out, exist_ok=True)
    cmd = [
        "java",
        f"-Djava.library.path={jnetpcap_dir}",
        "-cp", cic_jar,
        "cic.cs.unb.ca.ifm.Cmd",
        pcap_path,
        cic_out
    ]
    subprocess.run(cmd, check=True)
    basename = os.path.basename(pcap_path)
    return os.path.join(cic_out, f"{basename}_Flow.csv")

def run_sdnsentinel(pcap_path, runtime_jar, out_dir):
    print(f"[*] Running SDN Sentinel Runtime on {pcap_path}...")
    runtime_csv = os.path.join(out_dir, "runtime_out.csv")
    if os.path.exists(runtime_csv):
        os.remove(runtime_csv)
    cmd = [
        "java", "-jar", runtime_jar,
        "--pcap", pcap_path,
        "--csv-out", runtime_csv,
        "--dump-features",
        "--shadow-mode",
        "--minimum-syns", "1" # Force qualification for ALL flows
    ]
    subprocess.run(cmd, check=True)
    return runtime_csv

def parse_sdn_flow_id(flow_id):
    # SDN: srcIp:srcPort-dstIp:dstPort-protocol
    # CIC: srcIp-dstIp-srcPort-dstPort-protocol
    # Example: 10.0.0.1:12346-10.0.0.2:80-6
    m = re.match(r"([^:]+):(\d+)-([^:]+):(\d+)-(\d+)", flow_id)
    if not m:
        return flow_id
    src_ip, src_port, dst_ip, dst_port, proto = m.groups()
    return f"{src_ip}-{dst_ip}-{src_port}-{dst_port}-{proto}"

def load_cic_features(csv_path):
    print(f"[*] Loading CICFlowMeter features from {csv_path}...")
    df = pd.read_csv(csv_path)
    # Strip column names
    df.columns = df.columns.str.strip()
    
    # Feature mapping based on FeatureExtractor.java order (40 features)
    feature_cols = [
        "Flow Duration", "Total Fwd Packet", "Total Bwd packets", "Total Length of Fwd Packet", "Total Length of Bwd Packet",
        "Fwd Packet Length Max", "Fwd Packet Length Min", "Fwd Packet Length Mean", "Fwd Packet Length Std",
        "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean", "Bwd Packet Length Std",
        "Flow Bytes/s", "Flow Packets/s", 
        "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
        "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
        "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
        "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags", "Bwd URG Flags",
        "Fwd Header Length", "Bwd Header Length",
        "Fwd Packets/s", "Bwd Packets/s",
        "Packet Length Min", "Packet Length Max", "Packet Length Mean"
    ]
    
    cic_dict = {}
    for idx, row in df.iterrows():
        flow_id = str(row["Flow ID"]).strip()
        features = row[feature_cols].values.astype(float)
        # Handle Inf / NaN
        features = np.nan_to_num(features, nan=0.0, posinf=0.0, neginf=0.0)
        cic_dict[flow_id] = features
    return cic_dict

def load_sdn_features(csv_path):
    print(f"[*] Loading SDN Sentinel features from {csv_path}...")
    sdn_dict = {}
    with open(csv_path, "r") as f:
        for line in f:
            parts = line.strip().split(',')
            if len(parts) == 41: # FlowID + 40 features
                raw_flow_id = parts[0].strip()
                flow_id = parse_sdn_flow_id(raw_flow_id)
                features = np.array(parts[1:], dtype=float)
                features = np.nan_to_num(features, nan=0.0, posinf=0.0, neginf=0.0)
                sdn_dict[flow_id] = features
    return sdn_dict

def main():
    args = parse_args()
    os.makedirs(args.out_dir, exist_ok=True)
    
    cic_csv = run_cicflowmeter(args.pcap, args.cic_jar, args.jnetpcap_dir, args.out_dir)
    sdn_csv = run_sdnsentinel(args.pcap, args.runtime_jar, args.out_dir)
    
    cic_dict = load_cic_features(cic_csv)
    sdn_dict = load_sdn_features(sdn_csv)
    
    print(f"\n[*] Extracted {len(cic_dict)} flows from CICFlowMeter")
    print(f"[*] Extracted {len(sdn_dict)} flows from SDN Sentinel Runtime")
    
    common_flows = set(cic_dict.keys()).intersection(set(sdn_dict.keys()))
    print(f"[*] Found {len(common_flows)} common flows")
    
    if len(common_flows) == 0:
        print("[-] ERROR: No matching flows found.")
        print("CIC flows:", list(cic_dict.keys())[:5])
        print("SDN flows:", list(sdn_dict.keys())[:5])
        sys.exit(1)
        
    all_diffs = []
    
    for flow in common_flows:
        cic_feat = cic_dict[flow]
        sdn_feat = sdn_dict[flow]
        
        diff = np.abs(cic_feat - sdn_feat)
        all_diffs.append(diff)
        
        max_diff = np.max(diff)
        if max_diff > 1e-4:
            print(f"[-] Discrepancy found in flow: {flow}")
            for i in range(40):
                if diff[i] > 1e-4:
                    print(f"    Feature {i}: CIC={cic_feat[i]}, SDN={sdn_feat[i]}, Diff={diff[i]}")
            # Do not exit immediately, collect all
            
    all_diffs = np.array(all_diffs)
    max_error = np.max(all_diffs)
    mean_error = np.mean(all_diffs)
    
    print(f"\n[*] Equivalence Verification Results:")
    print(f"    Max Absolute Error: {max_error:.8f}")
    print(f"    Mean Absolute Error: {mean_error:.8f}")
    
    if max_error < 1e-4:
        print("[+] SUCCESS: Feature extraction perfectly matches CICFlowMeter!")
        sys.exit(0)
    else:
        print("[-] FAILED: Differences detected exceeding epsilon threshold.")
        sys.exit(1)

if __name__ == "__main__":
    main()
