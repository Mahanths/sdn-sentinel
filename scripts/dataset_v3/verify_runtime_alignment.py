#!/usr/bin/env python3
import os
import pandas as pd
import datetime

BENIGN_DATASET = "/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Benign_v3.parquet"
ATTACK_DATASET = "/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Attack_v3.parquet"
OUTPUT_REPORT = "/home/mahanth-s/sdnproject/data/reports/Runtime_Alignment_Report.md"

# The EXACT 40 features derived from FeatureExtractorImpl.java
RUNTIME_FEATURE_ORDER = [
    "Flow Duration",      # 0
    "Tot Fwd Pkts",       # 1
    "Tot Bwd Pkts",       # 2
    "TotLen Fwd Pkts",    # 3
    "TotLen Bwd Pkts",    # 4
    "Fwd Pkt Len Max",    # 5
    "Fwd Pkt Len Min",    # 6
    "Fwd Pkt Len Mean",   # 7
    "Fwd Pkt Len Std",    # 8
    "Bwd Pkt Len Max",    # 9
    "Bwd Pkt Len Min",    # 10
    "Bwd Pkt Len Mean",   # 11
    "Bwd Pkt Len Std",    # 12
    "Flow Byts/s",        # 13
    "Flow Pkts/s",        # 14
    "Flow IAT Mean",      # 15
    "Flow IAT Std",       # 16
    "Flow IAT Max",       # 17
    "Flow IAT Min",       # 18
    "Fwd IAT Tot",        # 19
    "Fwd IAT Mean",       # 20
    "Fwd IAT Std",        # 21
    "Fwd IAT Max",        # 22
    "Fwd IAT Min",        # 23
    "Bwd IAT Tot",        # 24
    "Bwd IAT Mean",       # 25
    "Bwd IAT Std",        # 26
    "Bwd IAT Max",        # 27
    "Bwd IAT Min",        # 28
    "Fwd PSH Flags",      # 29
    "Bwd PSH Flags",      # 30
    "Fwd URG Flags",      # 31
    "Bwd URG Flags",      # 32
    "Fwd Header Len",     # 33
    "Bwd Header Len",     # 34
    "Fwd Pkts/s",         # 35
    "Bwd Pkts/s",         # 36
    "Pkt Len Min",        # 37 (mapped to Flow Pkt Len Min in ONOS)
    "Pkt Len Max",        # 38 (mapped to Flow Pkt Len Max in ONOS)
    "Pkt Len Mean"        # 39 (mapped to Flow Pkt Len Mean in ONOS)
]

def verify_and_align(filepath):
    print(f"Verifying {os.path.basename(filepath)}...")
    if not os.path.exists(filepath):
        return None, f"File not found: {filepath}"
        
    df = pd.read_parquet(filepath)
    
    # Check if we have the label column
    has_label = 'Label' in df.columns
    current_features = [c for c in df.columns if c != 'Label']
    
    missing = [f for f in RUNTIME_FEATURE_ORDER if f not in current_features]
    extra = [f for f in current_features if f not in RUNTIME_FEATURE_ORDER]
    
    if missing:
        return False, f"Missing features: {missing}"
        
    if extra:
        print(f"  Warning: Found extra features: {extra}. These will be dropped.")
        
    # Enforce strict ordering
    ordered_cols = RUNTIME_FEATURE_ORDER.copy()
    if has_label:
        ordered_cols.append('Label')
        
    df = df[ordered_cols]
    
    # Save the strictly ordered dataframe back to disk
    df.to_parquet(filepath, index=False)
    
    return True, f"Successfully aligned {len(RUNTIME_FEATURE_ORDER)} features."

def main():
    print("Starting Phase H: Runtime Alignment Verification")
    
    report = [
        "# Phase H: Runtime Alignment Report",
        f"\nGenerated at: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n",
        "## Benign Dataset (`Hybrid_Benign_v3.parquet`)"
    ]
    
    status, msg = verify_and_align(BENIGN_DATASET)
    if status:
        report.append(f"> [!TIP]\n> **PASS:** {msg}")
    else:
        report.append(f"> [!WARNING]\n> **FAIL:** {msg}")
        
    report.append("\n## Attack Dataset (`Hybrid_Attack_v3.parquet`)")
    status, msg = verify_and_align(ATTACK_DATASET)
    if status:
        report.append(f"> [!TIP]\n> **PASS:** {msg}")
    else:
        report.append(f"> [!WARNING]\n> **FAIL:** {msg}")
        
    report.append("\n## Strict Runtime Feature Vector (40 Features)")
    report.append("The datasets have been reordered and locked to match this exact schema derived from `FeatureExtractorImpl.java`:")
    report.append("\n```text")
    for i, f in enumerate(RUNTIME_FEATURE_ORDER):
        report.append(f"[{i:02d}] {f}")
    report.append("```\n")

    with open(OUTPUT_REPORT, "w") as f:
        f.write("\n".join(report))
        
    print(f"Phase H complete. Report saved to {OUTPUT_REPORT}")

if __name__ == "__main__":
    main()
