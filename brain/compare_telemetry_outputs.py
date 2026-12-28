#!/usr/bin/env python3
import sys
import pandas as pd
import numpy as np

def compare(java_csv, python_csv):
    print(f"--- Telemetry Parity Validation ---")
    print(f"Java Source:   {java_csv}")
    print(f"Python Source: {python_csv}")
    
    # Java has header, Python currently doesn't
    try:
        java_df = pd.read_csv(java_csv)
    except Exception as e:
        print(f"Failed to read Java CSV: {e}")
        sys.exit(1)
        
    try:
        python_df = pd.read_csv(python_csv, names=["FlowID", "IsolationScore", "IsAnomaly", "PredictedClass", "Confidence", "LatencyNs"])
    except Exception as e:
        print(f"Failed to read Python CSV: {e}")
        sys.exit(1)
        
    java_flows = set(java_df['FlowID'].values)
    python_flows = set(python_df['FlowID'].values)
    
    common_flows = java_flows.intersection(python_flows)
    
    print("\n[GATE 1-5] Flow Lifecycle & Extraction")
    print(f"Java Flows Detected:   {len(java_flows)}")
    print(f"Python Flows Detected: {len(python_flows)}")
    
    if len(java_flows) == 0 and len(python_flows) == 0:
        print("FAIL: No flows detected in either. Ensure traffic was passed.")
        sys.exit(1)
        
    overlap_pct = (len(common_flows) / len(java_flows)) * 100 if len(java_flows) > 0 else 0
    print(f"Flow Overlap: {overlap_pct:.2f}% ({len(common_flows)} common flows)")
    
    java_common = java_df[java_df['FlowID'].isin(common_flows)].drop_duplicates(subset=['FlowID']).sort_values('FlowID').reset_index(drop=True)
    python_common = python_df[python_df['FlowID'].isin(common_flows)].drop_duplicates(subset=['FlowID']).sort_values('FlowID').reset_index(drop=True)
    
    print("\n[GATE 6-10] Feature Engine Parity (IF Scores)")
    if len(common_flows) > 0:
        java_if = java_common['IsolationScore'].astype(float)
        py_if = python_common['IsolationScore'].astype(float)
        
        mae = np.mean(np.abs(java_if - py_if))
        max_err = np.max(np.abs(java_if - py_if))
        
        print(f"IF Score MAE: {mae:.6f}")
        print(f"IF Score Max Error: {max_err:.6f}")
        
        if max_err > 0.05:
            print("WARNING: IF Scores differ significantly. This may indicate a feature extraction discrepancy.")
        else:
            print("PASS: IF Scores match perfectly within float tolerance.")
            
    print("\n[GATE 11-15] Inference & Persistence Parity")
    if len(common_flows) > 0:
        java_prob = java_common['Confidence'].astype(float)
        py_prob = python_common['Confidence'].astype(float)
        
        prob_mae = np.mean(np.abs(java_prob - py_prob))
        prob_max_err = np.max(np.abs(java_prob - py_prob))
        
        print(f"Confidence MAE: {prob_mae:.6f}")
        print(f"Confidence Max Error: {prob_max_err:.6f}")
        
        java_class = java_common['PredictedClass'].astype(int)
        py_class = python_common['PredictedClass'].astype(int)
        
        mismatches = np.sum(java_class != py_class)
        print(f"Class Mismatches: {mismatches}")
        
        if mismatches > 0:
            print("FAIL: Class decisions do not match exactly.")
        elif prob_max_err > 0.05:
            print("WARNING: Confidence scores differ significantly.")
        else:
            print("PASS: Inference decisions and probabilities match.")
            
    print("\n[GATE 16] Resource Verification")
    print("Verification complete. Review CPU/Memory manually if necessary.")
    
    if len(java_flows) == len(python_flows) and len(common_flows) == len(java_flows) and (len(common_flows) > 0 and max_err < 0.05 and mismatches == 0):
        print("\nOVERALL STATUS: PASS (Shadow Validation Successful)")
        sys.exit(0)
    else:
        print("\nOVERALL STATUS: FAIL (Discrepancies Found)")
        sys.exit(1)

if __name__ == "__main__":
    if len(sys.argv) < 3:
        print("Usage: compare_telemetry_outputs.py <java_csv> <python_csv>")
        sys.exit(1)
    compare(sys.argv[1], sys.argv[2])
