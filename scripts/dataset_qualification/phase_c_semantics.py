#!/usr/bin/env python3
import os
import json
import pandas as pd
import numpy as np

OUT_DIR = "/home/mahanth-s/sdnproject/docs/dataset_qualification"
INDEX_PATH = os.path.join(OUT_DIR, "dataset_index.json")
SAMPLE_SIZE = 50000
REFERENCE_DATASET = "DS-0001"

TIME_FEATURES = [
    "Flow Duration", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min"
]

CANONICAL_TYPES = {
    "Flow Duration": "float",
    "Total Fwd Packets": "int", "Total Backward Packets": "int",
    "Total Length of Fwd Packets": "float", "Total Length of Bwd Packets": "float",
    "Fwd Packet Length Max": "float", "Fwd Packet Length Min": "float", 
    "Fwd Packet Length Mean": "float", "Fwd Packet Length Std": "float",
    "Bwd Packet Length Max": "float", "Bwd Packet Length Min": "float", 
    "Bwd Packet Length Mean": "float", "Bwd Packet Length Std": "float",
    "Flow Bytes/s": "float", "Flow Packets/s": "float", 
    "Flow IAT Mean": "float", "Flow IAT Std": "float", "Flow IAT Max": "float", "Flow IAT Min": "float",
    "Fwd IAT Total": "float", "Fwd IAT Mean": "float", "Fwd IAT Std": "float", "Fwd IAT Max": "float", "Fwd IAT Min": "float",
    "Bwd IAT Total": "float", "Bwd IAT Mean": "float", "Bwd IAT Std": "float", "Bwd IAT Max": "float", "Bwd IAT Min": "float",
    "Fwd PSH Flags": "int", "Bwd PSH Flags": "int", "Fwd URG Flags": "int", "Bwd URG Flags": "int",
    "Fwd Header Length": "int", "Bwd Header Length": "int", 
    "Fwd Packets/s": "float", "Bwd Packets/s": "float",
    "Min Packet Length": "float", "Max Packet Length": "float", "Packet Length Mean": "float"
}

def analyze_sample(file_path, mapping):
    col_mapping = {}
    for m in mapping:
        if m["Mapping Type"] != "Missing" and m["Mapping Type"] != "Derived":
            col_mapping[m["Dataset Column"]] = m["Feature"]

    try:
        df_sample = pd.read_csv(file_path, nrows=SAMPLE_SIZE, usecols=list(col_mapping.keys()), low_memory=False, encoding='utf-8')
    except Exception as e:
        print(f"Error reading {file_path}: {e}")
        return None, None
        
    stats = {}
    types = {}
    
    for ds_col, canon_col in col_mapping.items():
        if pd.api.types.is_numeric_dtype(df_sample[ds_col]):
            s = df_sample[ds_col].replace([np.inf, -np.inf], np.nan).dropna()
            if len(s) == 0: continue
            
            p5, p25, p50, p75, p95, p99 = np.percentile(s, [5, 25, 50, 75, 95, 99])
            stats[canon_col] = {
                "mean": float(s.mean()),
                "median": float(s.median()),
                "std": float(s.std()) if len(s) > 1 else 0.0,
                "min": float(s.min()),
                "max": float(s.max()),
                "p5": float(p5),
                "p25": float(p25),
                "p50": float(p50),
                "p75": float(p75),
                "p95": float(p95),
                "p99": float(p99)
            }
            
            # Robust integer detection
            is_int = False
            if len(s) > 0:
                is_int = np.allclose(s, np.round(s), equal_nan=True)
            types[canon_col] = "int" if is_int else "float"
        else:
            types[canon_col] = "non-numeric"
            
    return stats, types

def evaluate_dataset(ds_id, ds_name, stats, types, ref_stats, b_compat):
    reqs = []
    semantic_diff = {}
    
    dim = {
        "Semantic": 100.0,
        "Type": 100.0,
        "Unit": 100.0,
        "Range": 100.0,
        "Distribution": 100.0
    }
    
    missing = b_compat["missing_features"]
    if missing:
        dim["Semantic"] = max(0.0, 100.0 - (len(missing) * 5))
        
    for feat, st in stats.items():
        expected = CANONICAL_TYPES.get(feat, "float")
        actual = types.get(feat, "float")
        
        if actual == "non-numeric":
            reqs.append({"feature": feat, "operation": "cast", "type": "float", "reason": "Non-numeric type detected"})
            dim["Type"] = max(0.0, dim["Type"] - 5.0)
        elif expected == "int" and actual != "int":
            reqs.append({"feature": feat, "operation": "cast", "type": "int", "reason": "Expected integer, got float"})
            dim["Type"] = max(0.0, dim["Type"] - 2.0)
            
        # Universal Semantic Range Sanity Checks (Not relative to baseline)
        if feat in TIME_FEATURES or feat.startswith("Total") or "Length" in feat:
            if st["min"] < 0:
                dim["Range"] = max(0.0, dim["Range"] - 10.0) # Cannot have negative time, packets, or bytes
                reqs.append({"feature": feat, "operation": "clean", "rule": "drop_negative", "reason": "Negative values detected in strictly positive feature"})
                
        if ref_stats and feat in ref_stats:
            ref_st = ref_stats[feat]
            
            diff_mean = abs(st["mean"] - ref_st["mean"]) / max(abs(ref_st["mean"]), 1e-5) * 100
            diff_median = abs(st["median"] - ref_st["median"]) / max(abs(ref_st["median"]), 1e-5) * 100
            diff_std = abs(st["std"] - ref_st["std"]) / max(abs(ref_st["std"]), 1e-5) * 100
            diff_p95 = abs(st["p95"] - ref_st["p95"]) / max(abs(ref_st["p95"]), 1e-5) * 100
            
            composite_diff = (diff_mean + diff_median + diff_std + diff_p95) / 4.0
                
            semantic_diff[feat] = {
                "reference_mean": ref_st["mean"],
                "candidate_mean": st["mean"],
                "composite_difference_percent": round(composite_diff, 2)
            }
            
            # Unit Heuristic (Strictly look for factor of ~1000 or ~1,000,000 without arbitrarily penalizing variance)
            if feat in TIME_FEATURES:
                if st["mean"] > 0:
                    ratio = ref_st["mean"] / st["mean"]
                    # If ratio is extremely close to 1000 or 1000000, it is highly likely a unit difference
                    if 800 < ratio < 1200:
                        reqs.append({"feature": feat, "operation": "multiply", "value": 1000, "reason": "Statistical inference: scale suggests milliseconds"})
                    elif 800000 < ratio < 1200000:
                        reqs.append({"feature": feat, "operation": "multiply", "value": 1000000, "reason": "Statistical inference: scale suggests seconds"})
            
            # Distribution sanity check (Penalize only if a feature is dead in candidate but alive in reference)
            if st["std"] == 0 and ref_st["std"] > 0:
                dim["Distribution"] = max(0.0, dim["Distribution"] - 0.5)
                
    # Weighted Confidence
    confidence = (dim["Semantic"] * 0.40) + (dim["Unit"] * 0.25) + (dim["Type"] * 0.20) + (dim["Range"] * 0.10) + (dim["Distribution"] * 0.05)
    
    status = "Qualified"
    if reqs:
        status = "Qualified with preprocessing"
        
    if b_compat.get("compatibility") == "Partially Compatible":
        status = status.replace("Qualified", "Qualified (Partial Schema)")
    
    # Proportional confidence penalty for preprocessing
    if len(reqs) > 0:
        penalty = len(reqs) * 2.5
        confidence = max(0.0, confidence - penalty)
        
    # Rejection should strictly be for structural/semantic failures (e.g. mostly missing features)
    if dim["Semantic"] < 50:
        status = "Rejected"
        
    return status, round(confidence, 1), dim, reqs, semantic_diff

def main():
    print("=== Phase C: Semantic Validation v1.0 ===")
    
    if not os.path.exists(INDEX_PATH):
        print(f"Error: {INDEX_PATH} not found.")
        return
        
    with open(INDEX_PATH, 'r') as f:
        datasets = json.load(f)
        
    candidates = []
    ds_lookup = {}
    for ds in datasets:
        ds_name = ds["dataset_name"]
        ds_dir = os.path.join(OUT_DIR, ds_name)
        compat_path = os.path.join(ds_dir, "runtime_compatibility.json")
        
        if os.path.exists(compat_path):
            with open(compat_path, 'r') as f:
                c_data = json.load(f)
                ds_lookup[ds["dataset_id"]] = (ds, c_data, ds_dir)
                if c_data["compatibility"] in ["Fully Compatible", "Partially Compatible"]:
                    candidates.append(ds["dataset_id"])
                    
    print(f"Found {len(candidates)} candidates for Semantic Validation.")
    
    # 1. Establish Reference Dataset Stats (DS-0001)
    ref_stats = {}
    if REFERENCE_DATASET in candidates:
        ds, b_compat, ds_dir = ds_lookup[REFERENCE_DATASET]
        file_path = os.path.join(ds["provenance"]["source_directory"], ds["provenance"]["original_filename"])
        print(f"Generating reference statistics from {REFERENCE_DATASET}...")
        mapping_path = os.path.join(ds_dir, "mapping.json")
        with open(mapping_path, 'r') as f:
            mapping = json.load(f)
        ref_stats, ref_types = analyze_sample(file_path, mapping)
        with open(os.path.join(ds_dir, "distribution_statistics.json"), 'w') as f:
            json.dump(ref_stats, f, indent=2)
        
        # Save independent reference artifact
        with open(os.path.join(OUT_DIR, "reference_statistics.json"), 'w') as f:
            json.dump(ref_stats, f, indent=2)
    
    # 2. Process all candidates
    for ds_id in candidates:
        ds, b_compat, ds_dir = ds_lookup[ds_id]
        ds_name = ds["dataset_name"]
        file_path = os.path.join(ds["provenance"]["source_directory"], ds["provenance"]["original_filename"])
        
        print(f"Validating {ds_id} ({ds_name})...")
        
        mapping_path = os.path.join(ds_dir, "mapping.json")
        with open(mapping_path, 'r') as f:
            mapping = json.load(f)
            
        stats, types = analyze_sample(file_path, mapping)
        if stats is None:
            continue
            
        with open(os.path.join(ds_dir, "distribution_statistics.json"), 'w') as f:
            json.dump(stats, f, indent=2)
            
        status, confidence, dim, reqs, semantic_diff = evaluate_dataset(ds_id, ds_name, stats, types, ref_stats, b_compat)
        
        if reqs:
            with open(os.path.join(ds_dir, "preprocessing_spec.json"), 'w') as f:
                json.dump({"dataset": ds_id, "required_actions": reqs}, f, indent=2)
                
        with open(os.path.join(ds_dir, "semantic_diff.json"), 'w') as f:
            json.dump(semantic_diff, f, indent=2)
            
        sem_val = {
            "dataset_id": ds_id,
            "status": status,
            "confidence": confidence,
            "dimensions": dim,
            "missing_features": len(b_compat["missing_features"]),
            "preprocessing_actions_required": len(reqs)
        }
        
        with open(os.path.join(ds_dir, "semantic_validation.json"), 'w') as f:
            json.dump(sem_val, f, indent=2)
            
    print("Phase C Semantic Validation complete.")

if __name__ == "__main__":
    main()
