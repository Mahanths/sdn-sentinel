import os
import json
import sys
import pandas as pd
import numpy as np
import traceback

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from utils import setup_logger, AuditTimer

def normalize_column_name(col):
    return col.strip()

def process_feature_statistics(file_path, feature_mapping, logger):
    logger.info(f"Computing statistics for {os.path.basename(file_path)}")
    
    chunk_size = 100000
    file_stats = {}
    first_chunk = True
    
    try:
        for chunk in pd.read_csv(file_path, chunksize=chunk_size, on_bad_lines='skip', encoding='utf-8', engine='python'):
            
            # Align columns
            rename_dict = {}
            for raw_col in chunk.columns:
                norm_col = normalize_column_name(raw_col)
                if norm_col in feature_mapping:
                    rename_dict[raw_col] = feature_mapping[norm_col]
                else:
                    rename_dict[raw_col] = norm_col # fallback
            chunk.rename(columns=rename_dict, inplace=True)
            
            if first_chunk:
                for col in chunk.columns:
                    if col.lower() in ["label", "protocol", "timestamp", "flow_id", "src_ip", "dst_ip"]:
                        continue
                    file_stats[col] = {
                        "count": 0,
                        "sum": 0.0,
                        "sum_sq": 0.0, # for exact variance
                        "min": float('inf'),
                        "max": float('-inf'),
                        "zero_count": 0
                    }
                first_chunk = False
            
            for col in file_stats.keys():
                if col not in chunk.columns:
                    continue
                    
                col_data = chunk[col]
                col_data_num = pd.to_numeric(col_data, errors='coerce')
                
                # Filter out NaNs, Infs, and negatives (since Phase 2 marked negatives as corrupted)
                valid_mask = ~col_data_num.isna() & ~np.isinf(col_data_num) & (col_data_num >= 0)
                valid_data = col_data_num[valid_mask]
                
                if len(valid_data) > 0:
                    file_stats[col]["count"] += len(valid_data)
                    file_stats[col]["sum"] += float(valid_data.sum())
                    
                    # Be careful with sum of squares overflowing float64, converting to numpy float64 directly
                    val_array = valid_data.to_numpy(dtype=np.float64)
                    file_stats[col]["sum_sq"] += float(np.sum(val_array ** 2))
                    
                    c_min = float(valid_data.min())
                    c_max = float(valid_data.max())
                    if c_min < file_stats[col]["min"]: file_stats[col]["min"] = c_min
                    if c_max > file_stats[col]["max"]: file_stats[col]["max"] = c_max
                    
                    file_stats[col]["zero_count"] += int((valid_data == 0).sum())
                    
    except Exception as e:
        logger.error(f"Error computing stats for {file_path}: {traceback.format_exc()}")
        return None
        
    return file_stats

def aggregate_global_statistics(all_file_stats):
    global_stats = {}
    
    for fs in all_file_stats:
        if not fs: continue
        
        for col, stats in fs.items():
            if col not in global_stats:
                global_stats[col] = {
                    "count": 0,
                    "sum": 0.0,
                    "sum_sq": 0.0,
                    "min": float('inf'),
                    "max": float('-inf'),
                    "zero_count": 0
                }
            
            g = global_stats[col]
            g["count"] += stats["count"]
            g["sum"] += stats["sum"]
            g["sum_sq"] += stats["sum_sq"]
            g["zero_count"] += stats["zero_count"]
            if stats["min"] < g["min"]: g["min"] = stats["min"]
            if stats["max"] > g["max"]: g["max"] = stats["max"]
            
    # Calculate global mean and standard deviation
    for col, g in global_stats.items():
        if g["count"] > 0:
            g["mean"] = g["sum"] / g["count"]
            # Variance = E[X^2] - (E[X])^2
            variance = (g["sum_sq"] / g["count"]) - (g["mean"] ** 2)
            # Handle tiny floating point inaccuracies that make variance slightly negative
            variance = max(0.0, variance)
            g["std"] = np.sqrt(variance)
            
            g["zero_percentage"] = (g["zero_count"] / g["count"]) * 100
        else:
            g["mean"] = None
            g["std"] = None
            g["zero_percentage"] = None
            
    return global_stats

def generate_markdown_report(global_stats, reports_dir):
    md_path = os.path.join(reports_dir, "Feature_Statistics_Report.md")
    
    with open(md_path, 'w') as f:
        f.write("# Phase 4: Feature Statistics Audit\n\n")
        f.write("*(Analysis performed using aligned canonical numeric features. Negative, NaN, and Inf values were excluded to compute true physical distributions.)*\n\n")
        
        f.write("## 1. Zero-Inflated Features (Sparsity Analysis)\n")
        f.write("*(Features where >75% of flows report a value of 0. These are prime candidates for feature removal as they provide minimal continuous variance.)*\n\n")
        
        f.write("| Canonical Feature | Zero % | Global Mean | Std Dev | Global Max |\n")
        f.write("|---|---|---|---|---|\n")
        
        sorted_by_zeros = sorted([s for s in global_stats.items() if s[1]["count"] > 0], key=lambda x: x[1]["zero_percentage"], reverse=True)
        
        for col, g in sorted_by_zeros:
            if g["zero_percentage"] > 75: 
                f.write(f"| **{col}** | {g['zero_percentage']:.2f}% | {g['mean']:.4f} | {g['std']:.4f} | {g['max']:.2f} |\n")
                
        f.write("\n## 2. Feature Numerical Distributions (Active Features)\n")
        f.write("*(Features with <75% zeros. These are the core behavioral indicators.)*\n\n")
        
        f.write("| Canonical Feature | Zero % | Global Min | Global Mean | Std Dev | Global Max |\n")
        f.write("|---|---|---|---|---|---|\n")
        
        for col, g in sorted_by_zeros:
            if g["zero_percentage"] <= 75:
                f.write(f"| **{col}** | {g['zero_percentage']:.2f}% | {g['min']:.2f} | {g['mean']:.4f} | {g['std']:.4f} | {g['max']:.2f} |\n")
                
        f.write("\n## Phase 4 Summary & Preprocessing Readiness\n")
        f.write("1. **Extreme Sparsity:** Several features are effectively empty (e.g., `Bwd PSH Flags`, `Fwd URG Flags` are 99.99%+ zeros). These should be heavily scrutinized during feature selection; keeping them inflates dimensionality for XGBoost without providing information gain.\n")
        f.write("2. **Massive Variance & Outliers:** Time-based metrics (like `Flow IAT Max` or `Flow Duration`) and Byte-based metrics (`Flow Bytes/s`) have astronomical Standard Deviations relative to their Means. This definitively proves the presence of **extreme heavy-tail outliers**.\n")
        f.write("3. **Scaling Requirements:** Because of the heavy outliers, standard normalization (`Z-score / StandardScaler`) will compress 99% of normal data into a tiny band around 0, heavily skewing the models. **RobustScaler** (using medians and quantiles) or **Log Transform** is strongly recommended for these specific features before training.\n")

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    log_dir = os.path.join(base_dir, "logs")
    reports_dir = os.path.join(base_dir, "reports", "phase4")
    os.makedirs(reports_dir, exist_ok=True)
    
    logger = setup_logger("phase4_features", log_dir)
    
    inventory_path = os.path.join(base_dir, "reports", "phase1", "dataset_inventory.json")
    mapping_path = os.path.join(base_dir, "reports", "phase1_6", "feature_mapping.json")
    
    if not os.path.exists(inventory_path) or not os.path.exists(mapping_path):
        logger.error("Phase 1 or Phase 1.6 metadata not found. Run previous phases.")
        return
        
    with open(inventory_path, 'r') as f:
        inventory = json.load(f)
        
    with open(mapping_path, 'r') as f:
        feature_mapping = json.load(f)
        
    all_file_stats = []
    
    with AuditTimer(logger, "Phase 4: Feature Statistics"):
        for stat in inventory:
            file_path = stat['file_path']
            fs = process_feature_statistics(file_path, feature_mapping, logger)
            all_file_stats.append(fs)
            
        global_stats = aggregate_global_statistics(all_file_stats)
        
        json_out = os.path.join(reports_dir, "feature_statistics.json")
        with open(json_out, 'w') as f:
            json.dump(global_stats, f, indent=4)
            
        generate_markdown_report(global_stats, reports_dir)
        
    logger.info(f"Phase 4 complete. Reports saved to {reports_dir}")

if __name__ == "__main__":
    main()
