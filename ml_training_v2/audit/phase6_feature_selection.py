import os
import json
import sys
import pandas as pd
import numpy as np

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from utils import setup_logger, AuditTimer

def determine_scaling(feature, zero_pct, f_min, f_max):
    # Binary flags
    if f_min == 0 and f_max == 1:
        return "None"
    
    name = feature.lower()
    
    # Ports
    if "port" in name:
        return "None"
        
    # Heavy-tail positive (Bytes/s, Pkts/s, Total duration, large sizes)
    if "byts_s" in name or "bytes/s" in name or "pkts_s" in name or "packets/s" in name or "iat" in name or "duration" in name or f_max > 100000:
        return "log1p + RobustScaler"
        
    # Heavy-tail continuous (e.g., standard deviations that can be large, variance)
    if "std" in name or "var" in name or f_max > 10000:
        return "RobustScaler"
        
    # Approximately symmetric or small scale
    return "StandardScaler"

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    log_dir = os.path.join(base_dir, "logs")
    reports_dir = os.path.join(base_dir, "reports", "phase6")
    os.makedirs(reports_dir, exist_ok=True)
    
    logger = setup_logger("phase6_feature_selection", log_dir)
    
    stats_path = os.path.join(base_dir, "reports", "phase4", "feature_statistics.json")
    rels_path = os.path.join(base_dir, "reports", "phase5", "relationships.json")
    
    if not os.path.exists(stats_path) or not os.path.exists(rels_path):
        logger.error("Phase 4 or Phase 5 metadata not found. Run previous phases.")
        return
        
    with open(stats_path, 'r') as f:
        stats = json.load(f)
        
    with open(rels_path, 'r') as f:
        rels = json.load(f)
        
    mi = rels.get("mutual_information", {})
    vif = rels.get("vif", {})
    corr_pairs = rels.get("high_corr_pairs", [])
    
    # Initialize the evaluation matrix
    matrix = []
    
    # Stage A: Evidence-based evaluation
    # Determine correlated drops
    dropped_by_corr = set()
    for pair in corr_pairs:
        if abs(pair["Correlation"]) > 0.98:
            f1 = pair["Feature 1"]
            f2 = pair["Feature 2"]
            
            # Already dropped one of them in a previous pair?
            if f1 in dropped_by_corr or f2 in dropped_by_corr:
                continue
                
            mi1 = mi.get(f1, 0)
            mi2 = mi.get(f2, 0)
            
            # Tie breaker logic
            if mi1 < mi2:
                dropped_by_corr.add(f1)
            elif mi2 < mi1:
                dropped_by_corr.add(f2)
            else:
                # If MI is tied, use VIF as secondary (lower VIF is better)
                vif1 = vif.get(f1, float('inf'))
                if vif1 == "Infinity": vif1 = float('inf')
                vif2 = vif.get(f2, float('inf'))
                if vif2 == "Infinity": vif2 = float('inf')
                
                if vif1 > vif2:
                    dropped_by_corr.add(f1)
                elif vif2 > vif1:
                    dropped_by_corr.add(f2)
                else:
                    # Final tie-breaker: Retain canonical feature name (drop the one that is alphabetically later)
                    if f1 > f2:
                        dropped_by_corr.add(f1)
                    else:
                        dropped_by_corr.add(f2)
                    
    # Build initial matrix
    for feature, f_stats in stats.items():
        if f_stats["count"] == 0: continue
        
        zero_pct = f_stats.get("zero_percentage", 0)
        is_constant = (f_stats.get("min") == f_stats.get("max"))
        f_mi = mi.get(feature, 0)
        f_vif = vif.get(feature, "N/A")
        
        # Max Correlation computation
        max_corr = 0
        for pair in corr_pairs:
            if pair["Feature 1"] == feature or pair["Feature 2"] == feature:
                if abs(pair["Correlation"]) > max_corr:
                    max_corr = abs(pair["Correlation"])
                    
        candidate_action = "Keep"
        
        if is_constant:
            candidate_action = "Drop (Constant)"
        elif zero_pct >= 99.0:
            candidate_action = "Drop (Near Constant)"
        elif feature in dropped_by_corr:
            candidate_action = "Drop (Redundant Correlation)"
            
        scaling = determine_scaling(feature, zero_pct, f_stats["min"], f_stats["max"])
        
        matrix.append({
            "Feature": feature,
            "Constant": is_constant,
            "Zero %": zero_pct,
            "Mutual Information": f_mi,
            "Max Correlation": max_corr,
            "VIF": f_vif,
            "Candidate Action": candidate_action,
            "Scaling": scaling
        })
        
    # Stage B: Runtime Feature Selection (Target = 40)
    # Filter to only "Keep" features
    keep_features = [m for m in matrix if m["Candidate Action"] == "Keep"]
    
    # Sort by Mutual Information descending
    keep_features = sorted(keep_features, key=lambda x: x["Mutual Information"], reverse=True)
    
    # Select top 40
    selected_names = set(m["Feature"] for m in keep_features[:40])
    reserve_names = set(m["Feature"] for m in keep_features[40:])
    
    # Assign Runtime Status
    for m in matrix:
        if m["Candidate Action"].startswith("Drop"):
            m["Runtime Status"] = "Dropped"
        elif m["Feature"] in selected_names:
            m["Runtime Status"] = "Selected"
        elif m["Feature"] in reserve_names:
            m["Runtime Status"] = "Reserve"
            
    # Export to JSON
    json_path = os.path.join(reports_dir, "feature_evaluation.json")
    with open(json_path, 'w') as f:
        json.dump(matrix, f, indent=4)
        
    # Export exactly the 40 features to feature_list_v3.json for next stages
    selected_list = list(selected_names)
    list_path = os.path.join(reports_dir, "feature_list_v3.json")
    with open(list_path, 'w') as f:
        json.dump({"features": selected_list}, f, indent=4)
        
    # Generate Markdown Report
    md_path = os.path.join(reports_dir, "Feature_Evaluation_Matrix.md")
    with open(md_path, 'w') as f:
        f.write("# Phase 6: Feature Reduction & Preprocessing Design\n\n")
        
        f.write("## 1. Feature Evaluation Matrix\n")
        f.write("*(Consolidates structural, numerical, and dependency analyses to finalize the model input space.)*\n\n")
        
        f.write("| Feature | Status | Action | Zero % | MI | Max Corr | VIF | Scaling |\n")
        f.write("|---|---|---|---|---|---|---|---|\n")
        
        # Sort matrix: Selected -> Reserve -> Dropped, then by MI descending
        def sort_key(m):
            status_order = {"Selected": 0, "Reserve": 1, "Dropped": 2}
            return (status_order[m["Runtime Status"]], -m["Mutual Information"])
            
        sorted_matrix = sorted(matrix, key=sort_key)
        
        for m in sorted_matrix:
            zero_str = f"{m['Zero %']:.2f}%" if m['Zero %'] is not None else "N/A"
            mi_str = f"{m['Mutual Information']:.4f}"
            corr_str = f"{m['Max Correlation']:.4f}"
            vif_val = m['VIF']
            if isinstance(vif_val, float): vif_val = f"{vif_val:.2f}"
            
            f.write(f"| **{m['Feature']}** | {m['Runtime Status']} | {m['Candidate Action']} | {zero_str} | {mi_str} | {corr_str} | {vif_val} | {m['Scaling']} |\n")
            
        f.write("\n## 2. Selection Summary\n")
        f.write(f"- **Total Canonical Features Assessed:** {len(matrix)}\n")
        f.write(f"- **Selected for Runtime (Target 40):** {len(selected_names)}\n")
        f.write(f"- **Reserve (Informative but outside Top 40):** {len(reserve_names)}\n")
        f.write(f"- **Dropped (Math/Redundancy):** {len(matrix) - len(selected_names) - len(reserve_names)}\n")
        
        f.write("\n## 3. Preprocessing Roadmap\n")
        f.write("Based on this evidence matrix, the dataset is ready for the ML training pipeline. The pipeline should execute the following:\n")
        f.write("1. Retain only the 40 features marked as `Selected`.\n")
        f.write("2. Apply the specific `Scaling` transform recommended above to each feature to handle heavy-tailed outliers dynamically.\n")
        f.write("3. Utilize the label distribution from Phase 3 to configure XGBoost class weighting (or SMOTE).\n")
        f.write(f"\n*The finalized 40-feature list has been exported to `{list_path}`.*\n")
        
    logger.info(f"Phase 6 complete. Reports saved to {reports_dir}")

if __name__ == "__main__":
    main()
