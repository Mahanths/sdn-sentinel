#!/usr/bin/env python3
import os
import json

OUT_DIR = "/home/mahanth-s/sdnproject/docs/dataset_qualification"
INDEX_PATH = os.path.join(OUT_DIR, "dataset_index.json")
REPORT_PATH = os.path.join(OUT_DIR, "phase_b_report.md")

def main():
    print("=== Generating Phase B Summary Report ===")
    
    if not os.path.exists(INDEX_PATH):
        print(f"Error: {INDEX_PATH} not found.")
        return
        
    with open(INDEX_PATH, 'r') as f:
        datasets = json.load(f)
        
    compat_data = []
    
    for ds in datasets:
        ds_name = ds["dataset_name"]
        compat_path = os.path.join(OUT_DIR, ds_name, "runtime_compatibility.json")
        
        if os.path.exists(compat_path):
            with open(compat_path, 'r') as f:
                c_data = json.load(f)
                c_data["dataset_name"] = ds_name
                compat_data.append(c_data)
                
    if not compat_data:
        print("No runtime_compatibility.json files found. Run phase_b_mapping.py first.")
        return
        
    fully = [d for d in compat_data if d["compatibility"] == "Fully Compatible"]
    partially = [d for d in compat_data if d["compatibility"] == "Partially Compatible"]
    incompatible = [d for d in compat_data if d["compatibility"] == "Incompatible"]
    
    with open(REPORT_PATH, 'w') as f:
        f.write("# Phase B Execution Report (Feature Mapping and Semantic Validation)\n\n")
        f.write("> **Dataset Qualification Framework – Phase B**\n\n")
        
        f.write("## 1. Compatibility Summary\n")
        f.write(f"- **Fully Compatible**: {len(fully)} datasets (Eligible for qualification)\n")
        f.write(f"- **Partially Compatible**: {len(partially)} datasets (Retained for future feature engineering)\n")
        f.write(f"- **Incompatible**: {len(incompatible)} datasets (Excluded from training pool)\n\n")
        
        f.write("## 2. Dataset Mapping Details\n")
        f.write("| Dataset ID | Name | Mapped / 40 | Exact | Synonym | Derived | Missing | Compatibility |\n")
        f.write("|---|---|---|---|---|---|---|---|\n")
        
        for c in compat_data:
            missing_count = len(c["missing_features"])
            f.write(f"| {c['dataset_id']} | {c['dataset_name']} | {c['mapped_features']} | {c['exact_matches']} | {c['synonym_matches']} | {c['derived_features']} | {missing_count} | {c['compatibility']} |\n")
            
        f.write("\n## 3. Top Missing Features Across Datasets\n")
        missing_freq = {}
        for c in compat_data:
            for mf in c["missing_features"]:
                missing_freq[mf] = missing_freq.get(mf, 0) + 1
                
        if missing_freq:
            sorted_missing = sorted(missing_freq.items(), key=lambda x: x[1], reverse=True)
            f.write("| Feature | Missing Count |\n")
            f.write("|---|---|\n")
            for mf, count in sorted_missing[:10]:
                f.write(f"| {mf} | {count} |\n")
        else:
            f.write("No features were missing!\n")
            
    print(f"Generated {REPORT_PATH}")

if __name__ == "__main__":
    main()
