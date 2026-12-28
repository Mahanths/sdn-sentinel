import os
import json

def main():
    base_dir = "/home/mahanth-s/sdnproject"
    
    # 1. Java Runtime Features (40 basic features)
    java_names = [
        "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts",
        "TotLen Bwd Pkts", "Fwd Pkt Len Max", "Fwd Pkt Len Min", "Fwd Pkt Len Mean",
        "Fwd Pkt Len Std", "Bwd Pkt Len Max", "Bwd Pkt Len Min", "Bwd Pkt Len Mean",
        "Bwd Pkt Len Std", "Flow Byts/s", "Flow Pkts/s", "Flow IAT Mean",
        "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Tot",
        "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
        "Bwd IAT Tot", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max",
        "Bwd IAT Min", "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags",
        "Bwd URG Flags", "Fwd Header Len", "Bwd Header Len", "Fwd Pkts/s",
        "Bwd Pkts/s", "Pkt Len Min", "Pkt Len Max", "Pkt Len Mean"
    ]
    
    # 2. Feature Mapping
    mapping_path = os.path.join(base_dir, "ml_training_v2/reports/phase1_6/feature_mapping.json")
    with open(mapping_path, 'r') as f:
        feature_mapping = json.load(f)
        
    # Map java names to normalized names
    runtime_features = [feature_mapping.get(name, name) for name in java_names]
    
    # 3. Training Features
    prep_meta_path = os.path.join(base_dir, "ml_training_v2/preprocessor/preprocessing_metadata.json")
    with open(prep_meta_path, 'r') as f:
        prep_meta = json.load(f)
    training_features = prep_meta["feature_order"]
    
    # 4. XGBoost Top Features
    train_meta_path = os.path.join(base_dir, "ml_training_v2/models/training_metadata.json")
    with open(train_meta_path, 'r') as f:
        train_meta = json.load(f)
    top_10 = [item[0] for item in train_meta["feature_importance_top10"]]
    
    print("# Phase 5.5: Runtime Feature Coverage Audit\n")
    print("| Feature | Used During Training | Produced at Runtime | Imputed? | In Top 10? |")
    print("|---------|----------------------|---------------------|----------|------------|")
    
    imputed_count = 0
    total_training = len(training_features)
    
    for feat in training_features:
        used_train = "Yes"
        produced_rt = "Yes" if feat in runtime_features else "No"
        imputed = "Yes" if feat not in runtime_features else "No"
        in_top_10 = "Yes" if feat in top_10 else "No"
        
        if imputed == "Yes":
            imputed_count += 1
            
        print(f"| {feat:<25} | {used_train:<20} | {produced_rt:<19} | {imputed:<8} | {in_top_10:<10} |")
        
    print("\n## Summary Metrics")
    print(f"- **Training Features**: {total_training}")
    print(f"- **Runtime Features Supplied**: {len(java_names)}")
    print(f"- **Imputed Features**: {imputed_count}")
    
    coverage = ((total_training - imputed_count) / total_training) * 100
    print(f"- **Coverage Percentage**: {coverage:.1f}%")
    
    print("\n## Impact Analysis")
    imputed_top_10 = [f for f in training_features if f not in runtime_features and f in top_10]
    if imputed_top_10:
        print(f"**CRITICAL DEFECT**: The following highly important features are systematically missing at runtime and imputed with benign medians:")
        for f in imputed_top_10:
            print(f"- {f}")
    else:
        print("**SAFE**: No top-10 features are missing at runtime.")

if __name__ == "__main__":
    main()
