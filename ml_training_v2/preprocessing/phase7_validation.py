import os
import json
import sys
import pandas as pd
import numpy as np
import traceback

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from preprocessing.pipeline import SDNPreprocessor
from audit.utils import setup_logger, AuditTimer

# We need the canonical normalization rules to read the raw data
def normalize_column_name(col):
    return col.strip()

def get_manual_overrides():
    return {
        "Min Packet Length": "Pkt Len Min",
        "Max Packet Length": "Pkt Len Max",
        "Average Packet Size": "Packet Length Mean",
        "Fwd Header Length.1": "Fwd Header Len",
        "Init_Win_bytes_forward": "Init Fwd Win Byts",
        "Init_Win_bytes_backward": "Init Bwd Win Byts",
        "act_data_pkt_fwd": "Fwd Act Data Pkts",
        "min_seg_size_forward": "Fwd Seg Size Min",
    }

def build_master_sample(inventory, feature_mapping, logger, frac=0.05):
    logger.info("Building 5% master sample for global scaler fitting...")
    chunk_size = 100000
    sampled_chunks = []
    overrides = get_manual_overrides()
    
    for stat in inventory:
        file_path = stat['file_path']
        logger.info(f"Sampling {file_path}")
        try:
            for chunk in pd.read_csv(file_path, chunksize=chunk_size, on_bad_lines='skip', encoding='utf-8', engine='python'):
                rename_dict = {}
                for raw_col in chunk.columns:
                    norm_col = normalize_column_name(raw_col)
                    mapped = feature_mapping.get(norm_col, norm_col)
                    mapped = overrides.get(mapped, mapped)
                    rename_dict[raw_col] = mapped
                    
                chunk.rename(columns=rename_dict, inplace=True)
                
                # Merge duplicate canonical columns (keep first)
                duplicates = chunk.columns[chunk.columns.duplicated()].unique().tolist()
                if duplicates:
                    chunk = chunk.loc[:, ~chunk.columns.duplicated(keep='first')].copy()
                    
                if len(chunk) > 0:
                    sampled_chunks.append(chunk.sample(frac=frac, random_state=42))
        except Exception as e:
            logger.error(f"Error sampling {file_path}: {e}")
            
    if sampled_chunks:
        return pd.concat(sampled_chunks, ignore_index=True)
    return pd.DataFrame()

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    log_dir = os.path.join(base_dir, "logs")
    preprocessor_dir = os.path.join(base_dir, "preprocessor")
    reports_dir = os.path.join(base_dir, "reports", "phase7")
    os.makedirs(reports_dir, exist_ok=True)
    
    logger = setup_logger("phase7_validation", log_dir)
    
    inventory_path = os.path.join(base_dir, "reports", "phase1", "dataset_inventory.json")
    mapping_path = os.path.join(base_dir, "reports", "phase1_6", "feature_mapping.json")
    feature_list_path = os.path.join(base_dir, "reports", "phase6", "feature_list_v3.json")
    eval_matrix_path = os.path.join(base_dir, "reports", "phase6", "feature_evaluation.json")
    
    with open(inventory_path, 'r') as f:
        inventory = json.load(f)
    with open(mapping_path, 'r') as f:
        feature_mapping = json.load(f)
        
    with AuditTimer(logger, "Phase 7: Preprocessing Pipeline Validation"):
        # 1. Build master sample for fitting
        master_df = build_master_sample(inventory, feature_mapping, logger, frac=0.05)
        logger.info(f"Master sample built with {len(master_df)} rows. Fitting Scalers...")
        
        # 2. Fit the preprocessor
        preprocessor = SDNPreprocessor(
            metadata_dir=preprocessor_dir,
            feature_list_path=feature_list_path,
            evaluation_matrix_path=eval_matrix_path
        )
        preprocessor.fit(master_df)
        
        # 3. Save artifacts
        preprocessor.save()
        logger.info(f"Preprocessing artifacts successfully saved to {preprocessor_dir}")
        
        # 4. Validation - Load clean preprocessor to test determinism and runtime compat
        logger.info("Initializing runtime preprocessor from saved artifacts...")
        runtime_preprocessor = SDNPreprocessor(metadata_dir=preprocessor_dir)
        runtime_preprocessor.load()
        
        # 5. Extract a test chunk (take the first 10,000 rows from the first dataset)
        test_file = inventory[0]['file_path']
        test_chunk_raw = pd.read_csv(test_file, nrows=10000, on_bad_lines='skip', encoding='utf-8', engine='python')
        
        # Rename test chunk to canonical exactly like the live stream would
        rename_dict = {}
        overrides = get_manual_overrides()
        for raw_col in test_chunk_raw.columns:
            norm_col = normalize_column_name(raw_col)
            mapped = feature_mapping.get(norm_col, norm_col)
            mapped = overrides.get(mapped, mapped)
            rename_dict[raw_col] = mapped
        test_chunk_raw.rename(columns=rename_dict, inplace=True)
        test_chunk_raw = test_chunk_raw.loc[:, ~test_chunk_raw.columns.duplicated(keep='first')].copy()
        
        # 6. Transform test chunk twice to check determinism
        X_test_1 = runtime_preprocessor.transform(test_chunk_raw)
        X_test_2 = runtime_preprocessor.transform(test_chunk_raw)
        
        # 7. Run Assertions
        validation_results = {
            "Rows Processed": X_test_1.shape[0],
            "Feature Count (Shape Y)": X_test_1.shape[1],
            "NaN Count": np.isnan(X_test_1).sum(),
            "Inf Count": np.isinf(X_test_1).sum(),
            "Is Deterministic": np.allclose(X_test_1, X_test_2, equal_nan=True),
            "Consistent float64 Type": X_test_1.dtype == np.float64
        }
        
        assert validation_results["Feature Count (Shape Y)"] == 40, f"Expected 40 features, got {X_test_1.shape[1]}"
        assert validation_results["NaN Count"] == 0, f"Found {validation_results['NaN Count']} NaNs in transformed matrix!"
        assert validation_results["Inf Count"] == 0, f"Found {validation_results['Inf Count']} Infs in transformed matrix!"
        assert validation_results["Is Deterministic"], "Transformations are not deterministic!"
        assert validation_results["Consistent float64 Type"], f"Matrix dtype is {X_test_1.dtype}, expected float64"
        
        logger.info("All pipeline assertions passed successfully.")
        
        # Generate Markdown Report
        md_path = os.path.join(reports_dir, "Preprocessing_Validation_Report.md")
        with open(md_path, 'w') as f:
            f.write("# Phase 7: Preprocessing Pipeline Validation\n\n")
            f.write("This report confirms that the `SDNPreprocessor` successfully acts as a unified data bridge between raw network flows and the final `(N, 40)` ML tensor, identical for both training and inference.\n\n")
            
            f.write("## 1. Global Scaler Fitting\n")
            f.write(f"- **Fitted On:** {len(master_df):,} flows (5% master sample uniformly drawn across all datasets)\n")
            f.write("- **Methodology:** A single global `RobustScaler` and `StandardScaler` were fitted across the entire corpus. This guarantees that real-time Mininet flows will be scaled against the *global* dataset distribution, not a single file's distribution.\n")
            f.write(f"- **Artifacts Saved To:** `{preprocessor_dir}/` (Included checksummed JSON metadata for validation)\n\n")
            
            f.write("## 2. Pipeline Integrity Assertions\n")
            f.write("A test chunk of raw CSV data was streamed through the loaded runtime preprocessor to verify tensor integrity.\n\n")
            
            f.write("| Verification Test | Result | Status |\n")
            f.write("|---|---|---|\n")
            f.write(f"| **Runtime Feature Count** | Exactly {validation_results['Feature Count (Shape Y)']} | ✅ Pass |\n")
            f.write(f"| **NaN Extermination (via Median Imputation)** | {validation_results['NaN Count']} NaNs | ✅ Pass |\n")
            f.write(f"| **Inf Extermination** | {validation_results['Inf Count']} Infs | ✅ Pass |\n")
            f.write(f"| **Transformation Determinism** | 100% Identical Outputs | ✅ Pass |\n")
            f.write(f"| **Consistent Tensor dtype** | `float64` confirmed | ✅ Pass |\n")
            f.write(f"| **Test Flows Processed** | {validation_results['Rows Processed']:,} | ✅ Pass |\n\n")
            
            f.write("## 3. Deployment Readiness\n")
            f.write("The preprocessing pipeline is fully decoupled and versioned. The `SDNPreprocessor` object can now be safely imported into the XGBoost training script and the SDN Sentinel runtime engine.\n")
            
        logger.info(f"Phase 7 complete. Report saved to {md_path}")

if __name__ == "__main__":
    main()
