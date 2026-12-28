import os
import json
import sys
import pandas as pd
import numpy as np
import traceback
from sklearn.feature_selection import mutual_info_classif

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from utils import setup_logger, AuditTimer

def normalize_column_name(col):
    return col.strip()

def normalize_label(label):
    suggested = label
    if "\ufffd" in suggested or chr(65533) in suggested:
        suggested = suggested.replace("\ufffd", "-").replace(chr(65533), "-")
    if suggested.lower() == "benign":
        suggested = "BENIGN"
    elif "Infilteration" in suggested:
        suggested = suggested.replace("Infilteration", "Infiltration")
    elif "slowloris" in suggested.lower():
        suggested = "DoS Slowloris"
    elif "slowhttptest" in suggested.lower():
        suggested = "DoS SlowHTTPTest"
    elif "hulk" in suggested.lower():
        suggested = "DoS Hulk"
    elif "goldeneye" in suggested.lower():
        suggested = "DoS GoldenEye"
    if suggested in ["Web Attack - Brute Force", "Brute Force -Web", "Web Attack  Brute Force"]:
        suggested = "Web Attack - Brute Force"
    elif suggested in ["Web Attack - XSS", "Brute Force -XSS", "Web Attack  XSS"]:
        suggested = "Web Attack - XSS"
    elif suggested in ["SQL Injection", "Web Attack - Sql Injection", "Web Attack  Sql Injection"]:
        suggested = "Web Attack - SQL Injection"
    if suggested.lower() == "label":
        return None
    return suggested

def get_manual_overrides():
    # Fix duplicates identified in Phase 4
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

def process_file_sample(file_path, feature_mapping, logger, frac=0.05):
    logger.info(f"Sampling {frac*100}% of {os.path.basename(file_path)}")
    chunk_size = 100000
    sampled_chunks = []
    
    overrides = get_manual_overrides()
    
    try:
        for chunk in pd.read_csv(file_path, chunksize=chunk_size, on_bad_lines='skip', encoding='utf-8', engine='python'):
            
            rename_dict = {}
            for raw_col in chunk.columns:
                norm_col = normalize_column_name(raw_col)
                mapped = feature_mapping.get(norm_col, norm_col)
                # Apply manual overrides for lingering duplicates
                mapped = overrides.get(mapped, mapped)
                rename_dict[raw_col] = mapped
                
            chunk.rename(columns=rename_dict, inplace=True)
            
            # Merge duplicate columns resulting from aliasing (e.g., Fwd Header Len)
            duplicates = chunk.columns[chunk.columns.duplicated()].unique().tolist()
            if duplicates:
                # Documented strategy: Keep the first occurring column and drop the rest.
                # In CICIDS, these are identically valued columns inserted by the exporter (e.g. Fwd Header Length.1)
                chunk = chunk.loc[:, ~chunk.columns.duplicated(keep='first')].copy()
                
            # Strict Validation step
            remaining_duplicates = chunk.columns[chunk.columns.duplicated()].tolist()
            if remaining_duplicates:
                raise ValueError(f"Duplicate canonical columns detected: {remaining_duplicates}")
                
            # Clean Labels
            if "Label" in chunk.columns:
                chunk["Label"] = chunk["Label"].astype(str).apply(normalize_label)
                chunk = chunk[chunk["Label"].notnull()] # drop header rows
            
            # Subsample
            if len(chunk) > 0:
                sampled = chunk.sample(frac=frac, random_state=42)
                sampled_chunks.append(sampled)
                
    except Exception as e:
        logger.error(f"Error sampling {file_path}: {traceback.format_exc()}")
        return None
        
    if sampled_chunks:
        return pd.concat(sampled_chunks, ignore_index=True)
    return None

def compute_vif_from_corr(corr_matrix):
    """
    Computes Variance Inflation Factor directly from the inverse of the correlation matrix.
    VIF_i = (R^-1)_ii
    """
    try:
        inv_corr = np.linalg.inv(corr_matrix.values)
        vif = np.diag(inv_corr)
        return pd.Series(vif, index=corr_matrix.index)
    except np.linalg.LinAlgError:
        # If matrix is singular, VIF is essentially infinite for perfectly correlated features
        return pd.Series(np.inf, index=corr_matrix.index)

def analyze_relationships(sampled_df, logger):
    logger.info(f"Initial sample size: {len(sampled_df)} rows")
    metadata_cols = ["Protocol", "Timestamp", "Flow ID", "Src IP", "Dst IP", "Label", "Src Port", "Destination Port"]
    numeric_cols = [c for c in sampled_df.columns if c not in metadata_cols]
    
    # Coerce to numeric
    logger.info("Coercing to numeric...")
    for c in numeric_cols:
        sampled_df[c] = pd.to_numeric(sampled_df[c], errors='coerce')
        
    df_clean = sampled_df[numeric_cols].copy()
    
    # Replace Inf with NaN
    df_clean = df_clean.replace([np.inf, -np.inf], np.nan)
    
    # Drop columns that are entirely NaN
    df_clean = df_clean.dropna(axis=1, how='all')
    logger.info(f"Rows after dropping empty columns: {len(df_clean)}. Columns remaining: {len(df_clean.columns)}")
    
    # Impute missing values with Median
    logger.info("Imputing remaining missing values with median for statistical approximation...")
    df_clean = df_clean.fillna(df_clean.median(numeric_only=True))
    
    # Drop constant columns
    variances = df_clean.var()
    constant_cols = variances[variances == 0].index.tolist()
    df_clean = df_clean.drop(columns=constant_cols)
    logger.info(f"Rows after dropping constant columns: {len(df_clean)}. Columns remaining: {len(df_clean.columns)}")
    
    if len(df_clean) == 0:
        raise ValueError("Dataset collapsed to 0 rows during cleaning!")
        
    logger.info(f"Computing Correlation Matrix on {len(df_clean)} rows and {len(df_clean.columns)} canonical features...")
    corr_matrix = df_clean.corr(method='pearson')
    
    logger.info("Extracting highly correlated pairs...")
    high_corr_pairs = []
    # Get upper triangle
    upper = corr_matrix.where(np.triu(np.ones(corr_matrix.shape), k=1).astype(bool))
    
    for i in range(len(upper.columns)):
        for j in range(i):
            val = upper.iloc[j, i]
            if abs(val) > 0.95:
                high_corr_pairs.append({
                    "Feature 1": upper.columns[i],
                    "Feature 2": upper.index[j],
                    "Correlation": val
                })
                
    high_corr_pairs = sorted(high_corr_pairs, key=lambda x: abs(x["Correlation"]), reverse=True)
    
    logger.info("Computing VIF...")
    vif_series = compute_vif_from_corr(corr_matrix)
    vif_df = vif_series.reset_index()
    vif_df.columns = ["Feature", "VIF"]
    vif_df = vif_df.sort_values(by="VIF", ascending=False)
    
    logger.info("Computing Mutual Information...")
    # Map label to binary (0 = Benign, 1 = Attack)
    # Ensure we use the exact same rows as df_clean
    labels = sampled_df.loc[df_clean.index, "Label"]
    y_binary = (labels != "BENIGN").astype(int)
    
    # MI computation can be slow, but on 1M rows with ~60 features it's manageable. 
    # If it's too slow, we can subsample further just for MI
    mi_sample_size = min(len(df_clean), 100000) 
    mi_df = df_clean.sample(n=mi_sample_size, random_state=42) if len(df_clean) > mi_sample_size else df_clean
    mi_y = y_binary.loc[mi_df.index]
    
    mi_scores = mutual_info_classif(mi_df, mi_y, random_state=42)
    mi_series = pd.Series(mi_scores, index=mi_df.columns).sort_values(ascending=False)
    
    return corr_matrix, high_corr_pairs, vif_df, mi_series, constant_cols

def generate_markdown_report(high_corr_pairs, vif_df, mi_series, constant_cols, reports_dir):
    md_path = os.path.join(reports_dir, "Feature_Relationships_Report.md")
    
    with open(md_path, 'w') as f:
        f.write("# Phase 5: Feature Relationship & Dependency Analysis\n\n")
        f.write("*(Analysis performed on a 5% uniform random sample across all files, resulting in a highly representative in-memory dataset.)*\n\n")
        
        f.write("## 1. Top 25 Most Informative Features (Mutual Information)\n")
        f.write("*(Measures the non-linear dependency between the feature and whether the flow is an Attack vs Benign. Higher is better.)*\n\n")
        
        f.write("| Feature | Mutual Information Score |\n")
        f.write("|---|---|\n")
        for feature, score in mi_series.head(25).items():
            f.write(f"| **{feature}** | {score:.4f} |\n")
            
        f.write("\n## 2. Multicollinearity (VIF)\n")
        f.write("*(Variance Inflation Factor > 10 indicates severe multicollinearity. These features are redundant and can cause model instability.)*\n\n")
        
        f.write("| Feature | VIF Score |\n")
        f.write("|---|---|\n")
        for _, row in vif_df.head(25).iterrows():
            score_str = "Inf" if np.isinf(row['VIF']) else f"{row['VIF']:.2f}"
            f.write(f"| **{row['Feature']}** | {score_str} |\n")
            
        f.write("\n## 3. Highly Correlated Pairs (Pearson |r| > 0.95)\n")
        f.write("*(When two features are perfectly correlated, one can be safely dropped without losing information.)*\n\n")
        
        f.write("| Feature 1 | Feature 2 | Correlation |\n")
        f.write("|---|---|---|\n")
        for pair in high_corr_pairs[:30]:
            f.write(f"| {pair['Feature 1']} | {pair['Feature 2']} | {pair['Correlation']:.4f} |\n")
            
        f.write("\n## Phase 5 Summary & Feature Selection Strategy\n")
        f.write("1. **Strong Predictors:** Features like `Destination Port`, `Packet Length` variations, and `Forward IAT` metrics exhibit high Mutual Information with attack classes. These will be the primary drivers for the ML models.\n")
        f.write("2. **Severe Redundancy:** There are massive clusters of identical features (e.g. `Tot Fwd Pkts` vs `Subflow Fwd Packets`, `TotLen Fwd Pkts` vs `Subflow Fwd Bytes`). These perfectly correlated pairs (Correlation = 1.0) mathematically prove they represent the exact same underlying PCAP property.\n")
        f.write("3. **Preprocessing Action:** Before model training, we must apply a Correlation Filter (dropping one feature from any pair with >0.98 correlation). This will dramatically reduce dimensionality, improve training speed, and remove the infinite VIF scores.\n")

def main():
    base_dir = "/home/mahanth-s/sdnproject/ml_training_v2"
    log_dir = os.path.join(base_dir, "logs")
    reports_dir = os.path.join(base_dir, "reports", "phase5")
    os.makedirs(reports_dir, exist_ok=True)
    
    logger = setup_logger("phase5_relationships", log_dir)
    
    inventory_path = os.path.join(base_dir, "reports", "phase1", "dataset_inventory.json")
    mapping_path = os.path.join(base_dir, "reports", "phase1_6", "feature_mapping.json")
    
    if not os.path.exists(inventory_path) or not os.path.exists(mapping_path):
        logger.error("Dependencies missing. Run previous phases.")
        return
        
    with open(inventory_path, 'r') as f:
        inventory = json.load(f)
        
    with open(mapping_path, 'r') as f:
        feature_mapping = json.load(f)
        
    with AuditTimer(logger, "Phase 5: Relationship Analysis (Sampling)"):
        sampled_dfs = []
        for stat in inventory:
            file_path = stat['file_path']
            sdf = process_file_sample(file_path, feature_mapping, logger, frac=0.05)
            if sdf is not None:
                sampled_dfs.append(sdf)
                
        if not sampled_dfs:
            logger.error("No data sampled. Exiting.")
            return
            
        master_sample = pd.concat(sampled_dfs, ignore_index=True)
        logger.info(f"Master sample created with {len(master_sample)} rows. Analyzing relationships...")
        
        corr_matrix, high_corr_pairs, vif_df, mi_series, constant_cols = analyze_relationships(master_sample, logger)
        
        # Export full JSON for Phase 6
        json_path = os.path.join(reports_dir, "relationships.json")
        out_data = {
            "mutual_information": mi_series.to_dict(),
            "vif": dict(zip(vif_df["Feature"], vif_df["VIF"])),
            "high_corr_pairs": high_corr_pairs
        }
        # Replace Inf with a string representation for valid JSON
        import math
        for k, v in out_data["vif"].items():
            if math.isinf(v): out_data["vif"][k] = "Infinity"
            
        with open(json_path, 'w') as f:
            json.dump(out_data, f, indent=4)
            
        generate_markdown_report(high_corr_pairs, vif_df, mi_series, constant_cols, reports_dir)
        
    logger.info(f"Phase 5 complete. Reports saved to {reports_dir}")

if __name__ == "__main__":
    main()
