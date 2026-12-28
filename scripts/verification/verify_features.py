import shutil
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
from scipy import stats
import os
import json

# Ensure plots directory exists
PLOTS_DIR = "/home/mahanth-s/.gemini/antigravity-ide/brain/32097953-d345-427c-8b32-fd44d89a9501/feature_distribution_plots"
ARCHIVE_DIR = "/home/mahanth-s/.gemini/antigravity-ide/brain/32097953-d345-427c-8b32-fd44d89a9501/raw_captures"
os.makedirs(PLOTS_DIR, exist_ok=True)
os.makedirs(ARCHIVE_DIR, exist_ok=True)

MASTER_BENIGN_PATH = "/home/mahanth-s/sdnproject/data/dataset_v3/master_benign_clean.csv"
LIVE_BENIGN_PATH = "/tmp/live_benign.csv"
LIVE_ATTACK_PATH = "/tmp/live_attack.csv"

def get_stats(series):
    if len(series) == 0:
        return {k: np.nan for k in ['min', 'max', 'mean', 'median', 'std', 'var', '5th', '25th', '50th', '75th', '95th']}
    return {
        'min': series.min(),
        'max': series.max(),
        'mean': series.mean(),
        'median': series.median(),
        'std': series.std(),
        'var': series.var(),
        '5th': series.quantile(0.05),
        '25th': series.quantile(0.25),
        '50th': series.quantile(0.50),
        '75th': series.quantile(0.75),
        '95th': series.quantile(0.95)
    }

def plot_feature(feature, master, target, target_name):
    # Skip plotting if all values are identical or missing
    if master.isna().all() or target.isna().all() or len(master.dropna()) == 0 or len(target.dropna()) == 0:
        return
        
    fig, axes = plt.subplots(2, 2, figsize=(15, 10))
    fig.suptitle(f'{feature}: Master Benign vs {target_name}')
    
    # Clean data for plotting
    master_clean = master.replace([np.inf, -np.inf], np.nan).dropna()
    target_clean = target.replace([np.inf, -np.inf], np.nan).dropna()
    
    # 1. Histogram
    axes[0,0].hist(master_clean, bins=50, density=True, alpha=0.5, color='blue', label='Master Benign')
    axes[0,0].hist(target_clean, bins=50, density=True, alpha=0.5, color='red', label=target_name)
    axes[0,0].set_title('Histogram Plot')
    axes[0,0].legend()
    
    # 2. Box Plot
    axes[0,1].boxplot([master_clean, target_clean], labels=['Master Benign', target_name])
    axes[0,1].set_title('Box Plot')
    
    # 3. CDF
    x_m = np.sort(master_clean)
    y_m = np.arange(1, len(x_m) + 1) / len(x_m)
    axes[1,0].plot(x_m, y_m, color='blue', label='Master Benign')
    
    x_t = np.sort(target_clean)
    y_t = np.arange(1, len(x_t) + 1) / len(x_t)
    axes[1,0].plot(x_t, y_t, color='red', label=target_name)
    axes[1,0].set_title('Cumulative Distribution Function (CDF)')
    axes[1,0].legend()
    
    # 4. Q-Q Plot
    quantiles = np.linspace(0.01, 0.99, 100)
    master_q = np.quantile(master_clean, quantiles)
    target_q = np.quantile(target_clean, quantiles)
    axes[1,1].scatter(master_q, target_q)
    
    # Plot y=x line
    min_val = min(min(master_q), min(target_q))
    max_val = max(max(master_q), max(target_q))
    axes[1,1].plot([min_val, max_val], [min_val, max_val], 'k--', alpha=0.7)
    
    axes[1,1].set_xlabel('Master Benign Quantiles')
    axes[1,1].set_ylabel(f'{target_name} Quantiles')
    axes[1,1].set_title('Q-Q Plot')
    
    plt.tight_layout()
    safe_name = feature.replace("/", "_").replace(" ", "_")
    target_clean_name = target_name.replace(" ", "_").lower()
    plt.savefig(os.path.join(PLOTS_DIR, f"{safe_name}_{target_clean_name}.png"))
    plt.close()

def generate_report(features, master_df, target_df, target_name):
    print(f"Generating report for {target_name}...")
    report_md = f"# Feature Verification: Master Benign vs {target_name}\n\n"
    matrix = []
    
    for f in features:
        if f not in target_df.columns:
            print(f"Warning: Feature {f} not found in {target_name} dataset!")
            continue
            
        m_stats = get_stats(master_df[f])
        t_stats = get_stats(target_df[f])
        
        m_clean = master_df[f].replace([np.inf, -np.inf], np.nan).dropna()
        t_clean = target_df[f].replace([np.inf, -np.inf], np.nan).dropna()
        
        ks_stat, p_val = stats.ks_2samp(m_clean, t_clean) if len(m_clean)>0 and len(t_clean)>0 else (np.nan, np.nan)
        wd = stats.wasserstein_distance(m_clean, t_clean) if len(m_clean)>0 and len(t_clean)>0 else np.nan
        
        # Determine verdict based on Wasserstein Distance and KS p-value
        # Since scales vary wildly, we normalize WD by standard deviation of Master
        norm_wd = wd / (m_stats['std'] + 1e-9) if m_stats['std'] > 0 else wd
        
        if pd.isna(norm_wd):
            verdict = "🔴 Completely Different (NaN)"
        elif norm_wd < 0.1:
            verdict = "✅ Very Similar"
        elif norm_wd < 0.5:
            verdict = "🟡 Similar"
        elif norm_wd < 2.0:
            verdict = "🟠 Different"
        else:
            verdict = "🔴 Completely Different"
            
        matrix.append({
            "Feature": f,
            f"{target_name} KS": ks_stat,
            f"{target_name} WD": wd,
            f"{target_name} Verdict": verdict
        })
        
        # Plotting
        plot_feature(f, master_df[f], target_df[f], target_name)
        
        report_md += f"## {f}\n"
        report_md += f"**Verdict:** {verdict}\n\n"
        
        # Stats table
        report_md += "| Metric | Master Benign | Live Network |\n"
        report_md += "|--------|---------------|--------------|\n"
        for k in m_stats.keys():
            report_md += f"| {k} | {m_stats[k]:.4f} | {t_stats[k]:.4f} |\n"
        
        report_md += f"\n**KS Statistic:** {ks_stat:.4f} (p={p_val:.4f})\n"
        report_md += f"**Wasserstein Distance:** {wd:.4f}\n\n"
        
        safe_name = f.replace("/", "_").replace(" ", "_")
        target_clean_name = target_name.replace(" ", "_").lower()
        report_md += f"![{f} Distribution Plots](/home/mahanth-s/.gemini/antigravity-ide/brain/32097953-d345-427c-8b32-fd44d89a9501/feature_distribution_plots/{safe_name}_{target_clean_name}.png)\n\n"
        report_md += "---\n\n"

    return report_md, pd.DataFrame(matrix)

def verify_structure(target_df, contract_features):
    print("Verifying structural consistency...")
    
    actual_cols = list(target_df.columns)
    
    if len(actual_cols) != 48:
        print(f"FAILED: Expected exactly 48 columns (8 metadata + 40 features), but got {len(actual_cols)}")
        return False
        
    metadata_cols = ["Timestamp","FlowID","SourceIP","DestinationIP","SourcePort","DestinationPort","Protocol","Label"]
    
    # Verify metadata is there
    for i, col in enumerate(metadata_cols):
        if actual_cols[i] != col:
            print(f"FAILED: Expected metadata column {col} at index {i}, but got {actual_cols[i]}")
            return False
            
    # Features start at index 8
    target_features = actual_cols[8:]
    
    if len(target_features) != len(contract_features):
        print(f"FAILED: Feature count mismatch. Expected {len(contract_features)}, Got {len(target_features)}")
        return False
        
    for i in range(len(contract_features)):
        if target_features[i] != contract_features[i]:
            print(f"FAILED: Feature order/name mismatch at index {i+8}. Expected '{contract_features[i]}', Got '{target_features[i]}'")
            return False
            
    print("SUCCESS: Target structure matches contract exactly.")
    return True

def archive_files():
    if os.path.exists(LIVE_BENIGN_PATH):
        shutil.copy2(LIVE_BENIGN_PATH, os.path.join(ARCHIVE_DIR, "live_benign.csv"))
    if os.path.exists(LIVE_ATTACK_PATH):
        shutil.copy2(LIVE_ATTACK_PATH, os.path.join(ARCHIVE_DIR, "live_attack.csv"))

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

def normalize_column_name(col):
    return col.strip()

def main():
    # SOURCE OF TRUTH: The exact feature list the model was trained on
    preprocessor_path = "/home/mahanth-s/sdnproject/common-ml-core/src/main/resources/models/java_preprocessor_config.json"
    with open(preprocessor_path, 'r') as f:
        config = json.load(f)
        features = config["feature_list"]
        
    print("Loading Live Data...")
    if not os.path.exists(LIVE_BENIGN_PATH) or not os.path.exists(LIVE_ATTACK_PATH):
        print(f"Error: Missing {LIVE_BENIGN_PATH} or {LIVE_ATTACK_PATH}. Did you run the collection script?")
        return
        
    # Archive files immediately
    archive_files()
    
    # Read with on_bad_lines='skip' in case of weird logging rows
    live_benign_df = pd.read_csv(LIVE_BENIGN_PATH, on_bad_lines='skip')
    live_attack_df = pd.read_csv(LIVE_ATTACK_PATH, on_bad_lines='skip')
    
    # Filter out prediction logs
    live_benign_df['Timestamp'] = pd.to_numeric(live_benign_df['Timestamp'], errors='coerce')
    live_benign_df = live_benign_df.dropna(subset=['Timestamp'])
    
    live_attack_df['Timestamp'] = pd.to_numeric(live_attack_df['Timestamp'], errors='coerce')
    live_attack_df = live_attack_df.dropna(subset=['Timestamp'])
    
    print("--- Structural Verification: Live Benign ---")
    if not verify_structure(live_benign_df, features):
        print("Stopping verification due to structural mismatch in Benign dataset.")
        return
        
    print("--- Structural Verification: Live Attack ---")
    if not verify_structure(live_attack_df, features):
        print("Stopping verification due to structural mismatch in Attack dataset.")
        return
        
    print("Loading Master Benign...")
    master_df = pd.read_csv('/home/mahanth-s/sdnproject/data/dataset_v3/master_benign_clean_v2.csv')
    
    # Generate Benign Report
    benign_report, benign_matrix = generate_report(features, master_df, live_benign_df, "Live Benign")
    with open('/home/mahanth-s/.gemini/antigravity-ide/brain/32097953-d345-427c-8b32-fd44d89a9501/live_benign_feature_verification.md', 'w') as f:
        f.write(benign_report)
        
    # Generate Attack Report
    attack_report, attack_matrix = generate_report(features, master_df, live_attack_df, "Live Attack")
    with open('/home/mahanth-s/.gemini/antigravity-ide/brain/32097953-d345-427c-8b32-fd44d89a9501/live_attack_feature_verification.md', 'w') as f:
        f.write(attack_report)
        
    # Combine Matrix
    final_matrix = pd.merge(benign_matrix, attack_matrix, on="Feature")
    final_matrix.to_csv('/home/mahanth-s/.gemini/antigravity-ide/brain/32097953-d345-427c-8b32-fd44d89a9501/feature_similarity_matrix.csv', index=False)
    
    print(f"Done. Verification artifacts generated. Valid Benign Flows: {len(live_benign_df)}, Valid Attack Flows: {len(live_attack_df)}")

if __name__ == "__main__":
    main()
