import pandas as pd
import numpy as np
import os
import json

def audit_master_benign():
    print("Starting Phase 1 Audit: Master Benign Dataset")
    
    csv_path = 'data/dataset_v3/master_benign_clean.csv'
    if not os.path.exists(csv_path):
        print(f"File not found: {csv_path}")
        return
        
    df = pd.read_csv(csv_path, low_memory=False)
    
    # 1. Label Integrity
    labels = df['Label'].value_counts().to_dict()
    
    # 2. Missing and Infinite values
    missing_vals = df.isna().sum().sum()
    
    # Inf check (excluding Label column)
    numeric_df = df.select_dtypes(include=[np.number])
    inf_vals = np.isinf(numeric_df).values.sum()
    
    # 3. Duplicate removal check
    # Check if any exact duplicates exist (should be 0 since it's already clean, but we must verify)
    duplicates = df.duplicated().sum()
    
    # 4. Descriptive Statistics & Suspicious Patterns
    stats = numeric_df.describe(percentiles=[.05, .25, .5, .75, .95]).T
    
    report = f"""# Master Benign Dataset Audit Report

## 1. High-Level Summary
- **Total Records:** {len(df):,}
- **Total Columns:** {len(df.columns)}

## 2. Integrity Checks
- **Label Integrity:**
"""
    for label, count in labels.items():
        report += f"  - `{label}`: {count:,} rows\n"
        
    report += f"""
- **Duplicate Rows Found:** {duplicates:,} *(Should be 0)*
- **Missing Values (NaNs):** {missing_vals:,} *(Should be 0)*
- **Infinite Values (Infs):** {inf_vals:,} *(Should be 0)*

## 3. Feature Distributions & Anomalies

We analyzed all {len(numeric_df.columns)} numeric features. Below are the summary statistics highlighting extreme ranges that require scrutiny.

| Feature | Min | 5th Pct | Median | 95th Pct | Max | Suspicious? |
|---------|-----|---------|--------|----------|-----|-------------|
"""

    for feature in stats.index:
        c_min = stats.loc[feature, 'min']
        c_5 = stats.loc[feature, '5%']
        c_med = stats.loc[feature, '50%']
        c_95 = stats.loc[feature, '95%']
        c_max = stats.loc[feature, 'max']
        
        # Simple heuristic for suspicious features: max is exponentially larger than 95th percentile
        suspicious = "Yes" if c_max > (c_95 * 100) and c_max > 1000 else ""
        if c_min < 0: suspicious = "Yes (Negative)"
        
        report += f"| {feature} | {c_min:,.2f} | {c_5:,.2f} | {c_med:,.2f} | {c_95:,.2f} | {c_max:,.2f} | {suspicious} |\n"
        
    report += """
## 4. Initial Audit Conclusions
*(To be completed after review of the above metrics)*

"""
    out_path = '/home/mahanth-s/.gemini/antigravity-ide/brain/32097953-d345-427c-8b32-fd44d89a9501/master_benign_audit_report.md'
    with open(out_path, 'w') as f:
        f.write(report)
        
    print(f"Audit report saved to {out_path}")

if __name__ == "__main__":
    audit_master_benign()
