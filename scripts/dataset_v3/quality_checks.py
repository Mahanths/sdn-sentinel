#!/usr/bin/env python3
import os
import pandas as pd
import numpy as np
import datetime

BENIGN_DATASET = "/home/mahanth-s/sdnproject/data/hybrid/Hybrid_Benign_v3.parquet"
OUTPUT_REPORT = "/home/mahanth-s/sdnproject/data/reports/IsolationForest_QualityCheck.md"

def main():
    print("Starting Isolation Forest Quality Checks...")
    if not os.path.exists(BENIGN_DATASET):
        print(f"Error: Dataset not found at {BENIGN_DATASET}")
        return

    df = pd.read_parquet(BENIGN_DATASET)
    
    # Drop Label column for feature analysis
    if 'Label' in df.columns:
        features = df.drop(columns=['Label'])
    else:
        features = df
        
    total_rows = len(features)
    total_cols = len(features.columns)
    
    print(f"Loaded {total_rows:,} rows with {total_cols} features.")

    report = []
    report.append("# Isolation Forest Quality Checks")
    report.append(f"Generated at: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report.append(f"Dataset: `Hybrid_Benign_v3.parquet`")
    report.append(f"Total Rows: {total_rows:,}")
    report.append("")

    # 1. Missing Value Percentage
    missing_pct = (features.isnull().sum().sum() / (total_rows * total_cols)) * 100
    report.append(f"**Missing Value Percentage:** {missing_pct:.4f}%")
    if missing_pct > 0:
        report.append("> [!WARNING]\n> Missing values detected. The dataset should be strictly cleansed.")
    else:
        report.append("> [!TIP]\n> Passed missing value check (0%).")
    report.append("")

    # 2. Duplicate Percentage
    # We use exact duplicates here
    duplicate_count = features.duplicated().sum()
    duplicate_pct = (duplicate_count / total_rows) * 100
    report.append(f"**Duplicate Percentage:** {duplicate_pct:.4f}% ({duplicate_count:,} rows)")
    if duplicate_pct > 10.0:
        report.append("> [!WARNING]\n> High duplicate percentage detected. This could distort the Isolation Forest density estimation.")
    else:
        report.append("> [!TIP]\n> Duplicate percentage is acceptable.")
    report.append("")
    
    # 3. Constant / Zero-Variance Features
    variances = features.var()
    constant_features = variances[variances == 0].index.tolist()
    report.append(f"**Zero-Variance Features:** {len(constant_features)}")
    if constant_features:
        report.append("Features with zero variance (should be dropped before training):")
        for f in constant_features:
            report.append(f"- `{f}`")
    else:
        report.append("> [!TIP]\n> Passed zero-variance check (all features have variance).")
    report.append("")

    # 4. Outlier Percentage
    # We estimate outliers using IQR method for each feature
    outlier_counts = {}
    total_outlier_cells = 0
    for col in features.columns:
        Q1 = features[col].quantile(0.25)
        Q3 = features[col].quantile(0.75)
        IQR = Q3 - Q1
        lower_bound = Q1 - 1.5 * IQR
        upper_bound = Q3 + 1.5 * IQR
        
        outliers = features[(features[col] < lower_bound) | (features[col] > upper_bound)]
        outlier_counts[col] = len(outliers)
        total_outlier_cells += len(outliers)
        
    outlier_pct = (total_outlier_cells / (total_rows * total_cols)) * 100
    report.append(f"**Estimated Outlier Percentage (IQR Method):** {outlier_pct:.2f}%")
    report.append("Top 5 features with most outliers:")
    sorted_outliers = sorted(outlier_counts.items(), key=lambda x: x[1], reverse=True)[:5]
    for f, count in sorted_outliers:
        report.append(f"- `{f}`: {count:,} outliers ({(count/total_rows)*100:.2f}%)")
    report.append("")

    # 5. Correlation Matrix Summary
    # Compute correlation matrix, take absolute value, fill diagonal with 0 to ignore self-correlation
    corr_matrix = features.corr().abs()
    np.fill_diagonal(corr_matrix.values, 0)
    
    highly_correlated = []
    # Only iterate over upper triangle to avoid duplicates
    for i in range(len(corr_matrix.columns)):
        for j in range(i+1, len(corr_matrix.columns)):
            if corr_matrix.iloc[i, j] > 0.95:
                highly_correlated.append((corr_matrix.columns[i], corr_matrix.columns[j], corr_matrix.iloc[i, j]))
                
    report.append(f"**Highly Correlated Feature Pairs (> 0.95):** {len(highly_correlated)}")
    if highly_correlated:
        report.append("Consider dropping one feature from each pair to reduce collinearity:")
        for f1, f2, val in sorted(highly_correlated, key=lambda x: x[2], reverse=True)[:10]: # Top 10
            report.append(f"- `{f1}` <--> `{f2}` (r = {val:.4f})")
    report.append("")
    
    # Verdict
    report.append("## Quality Verdict")
    if missing_pct > 0 or duplicate_pct > 15.0 or len(constant_features) > 5:
        report.append("> [!WARNING]\n> **FAIL**: The dataset failed one or more critical quality checks and requires further scrubbing.")
    else:
        report.append("> [!TIP]\n> **PASS**: The dataset is cleared for Isolation Forest training.")

    with open(OUTPUT_REPORT, "w") as f:
        f.write("\n".join(report))
        
    print(f"Quality checks complete. Report written to {OUTPUT_REPORT}")

if __name__ == "__main__":
    main()
