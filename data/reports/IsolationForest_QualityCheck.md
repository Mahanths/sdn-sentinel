# Isolation Forest Quality Checks
Generated at: 2026-07-24 08:23:50
Dataset: `Hybrid_Benign_v3.parquet`
Total Rows: 2,000,000

**Missing Value Percentage:** 0.0000%
> [!TIP]
> Passed missing value check (0%).

**Duplicate Percentage:** 27.1552% (543,105 rows)
> [!WARNING]
> High duplicate percentage detected. This could distort the Isolation Forest density estimation.

**Zero-Variance Features:** 2
Features with zero variance (should be dropped before training):
- `Bwd PSH Flags`
- `Bwd URG Flags`

**Estimated Outlier Percentage (IQR Method):** 14.51%
Top 5 features with most outliers:
- `Fwd IAT Max`: 465,400 outliers (23.27%)
- `Bwd IAT Tot`: 456,865 outliers (22.84%)
- `Bwd IAT Mean`: 453,874 outliers (22.69%)
- `Bwd IAT Std`: 451,036 outliers (22.55%)
- `Bwd IAT Max`: 450,219 outliers (22.51%)

**Highly Correlated Feature Pairs (> 0.95):** 8
Consider dropping one feature from each pair to reduce collinearity:
- `Flow Duration` <--> `Fwd IAT Tot` (r = 0.9961)
- `TotLen Bwd Pkts` <--> `Bwd Header Len` (r = 0.9889)
- `Tot Bwd Pkts` <--> `Bwd Header Len` (r = 0.9857)
- `Flow IAT Max` <--> `Fwd IAT Max` (r = 0.9851)
- `Fwd IAT Mean` <--> `Fwd IAT Min` (r = 0.9688)
- `Flow Pkts/s` <--> `Fwd Pkts/s` (r = 0.9686)
- `Tot Bwd Pkts` <--> `TotLen Bwd Pkts` (r = 0.9611)
- `Bwd Pkt Len Max` <--> `Pkt Len Max` (r = 0.9551)

## Quality Verdict
> [!WARNING]
> **FAIL**: The dataset failed one or more critical quality checks and requires further scrubbing.