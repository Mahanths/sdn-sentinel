# Phase 6: Feature Reduction & Preprocessing Design

## 1. Feature Evaluation Matrix
*(Consolidates structural, numerical, and dependency analyses to finalize the model input space.)*

| Feature | Status | Action | Zero % | MI | Max Corr | VIF | Scaling |
|---|---|---|---|---|---|---|---|
| **Init Fwd Win Byts** | Selected | Keep | 0.66% | 0.2761 | 0.0000 | 1.61 | RobustScaler |
| **Subflow Fwd Bytes** | Selected | Keep | 28.75% | 0.2029 | 0.9987 | 1476025709.62 | log1p + RobustScaler |
| **Fwd Packet Length Max** | Selected | Keep | 28.75% | 0.2029 | 0.9640 | 37.37 | RobustScaler |
| **Subflow Bwd Bytes** | Selected | Keep | 35.22% | 0.2028 | 0.9929 | 14690677.31 | log1p + RobustScaler |
| **Packet Length Std** | Selected | Keep | 30.75% | 0.2014 | 0.9799 | 329.87 | RobustScaler |
| **Bwd Packet Length Mean** | Selected | Keep | 35.22% | 0.2010 | 0.0000 | 4418302030.63 | RobustScaler |
| **Pkt Len Var** | Selected | Keep | 30.75% | 0.2007 | 0.0000 | 11.49 | log1p + RobustScaler |
| **Bwd Pkt Len Max** | Selected | Keep | 35.22% | 0.1957 | 0.9800 | 200.21 | RobustScaler |
| **Packet Length Mean** | Selected | Keep | 28.24% | 0.1948 | 0.0000 | 106.64 | RobustScaler |
| **Pkt Len Max** | Selected | Keep | 30.96% | 0.1939 | 0.9799 | 223.91 | RobustScaler |
| **Fwd Packet Length Mean** | Selected | Keep | 28.75% | 0.1883 | 0.0000 | 4268051459.62 | RobustScaler |
| **Fwd Seg Size Avg** | Selected | Keep | 31.00% | 0.1683 | 0.0000 | 1671181185.68 | RobustScaler |
| **Bwd Seg Size Avg** | Selected | Keep | 37.01% | 0.1633 | 0.0000 | 1246401701.16 | RobustScaler |
| **TotLen Bwd Pkts** | Selected | Keep | 37.01% | 0.1620 | 0.0000 | 842490.32 | log1p + RobustScaler |
| **Pkt Size Avg** | Selected | Keep | 30.96% | 0.1528 | 0.0000 | 54.60 | RobustScaler |
| **Fwd Header Len** | Selected | Keep | 1.26% | 0.1513 | 0.9514 | 620.35 | log1p + RobustScaler |
| **Fwd IAT Max** | Selected | Keep | 27.82% | 0.1475 | 0.9928 | 951.32 | log1p + RobustScaler |
| **Bwd Packet Length Std** | Selected | Keep | 64.07% | 0.1405 | 0.9800 | 175.11 | RobustScaler |
| **Fwd IAT Mean** | Selected | Keep | 27.82% | 0.1394 | 0.9789 | 1945.84 | log1p + RobustScaler |
| **Fwd IAT Total** | Selected | Keep | 27.82% | 0.1370 | 0.9967 | 1099.16 | log1p + RobustScaler |
| **Init Bwd Win Byts** | Selected | Keep | 13.97% | 0.1364 | 0.0000 | 2.62 | RobustScaler |
| **Fwd Packets/s** | Selected | Keep | 0.52% | 0.1311 | 0.9508 | 2258.61 | log1p + RobustScaler |
| **Bwd Pkts/s** | Selected | Keep | 24.10% | 0.1277 | 0.0000 | 360.35 | log1p + RobustScaler |
| **Fwd Packet Length Std** | Selected | Keep | 58.17% | 0.1248 | 0.9640 | 62.18 | RobustScaler |
| **Flow IAT Mean** | Selected | Keep | 0.52% | 0.1184 | 0.9863 | 3991.82 | log1p + RobustScaler |
| **Flow Pkts/s** | Selected | Keep | 0.00% | 0.1173 | 0.9508 | 3265.23 | log1p + RobustScaler |
| **Flow Bytes/s** | Selected | Keep | 28.06% | 0.1074 | 0.0000 | 1.21 | log1p + RobustScaler |
| **Fwd IAT Min** | Selected | Keep | 28.69% | 0.0915 | 0.9789 | 2647.90 | log1p + RobustScaler |
| **Fwd Seg Size Min** | Selected | Keep | 1.47% | 0.0867 | 0.0000 | 3.15 | StandardScaler |
| **Flow IAT Std** | Selected | Keep | 46.31% | 0.0832 | 0.0000 | 457.36 | log1p + RobustScaler |
| **Fwd IAT Std** | Selected | Keep | 55.45% | 0.0763 | 0.0000 | 328.96 | log1p + RobustScaler |
| **Bwd IAT Max** | Selected | Keep | 55.54% | 0.0750 | 0.0000 | 77.52 | log1p + RobustScaler |
| **Bwd IAT Tot** | Selected | Keep | 55.54% | 0.0740 | 0.0000 | 33.05 | log1p + RobustScaler |
| **Bwd IAT Min** | Selected | Keep | 58.81% | 0.0682 | 0.0000 | 178.13 | log1p + RobustScaler |
| **Bwd IAT Mean** | Selected | Keep | 55.54% | 0.0589 | 0.0000 | 156.89 | log1p + RobustScaler |
| **Fwd Packet Length Min** | Selected | Keep | 69.84% | 0.0549 | 0.0000 | 4.68 | StandardScaler |
| **Bwd Packet Length Min** | Selected | Keep | 70.59% | 0.0532 | 0.0000 | 5.55 | StandardScaler |
| **Bwd IAT Std** | Selected | Keep | 65.59% | 0.0516 | 0.0000 | 84.97 | log1p + RobustScaler |
| **Pkt Len Min** | Selected | Keep | 74.07% | 0.0501 | 0.0000 | 5.86 | StandardScaler |
| **Subflow Fwd Packets** | Selected | Keep | 0.00% | 0.0442 | 1.0000 | 65565870352726321266688.00 | log1p + RobustScaler |
| **Avg Bwd Segment Size** | Reserve | Keep | 25.00% | 0.0435 | 0.0000 | 3307022624.04 | StandardScaler |
| **Total Length of Bwd Packets** | Reserve | Keep | 25.00% | 0.0434 | 0.9708 | 13801312.58 | log1p + RobustScaler |
| **Total Length of Fwd Packets** | Reserve | Keep | 15.87% | 0.0395 | 0.0000 | 3797486.57 | log1p + RobustScaler |
| **Idle Max** | Reserve | Keep | 84.71% | 0.0393 | 0.9942 | 1491.39 | log1p + RobustScaler |
| **Idle Min** | Reserve | Keep | 84.71% | 0.0374 | 0.9948 | 3092.46 | log1p + RobustScaler |
| **Active Min** | Reserve | Keep | 88.53% | 0.0295 | 0.0000 | 1363.69 | log1p + RobustScaler |
| **Active Mean** | Reserve | Keep | 88.53% | 0.0270 | 0.0000 | 1512.46 | log1p + RobustScaler |
| **Active Max** | Reserve | Keep | 88.53% | 0.0267 | 0.0000 | 138.38 | log1p + RobustScaler |
| **Avg Fwd Segment Size** | Reserve | Keep | 15.87% | 0.0267 | 0.0000 | 2643687223.22 | StandardScaler |
| **ACK Flag Cnt** | Reserve | Keep | 67.07% | 0.0244 | 0.0000 | 7.78 | None |
| **Active Std** | Reserve | Keep | 93.02% | 0.0124 | 0.0000 | 429.44 | log1p + RobustScaler |
| **Idle Std** | Reserve | Keep | 92.04% | 0.0123 | 0.0000 | 47.53 | log1p + RobustScaler |
| **PSH Flag Cnt** | Reserve | Keep | 62.19% | 0.0092 | 0.0000 | 9.23 | None |
| **Down/Up Ratio** | Reserve | Keep | 49.96% | 0.0077 | 0.0000 | 3.28 | StandardScaler |
| **SYN Flag Cnt** | Reserve | Keep | 95.57% | 0.0073 | 1.0000 | 7650059819146.34 | None |
| **URG Flag Count** | Reserve | Keep | 95.04% | 0.0011 | 0.0000 | 1.36 | None |
| **RST Flag Cnt** | Reserve | Keep | 84.04% | 0.0006 | 1.0000 | 63905.86 | None |
| **Destination Port** | Reserve | Keep | 1.26% | 0.0000 | 0.0000 | N/A | None |
| **Min Packet Length** | Reserve | Keep | 47.48% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Max Packet Length** | Reserve | Keep | 12.62% | 0.0000 | 0.0000 | N/A | RobustScaler |
| **Average Packet Size** | Reserve | Keep | 12.62% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Fwd Header Length.1** | Reserve | Keep | 0.06% | 0.0000 | 0.0000 | N/A | log1p + RobustScaler |
| **Init_Win_bytes_forward** | Reserve | Keep | 5.45% | 0.0000 | 0.0000 | N/A | RobustScaler |
| **Init_Win_bytes_backward** | Reserve | Keep | 19.57% | 0.0000 | 0.0000 | N/A | RobustScaler |
| **act_data_pkt_fwd** | Reserve | Keep | 34.02% | 0.0000 | 0.0000 | N/A | log1p + RobustScaler |
| **min_seg_size_forward** | Reserve | Keep | 0.06% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Src Port** | Reserve | Keep | 1.81% | 0.0000 | 0.0000 | N/A | None |
| **TotLen Fwd Pkts** | Dropped | Drop (Redundant Correlation) | 31.00% | 0.1721 | 0.9987 | 1472287022.24 | log1p + RobustScaler |
| **Flow IAT Max** | Dropped | Drop (Redundant Correlation) | 0.52% | 0.1404 | 0.9928 | 1013.26 | log1p + RobustScaler |
| **Flow Duration** | Dropped | Drop (Redundant Correlation) | 0.52% | 0.1245 | 0.9967 | 1153.09 | log1p + RobustScaler |
| **Bwd Header Length** | Dropped | Drop (Redundant Correlation) | 24.14% | 0.1219 | 0.9999 | 10027.63 | log1p + RobustScaler |
| **Flow IAT Min** | Dropped | Drop (Redundant Correlation) | 5.03% | 0.0926 | 0.9863 | 5346.95 | log1p + RobustScaler |
| **Subflow Bwd Pkts** | Dropped | Drop (Redundant Correlation) | 24.08% | 0.0796 | 1.0000 | -13944718646285598720.00 | log1p + RobustScaler |
| **Tot Bwd Pkts** | Dropped | Drop (Redundant Correlation) | 24.08% | 0.0780 | 1.0000 | -13944719842818529280.00 | log1p + RobustScaler |
| **Total Fwd Packets** | Dropped | Drop (Redundant Correlation) | 0.00% | 0.0421 | 1.0000 | 65565871124624193880064.00 | log1p + RobustScaler |
| **Fwd Act Data Pkts** | Dropped | Drop (Redundant Correlation) | 53.44% | 0.0378 | 0.9943 | 383.31 | log1p + RobustScaler |
| **Idle Mean** | Dropped | Drop (Redundant Correlation) | 84.71% | 0.0351 | 0.9948 | 4486.87 | log1p + RobustScaler |
| **Fwd PSH Flags** | Dropped | Drop (Redundant Correlation) | 95.57% | 0.0057 | 1.0000 | 1653927813796.13 | None |
| **ECE Flag Count** | Dropped | Drop (Redundant Correlation) | 84.04% | 0.0006 | 1.0000 | 63905.39 | None |
| **Bwd PSH Flags** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Fwd URG Flags** | Dropped | Drop (Near Constant) | 99.98% | 0.0000 | 1.0000 | -14363901455974180.00 | None |
| **Bwd URG Flags** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **FIN Flag Cnt** | Dropped | Drop (Near Constant) | 99.07% | 0.0000 | 0.0000 | 1.29 | None |
| **CWE Flag Count** | Dropped | Drop (Near Constant) | 99.98% | 0.0000 | 1.0000 | -14363901456455734.00 | None |
| **Fwd Avg Bytes/Bulk** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Fwd Avg Packets/Bulk** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Fwd Avg Bulk Rate** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Bwd Avg Bytes/Bulk** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Bwd Avg Packets/Bulk** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Bwd Avg Bulk Rate** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Fwd Byts/b Avg** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Fwd Pkts/b Avg** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Fwd Blk Rate Avg** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Bwd Byts/b Avg** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Bwd Pkts/b Avg** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |
| **Bwd Blk Rate Avg** | Dropped | Drop (Constant) | 100.00% | 0.0000 | 0.0000 | N/A | StandardScaler |

## 2. Selection Summary
- **Total Canonical Features Assessed:** 96
- **Selected for Runtime (Target 40):** 40
- **Reserve (Informative but outside Top 40):** 27
- **Dropped (Math/Redundancy):** 29

## 3. Preprocessing Roadmap
Based on this evidence matrix, the dataset is ready for the ML training pipeline. The pipeline should execute the following:
1. Retain only the 40 features marked as `Selected`.
2. Apply the specific `Scaling` transform recommended above to each feature to handle heavy-tailed outliers dynamically.
3. Utilize the label distribution from Phase 3 to configure XGBoost class weighting (or SMOTE).

*The finalized 40-feature list has been exported to `/home/mahanth-s/sdnproject/ml_training_v2/reports/phase6/feature_list_v3.json`.*
