# Phase 4: Feature Statistics Audit

*(Analysis performed using aligned canonical numeric features. Negative, NaN, and Inf values were excluded to compute true physical distributions.)*

## 1. Zero-Inflated Features (Sparsity Analysis)
*(Features where >75% of flows report a value of 0. These are prime candidates for feature removal as they provide minimal continuous variance.)*

| Canonical Feature | Zero % | Global Mean | Std Dev | Global Max |
|---|---|---|---|---|
| **Bwd PSH Flags** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Bwd URG Flags** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Fwd Avg Bytes/Bulk** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Fwd Avg Packets/Bulk** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Fwd Avg Bulk Rate** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Bwd Avg Bytes/Bulk** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Bwd Avg Packets/Bulk** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Bwd Avg Bulk Rate** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Fwd Byts/b Avg** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Fwd Pkts/b Avg** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Fwd Blk Rate Avg** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Bwd Byts/b Avg** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Bwd Pkts/b Avg** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Bwd Blk Rate Avg** | 100.00% | 0.0000 | 0.0000 | 0.00 |
| **Fwd URG Flags** | 99.98% | 0.0002 | 0.0125 | 1.00 |
| **CWE Flag Count** | 99.98% | 0.0002 | 0.0125 | 1.00 |
| **FIN Flag Cnt** | 99.07% | 0.0093 | 0.0962 | 1.00 |
| **Fwd PSH Flags** | 95.57% | 0.0443 | 0.2057 | 1.00 |
| **SYN Flag Cnt** | 95.57% | 0.0443 | 0.2057 | 1.00 |
| **URG Flag Count** | 95.04% | 0.0496 | 0.2171 | 1.00 |
| **Active Std** | 93.02% | 79713.4110 | 1405899.1148 | 75232413.85 |
| **Idle Std** | 92.04% | 318900.1242 | 156132972.3945 | 262247866338.60 |
| **Active Mean** | 88.53% | 159316.6603 | 2326097.4351 | 114000000.00 |
| **Active Max** | 88.53% | 246175.6506 | 3088544.8879 | 114000000.00 |
| **Active Min** | 88.53% | 106976.5804 | 1963615.8063 | 114000000.00 |
| **Idle Mean** | 84.71% | 5506834.1365 | 243156101.3885 | 395571421052.63 |
| **Idle Max** | 84.71% | 5913347.2546 | 577152883.5864 | 979781000000.00 |
| **Idle Min** | 84.71% | 5165902.7433 | 59433501.7327 | 239934000000.00 |
| **RST Flag Cnt** | 84.04% | 0.1596 | 0.3662 | 1.00 |
| **ECE Flag Count** | 84.04% | 0.1596 | 0.3662 | 1.00 |

## 2. Feature Numerical Distributions (Active Features)
*(Features with <75% zeros. These are the core behavioral indicators.)*

| Canonical Feature | Zero % | Global Min | Global Mean | Std Dev | Global Max |
|---|---|---|---|---|---|
| **Pkt Len Min** | 74.07% | 0.00 | 10.9426 | 22.6194 | 1460.00 |
| **Bwd Packet Length Min** | 70.59% | 0.00 | 28.6418 | 54.2579 | 2896.00 |
| **Fwd Packet Length Min** | 69.84% | 0.00 | 12.2101 | 32.3711 | 2325.00 |
| **ACK Flag Cnt** | 67.07% | 0.00 | 0.3293 | 0.4699 | 1.00 |
| **Bwd IAT Std** | 65.59% | 0.00 | 945434.6476 | 3951530.6488 | 84837189.51 |
| **Bwd Packet Length Std** | 64.07% | 0.00 | 161.8218 | 381.4095 | 22448.41 |
| **PSH Flag Cnt** | 62.19% | 0.00 | 0.3781 | 0.4849 | 1.00 |
| **Bwd IAT Min** | 58.81% | 0.00 | 391613.4117 | 4771829.6560 | 120000000.00 |
| **Fwd Packet Length Std** | 58.17% | 0.00 | 70.5547 | 152.5977 | 18401.58 |
| **Bwd IAT Tot** | 55.54% | 0.00 | 7938372.1103 | 26322113.5902 | 120000000.00 |
| **Bwd IAT Mean** | 55.54% | 0.00 | 969953.9884 | 5281306.8118 | 120000000.00 |
| **Bwd IAT Max** | 55.54% | 0.00 | 2920577.7309 | 11560018.0502 | 120000000.00 |
| **Fwd IAT Std** | 55.45% | 0.00 | 1679746.9733 | 312030400.0994 | 474354474600.91 |
| **Fwd Act Data Pkts** | 53.44% | 0.00 | 19.8953 | 1519.9166 | 309628.00 |
| **Down/Up Ratio** | 49.96% | 0.00 | 0.5242 | 0.9587 | 311.00 |
| **Min Packet Length** | 47.48% | 0.00 | 16.4345 | 25.2377 | 1448.00 |
| **Flow IAT Std** | 46.31% | 0.00 | 1519644.5834 | 312017522.8767 | 474354474600.91 |
| **TotLen Bwd Pkts** | 37.01% | 0.00 | 4730.9314 | 234465.8490 | 156360426.00 |
| **Bwd Seg Size Avg** | 37.01% | 0.00 | 113.0759 | 164.1056 | 33879.28 |
| **Bwd Pkt Len Max** | 35.22% | 0.00 | 427.4676 | 898.6086 | 65160.00 |
| **Bwd Packet Length Mean** | 35.22% | 0.00 | 141.7154 | 286.4124 | 33879.28 |
| **Subflow Bwd Bytes** | 35.22% | 0.00 | 6428.3423 | 898497.5413 | 655453030.00 |
| **act_data_pkt_fwd** | 34.02% | 0.00 | 5.4182 | 636.4256 | 213557.00 |
| **TotLen Fwd Pkts** | 31.00% | 0.00 | 973.0373 | 62169.0567 | 144391846.00 |
| **Fwd Seg Size Avg** | 31.00% | 0.00 | 50.3127 | 60.5056 | 16529.31 |
| **Pkt Len Max** | 30.96% | 0.00 | 389.3461 | 514.1581 | 65160.00 |
| **Pkt Size Avg** | 30.96% | 0.00 | 89.5404 | 108.2233 | 17478.41 |
| **Packet Length Std** | 30.75% | 0.00 | 147.2320 | 292.5277 | 22788.29 |
| **Pkt Len Var** | 30.75% | 0.00 | 107245.6945 | 683148.5091 | 519000000.00 |
| **Fwd Packet Length Max** | 28.75% | 0.00 | 201.7774 | 393.4730 | 64440.00 |
| **Fwd Packet Length Mean** | 28.75% | 0.00 | 51.4842 | 90.9249 | 16529.31 |
| **Subflow Fwd Bytes** | 28.75% | 0.00 | 910.1158 | 57496.9239 | 144391846.00 |
| **Fwd IAT Min** | 28.69% | 0.00 | 2762499.3131 | 13291578.0989 | 120000000.00 |
| **Packet Length Mean** | 28.24% | 0.00 | 91.6315 | 155.3690 | 17344.98 |
| **Flow Bytes/s** | 28.06% | 0.00 | 441206.8152 | 10581569.9970 | 2071000000.00 |
| **Fwd IAT Total** | 27.82% | 0.00 | 12282393.7105 | 31246627.3361 | 120000000.00 |
| **Fwd IAT Mean** | 27.82% | 0.00 | 3572474.9772 | 13418577.9709 | 120000000.00 |
| **Fwd IAT Max** | 27.82% | 0.00 | 6853074.6351 | 577176485.3047 | 979781000000.00 |
| **Total Length of Bwd Packets** | 25.00% | 0.00 | 16162.6425 | 2263087.6520 | 655453030.00 |
| **Avg Bwd Segment Size** | 25.00% | 0.00 | 305.9493 | 605.2567 | 5800.50 |
| **Bwd Header Length** | 24.14% | 0.00 | 149.7999 | 8269.9437 | 5838440.00 |
| **Bwd Pkts/s** | 24.10% | 0.00 | 14080.4211 | 86591.0934 | 2000000.00 |
| **Tot Bwd Pkts** | 24.08% | 0.00 | 6.9187 | 413.0685 | 291922.00 |
| **Subflow Bwd Pkts** | 24.08% | 0.00 | 6.9187 | 413.0685 | 291922.00 |
| **Init_Win_bytes_backward** | 19.57% | 0.00 | 4054.8888 | 11719.9021 | 65535.00 |
| **Total Length of Fwd Packets** | 15.87% | 0.00 | 549.3024 | 9993.5875 | 12900000.00 |
| **Avg Fwd Segment Size** | 15.87% | 0.00 | 58.2019 | 186.0911 | 5940.86 |
| **Init Bwd Win Byts** | 13.97% | 0.00 | 17682.2685 | 26572.6963 | 65535.00 |
| **Max Packet Length** | 12.62% | 0.00 | 950.4024 | 2028.2288 | 24820.00 |
| **Average Packet Size** | 12.62% | 0.00 | 191.9837 | 331.8603 | 3893.33 |
| **Init_Win_bytes_forward** | 5.45% | 0.00 | 10815.4417 | 16635.1957 | 65535.00 |
| **Flow IAT Min** | 5.03% | 0.00 | 2560498.2769 | 12796600.2841 | 120000000.00 |
| **Src Port** | 1.81% | 0.00 | 45276.9292 | 21120.9507 | 65535.00 |
| **Fwd Seg Size Min** | 1.47% | 0.00 | 17.9927 | 7.6938 | 56.00 |
| **Fwd Header Len** | 1.26% | 0.00 | 253.2443 | 12827.2347 | 4644908.00 |
| **Destination Port** | 1.26% | 0.00 | 9001.8355 | 18832.7922 | 65535.00 |
| **Init Fwd Win Byts** | 0.66% | 0.00 | 12088.3500 | 17963.8819 | 65535.00 |
| **Fwd Packets/s** | 0.52% | 0.00 | 40710.3441 | 218956.4803 | 6000000.00 |
| **Flow Duration** | 0.52% | 0.00 | 12574927.5564 | 31326506.9394 | 120000000.00 |
| **Flow IAT Mean** | 0.52% | 0.00 | 3100203.6651 | 12866878.3201 | 120000000.00 |
| **Flow IAT Max** | 0.52% | 0.00 | 7038239.7171 | 577179681.8387 | 979781000000.00 |
| **min_seg_size_forward** | 0.06% | 0.00 | 26.1156 | 6.5771 | 138.00 |
| **Fwd Header Length.1** | 0.06% | 0.00 | 228.6056 | 15673.1473 | 4644908.00 |
| **Total Fwd Packets** | 0.00% | 1.00 | 21.4288 | 1433.0920 | 309629.00 |
| **Flow Pkts/s** | 0.00% | 0.02 | 55076.0769 | 263250.8922 | 6000000.00 |
| **Subflow Fwd Packets** | 0.00% | 1.00 | 21.4288 | 1433.0920 | 309629.00 |

## Phase 4 Summary & Preprocessing Readiness
1. **Extreme Sparsity:** Several features are effectively empty (e.g., `Bwd PSH Flags`, `Fwd URG Flags` are 99.99%+ zeros). These should be heavily scrutinized during feature selection; keeping them inflates dimensionality for XGBoost without providing information gain.
2. **Massive Variance & Outliers:** Time-based metrics (like `Flow IAT Max` or `Flow Duration`) and Byte-based metrics (`Flow Bytes/s`) have astronomical Standard Deviations relative to their Means. This definitively proves the presence of **extreme heavy-tail outliers**.
3. **Scaling Requirements:** Because of the heavy outliers, standard normalization (`Z-score / StandardScaler`) will compress 99% of normal data into a tiny band around 0, heavily skewing the models. **RobustScaler** (using medians and quantiles) or **Log Transform** is strongly recommended for these specific features before training.
