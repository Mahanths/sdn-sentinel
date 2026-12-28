# Phase 2: Dataset Integrity Verification

*(Analysis performed using aligned canonical features from Phase 1.6)*

## 1. Global Flow Integrity
| File | Total Rows | Exact Duplicates | Empty Flows |
|---|---|---|---|
| Tuesday-WorkingHours.pcap_ISCX.csv | 445909 | 24065 | 0 |
| Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv | 613104 | 6121 | 0 |
| Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv | 286467 | 72353 | 0 |
| Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv | 288602 | 35630 | 0 |
| Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv | 7948748 | 2 | 0 |
| Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv | 331125 | 92 | 0 |
| Friday-02-03-2018_TrafficForML_CICFlowMeter.csv | 1048575 | 5450 | 0 |
| Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv | 1048575 | 3278 | 0 |
| Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv | 1048575 | 17557 | 0 |
| Monday-WorkingHours.pcap_ISCX.csv | 529918 | 26935 | 0 |
| Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv | 170366 | 6066 | 0 |
| Friday-WorkingHours-Morning.pcap_ISCX.csv | 191033 | 6888 | 0 |
| Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv | 225745 | 2633 | 0 |
| Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv | 1048575 | 2421 | 0 |
| Friday-23-02-2018_TrafficForML_CICFlowMeter.csv | 1048575 | 2614 | 0 |
| Friday-16-02-2018_TrafficForML_CICFlowMeter.csv | 1048575 | 147543 | 0 |
| Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv | 1048575 | 225628 | 0 |
| Wednesday-workingHours.pcap_ISCX.csv | 692703 | 81909 | 0 |

**Total Duplicates across dataset:** 667185 (3.50% of 19063745 flows)

## 2. Feature Defects
The following tables aggregate feature-level defects across all files.

### Missing, Infinite, & Type Error Values (NaN/Inf)
| Canonical Feature | Total NaNs | Total Infs | Type Errors | % Invalid |
|---|---|---|---|---|
| **Destination Port** | 0 | 0 | 59 | 0.0003% |
| **Flow Duration** | 0 | 0 | 59 | 0.0003% |
| **Total Fwd Packets** | 0 | 0 | 59 | 0.0003% |
| **Tot Bwd Pkts** | 0 | 0 | 59 | 0.0003% |
| **Fwd Packet Length Max** | 0 | 0 | 59 | 0.0003% |
| **Fwd Packet Length Min** | 0 | 0 | 59 | 0.0003% |
| **Fwd Packet Length Mean** | 0 | 0 | 59 | 0.0003% |
| **Fwd Packet Length Std** | 0 | 0 | 59 | 0.0003% |
| **Bwd Pkt Len Max** | 0 | 0 | 59 | 0.0003% |
| **Bwd Packet Length Min** | 0 | 0 | 59 | 0.0003% |
| **Bwd Packet Length Mean** | 0 | 0 | 59 | 0.0003% |
| **Bwd Packet Length Std** | 0 | 0 | 59 | 0.0003% |
| **Flow Bytes/s** | 61079 | 37548 | 59 | 0.5177% |
| **Flow Pkts/s** | 0 | 98627 | 59 | 0.5177% |
| **Flow IAT Mean** | 0 | 0 | 59 | 0.0003% |
| **Flow IAT Std** | 0 | 0 | 59 | 0.0003% |
| **Flow IAT Max** | 0 | 0 | 59 | 0.0003% |
| **Flow IAT Min** | 0 | 0 | 59 | 0.0003% |
| **Fwd IAT Total** | 0 | 0 | 59 | 0.0003% |
| **Fwd IAT Mean** | 0 | 0 | 59 | 0.0003% |
| **Fwd IAT Std** | 0 | 0 | 59 | 0.0003% |
| **Fwd IAT Max** | 0 | 0 | 59 | 0.0003% |
| **Fwd IAT Min** | 0 | 0 | 59 | 0.0003% |
| **Bwd IAT Tot** | 0 | 0 | 59 | 0.0003% |
| **Bwd IAT Mean** | 0 | 0 | 59 | 0.0003% |
| **Bwd IAT Std** | 0 | 0 | 59 | 0.0003% |
| **Bwd IAT Max** | 0 | 0 | 59 | 0.0003% |
| **Bwd IAT Min** | 0 | 0 | 59 | 0.0003% |
| **Fwd PSH Flags** | 0 | 0 | 59 | 0.0003% |
| **Bwd PSH Flags** | 0 | 0 | 59 | 0.0003% |
| **Fwd URG Flags** | 0 | 0 | 59 | 0.0003% |
| **Bwd URG Flags** | 0 | 0 | 59 | 0.0003% |
| **Fwd Header Len** | 0 | 0 | 59 | 0.0003% |
| **Bwd Header Length** | 0 | 0 | 59 | 0.0003% |
| **Fwd Packets/s** | 0 | 0 | 59 | 0.0003% |
| **Bwd Pkts/s** | 0 | 0 | 59 | 0.0003% |
| **Packet Length Mean** | 0 | 0 | 59 | 0.0003% |
| **Packet Length Std** | 0 | 0 | 59 | 0.0003% |
| **Pkt Len Var** | 0 | 0 | 59 | 0.0003% |
| **FIN Flag Cnt** | 0 | 0 | 59 | 0.0003% |
| **SYN Flag Cnt** | 0 | 0 | 59 | 0.0003% |
| **RST Flag Cnt** | 0 | 0 | 59 | 0.0003% |
| **PSH Flag Cnt** | 0 | 0 | 59 | 0.0003% |
| **ACK Flag Cnt** | 0 | 0 | 59 | 0.0003% |
| **URG Flag Count** | 0 | 0 | 59 | 0.0003% |
| **CWE Flag Count** | 0 | 0 | 59 | 0.0003% |
| **ECE Flag Count** | 0 | 0 | 59 | 0.0003% |
| **Down/Up Ratio** | 0 | 0 | 59 | 0.0003% |
| **Subflow Fwd Packets** | 0 | 0 | 59 | 0.0003% |
| **Subflow Fwd Bytes** | 0 | 0 | 59 | 0.0003% |
| **Subflow Bwd Pkts** | 0 | 0 | 59 | 0.0003% |
| **Subflow Bwd Bytes** | 0 | 0 | 59 | 0.0003% |
| **Active Mean** | 0 | 0 | 59 | 0.0003% |
| **Active Std** | 0 | 0 | 59 | 0.0003% |
| **Active Max** | 0 | 0 | 59 | 0.0003% |
| **Active Min** | 0 | 0 | 59 | 0.0003% |
| **Idle Mean** | 0 | 0 | 59 | 0.0003% |
| **Idle Std** | 0 | 0 | 59 | 0.0003% |
| **Idle Max** | 0 | 0 | 59 | 0.0003% |
| **Idle Min** | 0 | 0 | 59 | 0.0003% |
| **TotLen Fwd Pkts** | 0 | 0 | 59 | 0.0003% |
| **TotLen Bwd Pkts** | 0 | 0 | 59 | 0.0003% |
| **Pkt Len Min** | 0 | 0 | 59 | 0.0003% |
| **Pkt Len Max** | 0 | 0 | 59 | 0.0003% |
| **Pkt Size Avg** | 0 | 0 | 59 | 0.0003% |
| **Fwd Seg Size Avg** | 0 | 0 | 59 | 0.0003% |
| **Bwd Seg Size Avg** | 0 | 0 | 59 | 0.0003% |
| **Fwd Byts/b Avg** | 0 | 0 | 59 | 0.0003% |
| **Fwd Pkts/b Avg** | 0 | 0 | 59 | 0.0003% |
| **Fwd Blk Rate Avg** | 0 | 0 | 59 | 0.0003% |
| **Bwd Byts/b Avg** | 0 | 0 | 59 | 0.0003% |
| **Bwd Pkts/b Avg** | 0 | 0 | 59 | 0.0003% |
| **Bwd Blk Rate Avg** | 0 | 0 | 59 | 0.0003% |
| **Init Fwd Win Byts** | 0 | 0 | 59 | 0.0003% |
| **Init Bwd Win Byts** | 0 | 0 | 59 | 0.0003% |
| **Fwd Act Data Pkts** | 0 | 0 | 59 | 0.0003% |
| **Fwd Seg Size Min** | 0 | 0 | 59 | 0.0003% |
| **Flow ID** | 0 | 0 | 7948748 | 41.6956% |
| **Src IP** | 0 | 0 | 7948748 | 41.6956% |
| **Dst IP** | 0 | 0 | 7948748 | 41.6956% |

### Negative Values (Possible Logic Errors)
*(Usually, time durations and packet sizes cannot be negative)*

| Canonical Feature | Negative Values | % of Dataset |
|---|---|---|
| **Flow Duration** | 129 | 0.0007% |
| **Flow Bytes/s** | 85 | 0.0004% |
| **Flow Pkts/s** | 129 | 0.0007% |
| **Flow IAT Mean** | 129 | 0.0007% |
| **Flow IAT Max** | 118 | 0.0006% |
| **Flow IAT Min** | 2906 | 0.0152% |
| **Fwd IAT Total** | 14 | 0.0001% |
| **Fwd IAT Mean** | 14 | 0.0001% |
| **Fwd IAT Max** | 3 | 0.0000% |
| **Fwd IAT Min** | 32 | 0.0002% |
| **Fwd Header Len** | 35 | 0.0002% |
| **Bwd Header Length** | 22 | 0.0001% |
| **Fwd Header Length.1** | 35 | 0.0002% |
| **Init_Win_bytes_forward** | 1001189 | 5.2518% |
| **Init_Win_bytes_backward** | 1441552 | 7.5617% |
| **min_seg_size_forward** | 35 | 0.0002% |
| **Init Fwd Win Byts** | 4432608 | 23.2515% |
| **Init Bwd Win Byts** | 8255549 | 43.3050% |

### Constant Features (Zero Variance)
*(Features that have the exact same value for every single row in a file are useless for ML)*

| Canonical Feature | Files where Constant | % Zeros Globally |
|---|---|---|
| **Bwd PSH Flags** | 18 out of 18 | 100.00% |
| **Fwd URG Flags** | 15 out of 18 | 99.98% |
| **Bwd URG Flags** | 18 out of 18 | 100.00% |
| **CWE Flag Count** | 15 out of 18 | 99.98% |
| **Fwd Avg Bytes/Bulk** | 8 out of 8 | 14.85% |
| **Fwd Avg Packets/Bulk** | 8 out of 8 | 14.85% |
| **Fwd Avg Bulk Rate** | 8 out of 8 | 14.85% |
| **Bwd Avg Bytes/Bulk** | 8 out of 8 | 14.85% |
| **Bwd Avg Packets/Bulk** | 8 out of 8 | 14.85% |
| **Bwd Avg Bulk Rate** | 8 out of 8 | 14.85% |
| **Fwd Byts/b Avg** | 10 out of 10 | 85.15% |
| **Fwd Pkts/b Avg** | 10 out of 10 | 85.15% |
| **Fwd Blk Rate Avg** | 10 out of 10 | 85.15% |
| **Bwd Byts/b Avg** | 10 out of 10 | 85.15% |
| **Bwd Pkts/b Avg** | 10 out of 10 | 85.15% |
| **Bwd Blk Rate Avg** | 10 out of 10 | 85.15% |

## Phase 2 Summary & Recommendations
1. **Duplicates:** Datasets contain exact duplicate rows which will artificially inflate ML performance metrics (Data Leakage) if split incorrectly into train/test sets. **Action:** Duplicates must be dropped during preprocessing.
2. **Missing/Infs/Type Errors:** Found features with NaN/Inf values or strings where numbers were expected. **Action:** Rows containing these must be dropped or imputed.
3. **Negative Values:** Identifies negative time/lengths which are physically impossible in PCAPs. **Action:** These rows are corrupted and should be dropped.
4. **Constant Features:** Features with zero variance provide no discriminatory power to Isolation Forest or XGBoost. **Action:** Constant features should be dropped.
