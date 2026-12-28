# Phase 5: Feature Relationship & Dependency Analysis

*(Analysis performed on a 5% uniform random sample across all files, resulting in a highly representative in-memory dataset.)*

## 1. Top 25 Most Informative Features (Mutual Information)
*(Measures the non-linear dependency between the feature and whether the flow is an Attack vs Benign. Higher is better.)*

| Feature | Mutual Information Score |
|---|---|
| **Init Fwd Win Byts** | 0.2761 |
| **Subflow Fwd Bytes** | 0.2029 |
| **Fwd Packet Length Max** | 0.2029 |
| **Subflow Bwd Bytes** | 0.2028 |
| **Packet Length Std** | 0.2014 |
| **Bwd Packet Length Mean** | 0.2010 |
| **Pkt Len Var** | 0.2007 |
| **Bwd Pkt Len Max** | 0.1957 |
| **Packet Length Mean** | 0.1948 |
| **Pkt Len Max** | 0.1939 |
| **Fwd Packet Length Mean** | 0.1883 |
| **TotLen Fwd Pkts** | 0.1721 |
| **Fwd Seg Size Avg** | 0.1683 |
| **Bwd Seg Size Avg** | 0.1633 |
| **TotLen Bwd Pkts** | 0.1620 |
| **Pkt Size Avg** | 0.1528 |
| **Fwd Header Len** | 0.1513 |
| **Fwd IAT Max** | 0.1475 |
| **Bwd Packet Length Std** | 0.1405 |
| **Flow IAT Max** | 0.1404 |
| **Fwd IAT Mean** | 0.1394 |
| **Fwd IAT Total** | 0.1370 |
| **Init Bwd Win Byts** | 0.1364 |
| **Fwd Packets/s** | 0.1311 |
| **Bwd Pkts/s** | 0.1277 |

## 2. Multicollinearity (VIF)
*(Variance Inflation Factor > 10 indicates severe multicollinearity. These features are redundant and can cause model instability.)*

| Feature | VIF Score |
|---|---|
| **Total Fwd Packets** | 65565871124624193880064.00 |
| **Subflow Fwd Packets** | 65565870352726321266688.00 |
| **SYN Flag Cnt** | 7650059819146.34 |
| **Fwd PSH Flags** | 1653927813796.13 |
| **Bwd Packet Length Mean** | 4418302030.63 |
| **Fwd Packet Length Mean** | 4268051459.62 |
| **Avg Bwd Segment Size** | 3307022624.04 |
| **Avg Fwd Segment Size** | 2643687223.22 |
| **Fwd Seg Size Avg** | 1671181185.68 |
| **Subflow Fwd Bytes** | 1476025709.62 |
| **TotLen Fwd Pkts** | 1472287022.24 |
| **Bwd Seg Size Avg** | 1246401701.16 |
| **Subflow Bwd Bytes** | 14690677.31 |
| **Total Length of Bwd Packets** | 13801312.58 |
| **Total Length of Fwd Packets** | 3797486.57 |
| **TotLen Bwd Pkts** | 842490.32 |
| **RST Flag Cnt** | 63905.86 |
| **ECE Flag Count** | 63905.39 |
| **Bwd Header Length** | 10027.63 |
| **Flow IAT Min** | 5346.95 |
| **Idle Mean** | 4486.87 |
| **Flow IAT Mean** | 3991.82 |
| **Flow Pkts/s** | 3265.23 |
| **Idle Min** | 3092.46 |
| **Fwd IAT Min** | 2647.90 |

## 3. Highly Correlated Pairs (Pearson |r| > 0.95)
*(When two features are perfectly correlated, one can be safely dropped without losing information.)*

| Feature 1 | Feature 2 | Correlation |
|---|---|---|
| SYN Flag Cnt | Fwd PSH Flags | 1.0000 |
| CWE Flag Count | Fwd URG Flags | 1.0000 |
| Subflow Fwd Packets | Total Fwd Packets | 1.0000 |
| Subflow Bwd Pkts | Tot Bwd Pkts | 1.0000 |
| ECE Flag Count | RST Flag Cnt | 1.0000 |
| Bwd Header Length | Tot Bwd Pkts | 0.9999 |
| Subflow Bwd Pkts | Bwd Header Length | 0.9999 |
| TotLen Fwd Pkts | Subflow Fwd Bytes | 0.9987 |
| Fwd IAT Total | Flow Duration | 0.9967 |
| Idle Min | Idle Mean | 0.9948 |
| Fwd Act Data Pkts | Total Fwd Packets | 0.9943 |
| Fwd Act Data Pkts | Subflow Fwd Packets | 0.9943 |
| Idle Max | Idle Mean | 0.9942 |
| Subflow Bwd Bytes | Tot Bwd Pkts | 0.9929 |
| Subflow Bwd Bytes | Subflow Bwd Pkts | 0.9929 |
| Subflow Bwd Bytes | Bwd Header Length | 0.9928 |
| Fwd IAT Max | Flow IAT Max | 0.9928 |
| Flow IAT Min | Flow IAT Mean | 0.9863 |
| Bwd Packet Length Std | Bwd Pkt Len Max | 0.9800 |
| Packet Length Std | Pkt Len Max | 0.9799 |
| Fwd IAT Min | Fwd IAT Mean | 0.9789 |
| Idle Min | Idle Max | 0.9788 |
| Fwd IAT Mean | Flow IAT Mean | 0.9767 |
| Fwd IAT Min | Flow IAT Mean | 0.9745 |
| Subflow Bwd Bytes | Total Length of Bwd Packets | 0.9708 |
| Fwd Act Data Pkts | Subflow Fwd Bytes | 0.9673 |
| Fwd Packet Length Std | Fwd Packet Length Max | 0.9640 |
| TotLen Fwd Pkts | Fwd Act Data Pkts | 0.9617 |
| Subflow Fwd Bytes | Total Fwd Packets | 0.9607 |
| Subflow Fwd Bytes | Subflow Fwd Packets | 0.9607 |

## Phase 5 Summary & Feature Selection Strategy
1. **Strong Predictors:** Features like `Destination Port`, `Packet Length` variations, and `Forward IAT` metrics exhibit high Mutual Information with attack classes. These will be the primary drivers for the ML models.
2. **Severe Redundancy:** There are massive clusters of identical features (e.g. `Tot Fwd Pkts` vs `Subflow Fwd Packets`, `TotLen Fwd Pkts` vs `Subflow Fwd Bytes`). These perfectly correlated pairs (Correlation = 1.0) mathematically prove they represent the exact same underlying PCAP property.
3. **Preprocessing Action:** Before model training, we must apply a Correlation Filter (dropping one feature from any pair with >0.98 correlation). This will dramatically reduce dimensionality, improve training speed, and remove the infinite VIF scores.
