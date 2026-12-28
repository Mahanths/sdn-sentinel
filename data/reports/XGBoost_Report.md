# XGBoost Training Report
Generated at: 2026-07-24 08:25:54

## Dataset & Architecture
- **Training Rows:** 3,200,000
- **Validation Rows:** 800,000
- **Input Features:** 41 (40 Network + 1 IF Anomaly Score)

## Class Balance (Training Set)
- **BENIGN (0):** 1,600,000
- **ATTACK (1):** 1,600,000

## Validation Metrics
- **Accuracy:** 0.9534
- **Precision:** 0.9878
- **Recall:** 0.9182
- **F1-Score:** 0.9517
- **ROC-AUC:** 0.9845

## Confusion Matrix
```text
TN: 395,480 | FP: 4,520
FN: 32,733 | TP: 367,267
```

## Top 10 Feature Importances
- `Fwd Pkt Len Max`: 0.2580
- `Fwd IAT Tot`: 0.1439
- `Fwd Pkt Len Mean`: 0.1240
- `Bwd Pkt Len Min`: 0.1135
- `TotLen Fwd Pkts`: 0.0959
- `Pkt Len Mean`: 0.0470
- `Fwd IAT Std`: 0.0242
- `Bwd Pkts/s`: 0.0230
- `Fwd Pkt Len Min`: 0.0191
- `Flow IAT Mean`: 0.0150

## Model Artifacts
- **Path:** `/home/mahanth-s/sdnproject/data/models/XGBoost_v3.pkl`
- **SHA-256 Hash:** `ebca79bed0dd07a28d29ca6e572cbbe8fd6710500355e202f17422ddaedb809e`