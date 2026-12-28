# Phase 8: Model Training & Artifact Generation

## 1. Training Overview
- **Total Flows Analyzed:** 953,187
- **Train/Test Split:** 80% / 20% (762,549 / 190,638)
- **Classification:** Binary (`0` = BENIGN, `1` = ATTACK)
- **Architecture:** `SDNPreprocessor` (40 features) ➔ `IsolationForest` (1 score) ➔ `XGBoost` (41 features)

## 2. Evaluation Metrics
| Metric | Value |
|---|---|
| **F1-Score** | 0.9727 |
| **Precision** | 0.9970 |
| **Recall** | 0.9495 |
| **ROC-AUC** | 0.9916 |
| **PR-AUC** | 0.9836 |
| **False Positive Rate (FPR)** | 0.0006 |
| **False Negative Rate (FNR)** | 0.0505 |

## 3. Confusion Matrix
| | Predicted Benign | Predicted Attack |
|---|---|---|
| **Actual Benign** | 157,495 (TN) | 95 (FP) |
| **Actual Attack** | 1,668 (FN) | 31,380 (TP) |

## 4. Isolation Forest Distribution
Normalized anomaly score distribution across classes (0.0 to 1.0, where 1.0 = highly anomalous):
- **Benign Traffic Mean Anomaly Score:** 0.2224 (Std: 0.1445)
- **Attack Traffic Mean Anomaly Score:** 0.2139 (Std: 0.1809)

## 5. Top 10 Feature Importances (XGBoost)
| Rank | Feature | Importance |
|---|---|---|
| 1 | Fwd Packet Length Max | 0.3369 |
| 2 | Fwd Seg Size Min | 0.0953 |
| 3 | Init Bwd Win Byts | 0.0900 |
| 4 | Bwd Packet Length Std | 0.0744 |
| 5 | TotLen Bwd Pkts | 0.0574 |
| 6 | Fwd Packet Length Std | 0.0502 |
| 7 | Pkt Len Var | 0.0483 |
| 8 | Fwd Packets/s | 0.0390 |
| 9 | Init Fwd Win Byts | 0.0322 |
| 10 | Fwd Header Len | 0.0208 |

## 6. Serialized Artifacts
The following deployment-ready artifacts have been saved to `ml_training_v2/models/`:
- `isolation_forest.pkl`
- `iso_score_scaler.pkl`
- `xgboost_model.json`
- `label_encoder.json`
- `training_metadata.json`
