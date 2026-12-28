# Phase 3: Isolation Forest Audit

## Objective
Determine exactly what anomaly score the Isolation Forest generates on the Mininet attack traffic versus normal training traffic, and identify why this score fails to trigger a detection.

## Analysis

### 1. Training Distribution Baseline
According to the Phase 8 Model Training Report (`Model_Training_Report.md`), the normalized anomaly scores (0.0 to 1.0) on the validation set were:
- **Benign Traffic Mean:** 0.2224 (Std: 0.1445)
- **Attack Traffic Mean:** 0.2139 (Std: 0.1809)

### 2. Runtime Evaluation (Python vs. Java)
We manually evaluated the Mininet feature vector using the deployed Phase 8 models (`isolation_forest.pkl`, `iso_score_scaler.pkl`) and `SDNPreprocessor`.

* **Python Inference Engine (api_server.py)**
  * **Normalized Score:** `0.6865`
  * **Evaluation:** This score is `+3.2` standard deviations above the Benign mean (0.2224). The Python pipeline **successfully** detects the Mininet attack as highly anomalous.
* **Java Inference Engine (telemetry-service)**
  * **Normalized Score:** `0.0207`
  * **Evaluation:** The Java engine fails entirely, outputting a score near zero. 

### 3. The Java Preprocessing Defect
The discrepancy between Python (0.68) and Java (0.02) is caused by a critical preprocessing mismatch in the V2 PMML pipeline.
- The `SDNPreprocessor` heavily relies on `RobustScaler` and `log1p` for the majority of the 40 features (as defined in `preprocessing_metadata.json`).
- The Java engine's `scaler_v2.json` ONLY contains `mean` and `scale` arrays for `StandardScaler`. The PMML export script entirely dropped the `RobustScaler` and `log1p` logic.
- **Result:** The Java PMML Isolation Forest receives wildly distorted data, destroying its ability to detect anomalies.

### 4. The XGBoost Override Defect
If the Python engine correctly scores the attack as highly anomalous (0.68), why is it still classified as Normal?
We fed the 0.68 anomaly score into the Python XGBoost classifier.
- **XGBoost Prediction:** `Benign (Confidence: 0.888)`
- **Reason:** XGBoost largely ignores the `Anomaly_Score`. The training report shows that `Anomaly_Score` is NOT in the top 10 important features. XGBoost's #1 feature is `Fwd Packet Length Max`. The Mininet attack uses standard 64-byte pings, which XGBoost associates with Benign traffic based on CIC-IDS dataset biases. XGBoost overrides the anomaly detector.

## Stop Criteria Check

- **Was a defect found?** Yes, two critical defects.
  1. **Java PMML Preprocessing Defect:** The Java pipeline lacks `RobustScaler` and `log1p`, causing the Isolation Forest to output garbage scores (0.02) for real attacks.
  2. **XGBoost Logic Defect:** Even when the Python pipeline correctly flags the attack as highly anomalous (0.68), XGBoost overrides it because it heavily weights standard packet lengths (64 bytes) over the anomaly score, resulting in a false negative.
- **Conclusion:** The investigation should proceed to Phase 4 (Verify Runtime Inference) to document exactly how these values cascade through the live pipeline.
