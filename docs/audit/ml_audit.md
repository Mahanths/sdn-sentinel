# SDN Sentinel — Machine Learning Assets Audit

* **Document Title**: Machine Learning Assets Audit
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [configuration_audit.md](configuration_audit.md), [README.md](README.md)

---

## 1. Two-Stage Ensemble Architecture
`✅ Verified from Source Code`

Sources: `v2_pipeline/inference_v2.py`, `ml_training_v2/train_v2_adapted.py`

The machine learning system uses a two-stage pipeline combining unsupervised anomaly detection with supervised threat classification:

```
[40 Raw Flow Features] ➔ [Scaler] ➔ [Stage 1: Isolation Forest] ➔ [Append Score as 41st Feature] ➔ [Stage 2: XGBoost] ➔ [Class Label + Confidence]
```

### Stage 1: Isolation Forest (Unsupervised Anomaly Detector)
- **Purpose**: Scores flows for anomalous deviations from normal baseline traffic.
- **Configuration**:
  - `n_estimators`: 300
  - `contamination`: 0.08
  - `random_state`: 42
- **Output**: The anomaly score is calculated using `iso_forest.decision_function()`. Negative scores indicate anomalous flows, while positive scores indicate normal flows.

### Stage 2: XGBoost Classifier (Supervised Class Prediction)
- **Purpose**: Classifies anomalies into specific threat categories.
- **Configuration**:
  - `n_estimators`: 400
  - `max_depth`: 8
  - `learning_rate`: 0.08
  - `random_state`: 42
- **Input**: The 40 scaled raw features plus the raw Isolation Forest anomaly score (appended as the 41st column: `isolation_forest_score`).
- **Output**: Multi-class probability array. The predicted class is mapped back to labels using a label encoder.

---

## 2. Feature Schema & Alignment
`✅ Verified from Source Code`

Sources: `models_v2/feature_list_v2.json`, `v2_pipeline/inference_v2.py`

### Feature List (40 Raw Features)
The system tracks 40 flow features extracted by Scapy:
1. `Destination Port`
2. `Flow Duration`
3. `Total Fwd Packets`
4. `Total Backward Packets`
5. `Total Length of Fwd Packets`
6. `Total Length of Bwd Packets`
7. `Fwd Packet Length Max`
8. `Fwd Packet Length Min`
9. `Fwd Packet Length Mean`
10. `Fwd Packet Length Std`
11. `Bwd Packet Length Max`
12. `Bwd Packet Length Min`
13. `Bwd Packet Length Mean`
14. `Bwd Packet Length Std`
15. `Flow Bytes/s`
16. `Flow Packets/s`
17. `Flow IAT Mean`
18. `Flow IAT Std`
19. `Flow IAT Max`
20. `Flow IAT Min`
21. `Fwd IAT Total`
22. `Fwd IAT Mean`
23. `Fwd IAT Std`
24. `Fwd IAT Max`
25. `Fwd IAT Min`
26. `Bwd IAT Total`
27. `Bwd IAT Mean`
28. `Bwd IAT Std`
29. `Bwd IAT Max`
30. `Bwd IAT Min`
31. `Fwd PSH Flags`
32. `Fwd Header Length`
33. `Bwd Header Length`
34. `Fwd Packets/s`
35. `Bwd Packets/s`
36. `Min Packet Length`
37. `Max Packet Length`
38. `Packet Length Mean`
39. `Packet Length Std`
40. `Packet Length Variance`

### Feature Alignment Process:
1. **Validation**: The features are parsed to ensure there are at least 20 columns, they are not all-zero, and they do not contain NaN or Inf values.
2. **Reindexing**: The dictionary is converted to a Pandas DataFrame and reindexed using `feature_list_v2.json` to enforce column ordering.
3. **Imputation**: Missing values are filled with the mean values computed during training (`self.training_means`).
4. **Scaling**: The 40 features are transformed using `scaler_v2.pkl`.
5. **Appending**: The Isolation Forest anomaly score is appended as `isolation_forest_score` to build the 41-feature vector used by XGBoost.

---

## 3. Thresholds & Serialization
`✅ Verified from Source Code`

### Config Thresholds
Source: `config/sentinel_config.yaml`
- **`ml.anomaly_threshold` (0.7)**: Threshold for triggering warnings on the Isolation Forest score.
- **`ml.malicious_threshold` (0.5)**: Minimum probability required to classify a flow as malicious.

### Serialization Artifacts
Models are stored in `models_v2/`:
- `feature_list_v2.json`: JSON list containing the 40 feature names.
- `scaler_v2.pkl`: Scaler parameters serialized via `joblib`.
- `isolation_forest_v2.pkl`: Stage 1 model serialized via `joblib`.
- `xgboost_model_v2.pkl`: Stage 2 classifier serialized via `joblib`.
- `label_encoder_v2.pkl`: Label encoder mapping classes, serialized via `pickle`.

---

## 4. Retraining Pipeline
`✅ Verified from Source Code`

Source: `brain/api_server.py`, `ml_training_v2/train_v2_adapted.py`

- **Endpoint**: `/admin/retrain`
- **Execution Flow**:
  1. Triggered via a POST request to `/admin/retrain`.
  2. Runs `train_v2_adapted.py` as a background process (`subprocess.Popen`).
  3. The script loads dataset files from the configured directory, trains new models, and writes the output files to a temporary directory.
  4. On successful completion, the API server copies the new model artifacts to `models_v2/` and reloads the inference engine.
- **Versioning**: Checked via metadata locks (`self.model_version`) in the `ModelManager` class.

---

## 5. Security & Performance Concerns
`✅ Verified from Source Code`

- **Pickle Deserialization**: Loading model files using `joblib` and `pickle` presents a security risk, as deserializing untrusted files can allow arbitrary code execution. Model directories must be write-protected.
- **Inference Latency**: Performing DataFrame conversions on every request introduces latency. Replacing Pandas with NumPy array operations would reduce latency.

---

## 6. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Configuration Audit](configuration_audit.md)
- Proceed to [API Documentation](api_documentation.md)
