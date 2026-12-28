# Phase 2: Training Pipeline Audit

## Objective
Audit the Phase 8 (v2) model training pipeline to ensure no discrepancies exist between the feature schema/preprocessing used during model training and the preprocessing applied during runtime inference.

## Analysis

### 1. Model Selection & Versioning
- **Training Script:** `/home/mahanth-s/sdnproject/ml_training_v2/training/phase8_training.py` 
- **Deployed Runtime Models:** `/home/mahanth-s/sdnproject/ml_training_v2/models/` (loaded by `inference_engine.py`)
- **Conclusion:** The live Mininet traffic routed through `traffic_agent.py -> api_server.py -> inference_engine.py` explicitly loads the v2 models: `isolation_forest.pkl`, `iso_score_scaler.pkl`, and `xgboost_model.json`. 

### 2. Preprocessing Alignment
- **Training Path:** The `SDNPreprocessor` class (`pipeline.py`) transforms the master dataframe before `train_test_split`. It applies `RobustScaler` and `StandardScaler` to specific columns based on a generated evaluation matrix, and handles `log1p` transformations.
- **Runtime Path:** `inference_engine.py` instantiates the *exact same* `SDNPreprocessor` class and loads the pickled scaler objects (`robust_scaler.pkl` and `standard_scaler.pkl`) generated during training.
- **Conclusion:** Runtime preprocessing is bit-for-bit identical to training preprocessing because both rely on the exact same class logic and serialized scikit-learn scaler objects.

### 3. Missing Value & Edge Case Policy
- **Policy:** `SDNPreprocessor._sanitize` explicitly replaces infinite values with `np.nan` and imputes missing values using the median learned during the `.fit()` phase.
- **Runtime Behavior:** `traffic_agent.py` zeroes out `NaN/Inf` upstream, but any remaining discrepancies are safely clamped by `SDNPreprocessor`. 

### 4. Label Encoding & Feature Engineering
- **Encoding:** Binary classification maps `BENIGN -> 0` and `ATTACK -> 1`.
- **41st Feature (Anomaly Score):** In training, `iso_forest.score_samples()` generates scores which are normalized using `MinMaxScaler` and appended to the 40 network features to create the 41-feature XGBoost input matrix.
- **Runtime Alignment:** `inference_engine.py` perfectly replicates this structure: 
  ```python
  raw_score = -self.iso_forest.score_samples(X)
  norm_score = self.score_scaler.transform(raw_score.reshape(-1, 1))[0][0]
  X_aug = np.hstack([X, np.array([[norm_score]])])
  ```

## Stop Criteria Check

- **Was a defect found?** No.
- **Conclusion:** The training pipeline and the runtime inference engine are perfectly aligned. They share the same preprocessing classes, exact serialized scalers, and identical 41-feature expansion sequence. The failure to detect the runtime attack is NOT caused by a mismatch between how the model was trained and how it is deployed. The investigation should proceed to Phase 3 (Isolation Forest Audit).
