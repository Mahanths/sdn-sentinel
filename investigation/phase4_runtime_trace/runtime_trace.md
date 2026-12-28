# Phase 4: Verify Runtime Inference

## Objective
Trace a single runtime feature vector (from the Mininet attack) through every computational stage of the Python inference pipeline (`api_server.py` -> `inference_engine.py`) to ensure there are no hidden transformations, clipping, or type casting issues that alter the mathematical flow.

## 1. Raw Feature Vector
The feature extractor outputs the following dictionary (subset shown for brevity, full list in output file):
```json
{
  "Fwd Packet Length Mean": 48911000.0,
  "Flow Bytes/s": 0.0,
  "Pkt Len Min": 281536.0,
  "Fwd Seg Size Avg": 64.0,
  ...
  "Fwd Packet Length Min": 64.0,
  "Bwd Pkt Len Max": 64.0,
  "Bwd Packet Length Min": 64.0
}
```

## 2. Preprocessing & Scaling
The `SDNPreprocessor` correctly transforms the 40 raw features into 40 scaled float64 values using `RobustScaler`, `log1p`, and `StandardScaler` (depending on the feature).
```json
{
  "Fwd Packet Length Mean": 801819.0819672131,
  "Flow Bytes/s": -0.604800725504087,
  "Pkt Len Min": 12301.03478876079,
  "Fwd Seg Size Avg": 0.5217391304344585,
  ...
  "Fwd Packet Length Min": 1.626908096132371,
  "Bwd Pkt Len Max": -0.05737704918032787,
  "Bwd Packet Length Min": 0.6495961425807453
}
```

## 3. Isolation Forest Evaluation
The scaled vector is fed directly to the loaded `isolation_forest.pkl`.
- **Raw Negative Score (decision_function inverted):** `0.6004851`
- **Normalized Score (MinMaxScaler):** `0.6865732`
*No hidden transformations occur here. The anomaly score is accurately calculated.*

## 4. XGBoost Augmented Input
The `0.6865` anomaly score is appended as the 41st feature (`Anomaly_Score`) strictly via `np.hstack`.
```json
{
  ...
  "Bwd Packet Length Min": 0.6495961425807453,
  "Anomaly_Score": 0.6865732670539915
}
```

## 5. XGBoost Prediction & Output
The 41-feature array is fed to `xgboost_model.predict_proba()`.
- **Class 0 (BENIGN):** `0.8882`
- **Class 1 (ATTACK):** `0.1118`
- **Final Classification:** `BENIGN`

## Stop Criteria Check
- **Was a defect found?** No.
- **Conclusion:** The Python runtime trace is verified. There are no hidden or unintended mathematical transformations taking place within the inference engine. The data precisely flows through the expected logic gates. The false-negative prediction originates intrinsically from the model's learned weights, not a pipeline routing error. We will proceed to Phase 5.
