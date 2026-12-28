# Phase 7: XGBoost Audit & SHAP Analysis

## Objective
Generate a SHAP (SHapley Additive exPlanations) analysis to decompose the exact decision path of the XGBoost model. This quantifies precisely why the Mininet runtime ping flood is classified as Normal, evaluating the exact contribution of the `Anomaly_Score` relative to other features.

## Analysis

We extracted the SHAP values using `xgboost`'s built-in `pred_contribs` functionality for the exact feature vector scaled by the Python pipeline (where the Isolation Forest successfully flagged the flow with an Anomaly Score of 0.6865).

### 1. Base Expected Value
The baseline log-odds for the XGBoost model across the training dataset is **-1.6830** (which corresponds to an ~84% baseline probability of being BENIGN). This indicates the dataset is highly imbalanced toward Benign traffic, meaning a flow must accumulate significant positive SHAP evidence to be classified as an Attack.

### 2. Feature Contributions (Log-Odds)
The sum of all feature contributions for this flow is **-0.3898**. 
When added to the baseline (-1.6830), the final log-odds is **-2.0728**, resulting in the final prediction of `P(Attack) = 0.1118` / `P(Benign) = 0.8882`.

**Top Features Pushing toward BENIGN (Negative SHAP):**
1. `Init Fwd Win Byts`: **-1.5172** (Raw: 0.0)
2. `Bwd IAT Max`: **-0.3854**
3. `Fwd Packets/s`: **-0.2866**
4. `Pkt Size Avg`: **-0.2819**
5. `Fwd Packet Length Min`: **-0.2498**
6. ...
7. `Anomaly_Score`: **-0.1904** (Raw: 0.6865)

**Top Features Pushing toward ATTACK (Positive SHAP):**
1. `Fwd Packet Length Max`: **+1.2675** (Raw: 64.0)
2. `Fwd Seg Size Min`: **+1.0571** (Raw: 64.0)
3. `Fwd Header Len`: **+0.3594**
4. `Pkt Len Min`: **+0.2731**
5. `Fwd Packet Length Mean`: **+0.2645**

### 3. Interpretation of Anomaly Score
- The `Anomaly_Score` of 0.6865 contributed **-0.1904** to the log-odds.
- **Critical Finding:** Not only did the `Anomaly_Score` have a very minor impact (ranking 12th in influence), it actually pushed the prediction **towards BENIGN**, despite being a highly anomalous score (+3.2 std deviations).
- **Reason:** In Phase 8 Training, the mean Isolation Forest score for Attack traffic (0.2139) was essentially identical to Benign traffic (0.2224). Because XGBoost did not find `Anomaly_Score` to be highly discriminative between classes during training, it learned to largely ignore it, or treat higher scores as slightly indicative of Benign behavior depending on the tree branch.

### 4. Interpretation of the False Negative
The single largest driver for the Benign classification is `Init Fwd Win Byts` (-1.51). In the CIC-IDS dataset, DDoS attacks (like SYN Floods or slowloris) often feature specific `Init Fwd Win Byts` values (e.g., 29200, 8192, 65535) dictated by the attacker's OS TCP stack. The Mininet ping flood (ICMP) sets `Init Fwd Win Byts` to 0.0. XGBoost uses this zero value as strong evidence that the flow is *not* a DDoS attack from the training set, pushing it heavily into the Benign class.

## Stop Criteria Check
- **Was a defect found?** Yes.
- **Conclusion:** SHAP analysis proves that the XGBoost architecture effectively suppresses the anomaly detector. The `Anomaly_Score` lacks sufficient feature importance to overcome standard rule-based features like `Init Fwd Win Byts`. Furthermore, because the model inherently biases toward Benign (-1.68 base value), any deviation from the specific DDoS signatures learned in the CIC-IDS dataset results in a default Benign classification. The investigation will proceed to Phase 8 (End-to-End Verification).
