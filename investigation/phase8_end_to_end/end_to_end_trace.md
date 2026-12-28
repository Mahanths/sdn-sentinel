# Phase 8: End-to-End Verification

## Objective
Trace a packet from the Mininet ping flood end-to-end through the entire SDN Sentinel pipeline to confirm how the false-negative classification cascades through the Trust Engine, Policy Engine, and ONOS.

## Analysis

### 1. Packet & Extractor
- **Event:** A host (`10.0.0.1`) launches a `ping -f` flood against `10.0.0.2` (5000 packets).
- **Extraction:** The `traffic_agent.py` sniffs the OVS bridge `s1`, aggregates the 5000 ICMP packets into a single flow record (`10.0.0.1:0-10.0.0.2:0-1`), extracts the 40 CIC-IDS compatible features (e.g., `Tot Fwd Pkts = 4399`, `Fwd Pkt Len Max = 64`), and POSTs it to `api_server.py`.

### 2. Telemetry & API
- **Event:** `api_server.py` receives the JSON payload, validates it via Pydantic (`NetworkFlow`), handles NaN/Inf sanitization (clamping to 0.0), and passes the flow dict to `inference_engine.py`.

### 3. Isolation Forest & XGBoost (The Defect Origin)
- **Isolation Forest:** The `SDNPreprocessor` correctly applies `RobustScaler`, `log1p`, and `StandardScaler`. The Isolation Forest successfully flags the flow as highly anomalous, assigning a normalized `Anomaly_Score` of `0.6865`.
- **XGBoost:** The 41-feature array is fed into XGBoost. Because XGBoost heavily weights packet sizes over the anomaly score (learned from the CIC-IDS dataset), and because the ICMP flow uses a standard 64-byte payload and `Init Fwd Win Byts = 0`, XGBoost overrides the anomaly detector and outputs:
  - `P(Class = Normal) = 0.888`
  - `P(Class = Attack) = 0.112`
  - `Prediction: BENIGN`

### 4. Trust Engine
- **Event:** `api_server.py` queries the `TrustManager` to update the Trust Score for the source MAC/IP.
- **Logic:** The `calculate_trust_penalty()` function evaluates the ML output:
  ```python
  if not is_attack:
      return 0.0
  ```
- **Result:** Because XGBoost outputted `is_attack = False`, the trust penalty is `0.0`. The host's Trust Score remains at **100/100**.

### 5. Policy Engine & Enforcement
- **Event:** The Policy Engine evaluates the Trust Score (100).
- **Result:** No threshold is breached (e.g., < 70). The Policy Engine takes no action. No REST call is made to the ONOS controller.

### 6. ONOS & OVS Flow
- **Event:** Because ONOS receives no enforcement directive from Sentinel, the reactive forwarding app (`fwd`) maintains the open L2/L3 flow rules on `s1`.
- **Result:** The ping flood continues unabated.

## Stop Criteria Check
- **Was a defect found?** No new defects found in the downstream engines. The cascade behaves exactly as programmed given the false negative from the ML layer.
- **Conclusion:** The investigation is complete. The root cause is fully isolated to the ML layer (Phase 7 XGBoost logic + Phase 3 Java PMML preprocessing defect). The Trust and Policy engines function perfectly, but they operate on flawed predictions. We will now generate the Final Report.
