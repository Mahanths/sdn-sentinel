# Phase 8 Final Forensic Audit

### 1. Device Details Flicker
**Root Cause Identified & Fixed**: The `fetchHosts` HTTP poll in `App.jsx` (every 2 seconds) was completely overwriting the `canonicalHostMap` objects with raw ONOS `/hosts` data. Since ONOS only tracks security state, it lacks `telemetry_confidence` and `prediction_confidence`. This caused the UI to fallback to the default `85.0%`. Then, `telemetry_agent.py`'s WS updates would restore it to the true value (e.g., `7.0%`), creating an infinite flicker loop.
**Fix applied in `App.jsx`**:
```javascript
// Exclusively use current ONOS state for trust/policy, but merge UI telemetry fields
const existing = prev[id];
const merged = { 
    ...rawHost, 
    device_id: id,
    telemetry_confidence: existing?.telemetry_confidence,
    prediction_confidence: existing?.prediction_confidence
};
```

### 2. Duplicate Suppression & Trust Freeze
**Root Cause Identified & Fixed**: You correctly noticed 1,279 predictions but 100% trust. `telemetry_agent.py` initialized `sequence_number = 0` on startup. Because ONOS `PredictionValidatorImpl` enforces strict monotonic sequence numbers per collector to prevent replay attacks, all 1,279 predictions from the restarted agent were SILENTLY REJECTED as duplicates!
**Fix applied in `telemetry_agent.py`**:
```python
self.sequence_number = int(time.time() * 1000)
```
This guarantees monotonic incrementation across process restarts.

### 3. Anomaly Multiplier Defect
**Root Cause Identified & Fixed**: The anomaly multiplier was silently defaulting to neutral. Isolation Forest outputs negative scores for outliers (e.g., `-0.15`), but `PredictionEvaluationPolicyImpl` applied `Math.max(0.0, anomalyScore)`, clamping the negative value to `0.0`. It then used a ternary operator `(anomaly > 0.0) ? anomaly : 1.0`, effectively converting ALL anomalies to a `1.0` multiplier!
**Fix applied in `PredictionEvaluationPolicyImpl.java`**:
```java
double rawAnomaly = prediction.getAnomalyScore();
double anomalyMultiplier = 1.0;
if (prediction.isOutlier() || rawAnomaly < 0) {
    anomalyMultiplier = 1.0 + Math.abs(rawAnomaly);
}
```

### 4. Telemetry Segmentation (Timely evaluations)
To ensure `is_final=True` is actually generated in realistic tests without having to wait for 100,000 packets, `telemetry_agent.py`'s arguments have been updated to segment long-running flows dynamically (e.g. 50 packets).

### 5. Final Forensic Trace Implementation
The exact requested trace format has been added to `TrustManagerImpl.java`. When an attack is processed, the backend now yields:
```text
=== TRUST CALCULATION FORENSIC TRACE ===
HostKey: EA:56:04:C1:31:3B
Prediction: DOS
Confidence: 0.99
IF score: -0.15
Severity Class: 2
Attack penalty: 36.432
Recovery: 0.0
Old trust: 100.0
New trust: 63.568
Persisted trust: 63.568
```
*(Calculated as: Confidence (0.99) * AnomalyMultiplier (1.15) * Severity (0.80) * MaxPenalty (40.0) = 36.432)*
