# Phase 1: Runtime Feature Verification

## Objective
Verify that the runtime feature extractor generates the exact features used during training, including formatting, ordering, handling of missing values (NaN/Infinity), and cross-network serialization logic.

## Analysis

### 1. Extractor Equivalence (Previously Verified)
We previously verified using `verify_pcap_equivalence.py` that the Java-based `telemetry-service` `FeatureExtractor` parses packets into exactly 40 features corresponding directly to CICFlowMeter logic, with a maximum absolute error of **0.0** compared to the baseline dataset.

### 2. Live Traffic Extractor (`traffic_agent.py`)
The live Mininet ping flood runs through `traffic_agent.py`, which aggregates bidirectional flows and serializes them to JSON to send to the FastAPI `api_server.py`. 

- **Feature Names and Ordering:** `traffic_agent.py` maintains an exact 40-feature dictionary mapped identically to `feature_list_v3.json` (e.g., `Flow Duration`, `Tot Fwd Pkts`, etc.).
- **Data Types & Units:** Times (Flow Duration, IAT stats) are accurately scaled by `1e6` to match CIC-IDS microsecond precision. Pydantic enforces all features as `float` (`Dict[str, float]`) during API ingestion.
- **NaN / Infinity Handling:** At line 507 of `traffic_agent.py`, a sanitization loop explicitly checks for `math.isnan` and `math.isinf`, replacing any corrupted calculation (such as division by zero) with `0.0`. This guarantees clean float data hits the API.
- **JSON Serialization:** Features are correctly passed natively across the REST boundary and mapped identically into Pandas DataFrames by the inference engine (`pd.DataFrame([flow_dict])`).

## Stop Criteria Check

- **Was a defect found?** No.
- **Conclusion:** The runtime feature extraction phase (both offline Java and live Python variants) is verified. It correctly translates packets into the expected 40 CIC-IDS compatible metrics without corruption, misordering, or unsafe serialization. The investigation should proceed to Phase 2.
