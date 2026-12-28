# Phase 4D ML Ownership Migration Audit

## 1. Current Architecture
The current Phase 4C verified architecture uses Java for both telemetry collection AND feature extraction. The Java `MLEngine` gathers packet statistics from `FlowAssembler`, uses `FeatureExtractor` to produce a 40-feature array, batches them, and ships them over HTTP to the Python ML backend. Python is currently acting only as the inference engine and enforcer.

## 2. Current Runtime Call Graph
```
OVS/mirror0
  -> CaptureManager (Java)
  -> FlowAssembler (Java) [Accumulates packets]
  -> MLEngine (Java) [Calls FeatureExtractor]
     -> FeatureExtractor (Java, from common-ml-core) [Constructs 40 features]
  -> BatchWorker (Java) [Serializes to JSON array]
  -> HTTP POST /batch_predict (Cross-language boundary)
  -> api_server.py (Python) [predict_batch]
  -> inference_engine.py (Python) [preprocessing, IF, XGBoost]
  -> PredictionPublisher (Java via HTTP response callback)
  -> ONOS REST API (SDN Control)
```

## 3. Java ML Inventory
Java code that performs or supports ML functionality (eventually to be migrated):
- `common-ml-core/src/main/java/org/sdnsentinel/ml/FeatureExtractor.java`
- `common-ml-core/src/main/java/org/sdnsentinel/ml/FlowAccumulator.java` (Metrics calculations like standard deviations and variances for ML)
- `MLEngine.java` (Feature extraction mapping, `BatchRecord` construction, HTTP transport)
- `PredictionPublisher.java` (ML result interpreter acting as ONOS middleman)
- `PredictionRequest.java`

## 4. Python ML Inventory
Python modules actively handling ML:
- `brain/api_server.py` (`predict_batch` and `predict` endpoints)
- `brain/inference_engine.py` (Loads `scaler_v2`, `isolation_forest_v2`, `xgboost_model_v2`, runs predictions)
- `brain/trust_engine.py` & `brain/policy_state_manager.py` (Handles confidence, anomaly scoring, and trust degradation/decisions)
- `models_v2/` (Serialized ML models)

## 5. 40-Feature Mapping
Currently implemented in Java `FeatureExtractor.java`. Future Python `FeatureExtractor` must compute exactly these values from raw/normalized flow telemetry:

| Feature # | Feature Name | Current Java Implementation | Python Equivalent Needed | Migration Required | Validation Method |
|---|---|---|---|---|---|
| 1 | Fwd Packet Length Mean | `getFwdPktLenMean()` | `np.mean(fwd_pkt_lengths)` | Yes | PCAP array equivalence |
| 2 | Bwd IAT Std | `getBwdIatStd()` | `np.std(bwd_iats)` | Yes | PCAP array equivalence |
| 3 | Flow Bytes/s | `totalBytes / durationSec` | `total_bytes / duration_sec` | Yes | PCAP array equivalence |
| 4 | Pkt Len Min | `getFlowPktLenMin()` | `np.min(all_pkt_lengths)` | Yes | PCAP array equivalence |
| 5 | Pkt Len Var | `getFlowPktLenVar()` | `np.var(all_pkt_lengths)` | Yes | PCAP array equivalence |
| ... | (and 35 others mapped 1:1) | (Derived from accumulator) | (Equivalent Numpy ops) | Yes | PCAP array equivalence |

**Validation Method:** PCAP replay. Output of Java `extractAll()` must equal Python `extract_all()` exactly (float tolerance 1e-5).

## 6. Current Cross-Language Boundaries
- **Boundary 1 (Java -> Python):** `MLEngine.BatchWorker` sends JSON array of 40-feature arrays to `POST /batch_predict`.
- **Boundary 2 (Python -> Java):** `api_server.py` returns JSON array of predictions. Java `BatchWorker` passes them to `PredictionPublisher`, which then acts as a Java client to ONOS.

## 7. Duplicate Functionality
- **Feature Extraction:** Currently exclusive to Java. Future Python rewrite will temporarily create duplicate logic during Phase B (Parity Testing).
- **Transport Overheads:** JSON serialization of 40-float arrays across HTTP introduces unnecessary CPU/memory serialization overheads on both sides.

## 8. Target Architecture
```
OVS/mirror0
  -> CaptureManager (Java)
  -> FlowAssembler (Java) [Produces normalized raw flow telemetry (pkt sizes, timestamps)]
  -> HTTP/gRPC (Lightweight telemetry push)
  -> Python Telemetry Receiver
     -> feature_extractor.py (Python) [Constructs 40 features]
     -> preprocessing.py
     -> isolation_forest.py & xgboost_engine.py
     -> policy_engine.py
  -> ONOS REST API (Python directly contacts ONOS)
```

## 9. Java Responsibilities That Remain
- Packet capture (pcap4j/OVS mirror)
- Flow tracking and assembly (tracking active TCP/UDP sessions)
- Volumetric aggregation
- TinyFlow qualification (ignoring junk packets)
- Shipping pure, normalized flow records to Python without ML knowledge.

## 10. Python Responsibilities After Migration
- 40-Feature extraction (calculations of variance, means, standard deviations)
- Preprocessing and scaling
- Isolation Forest & XGBoost inference
- Anomaly scoring and classification
- Trust calculation
- **Direct ONOS enforcement**

## 11. MLEngine Disposition
**Eventual state: Removed.** 
`MLEngine` currently exists purely to house the Java feature extraction map and to act as a transport client. Once Python assumes feature extraction, Java only needs a generic telemetry exporter. `MLEngine` will be replaced by a `TelemetryExporter` class.

## 12. PredictionPublisher Disposition
**Eventual state: Removed.**
It currently exists merely because the prediction responses return to Java via HTTP, forcing Java to forward them to ONOS. Once Python handles ML and makes the security decisions, Python should directly call ONOS REST endpoints (which `onos_client.py` is already capable of).

## 13. common-ml-core Disposition
**Eventual state: Removed.**
Once Python proves 100% feature extraction parity, the entire Java `common-ml-core` module will be obsolete and deleted.

## 14. /predict Disposition
**Eventual state: Removed.**
Once all QA tests and `production_verify.py` are rewritten to bypass the old HTTP feature transport, `/predict` can be deleted.

## 15. /batch_predict Disposition
**Eventual state: Deprecated / Replaced.**
`/batch_predict` currently expects a 40-feature float array. The new target architecture requires an endpoint (e.g., `/telemetry/ingest`) that accepts normalized flow statistics (raw packet lengths and timestamps) rather than pre-computed features.

## 16. Migration Sequence
- **PHASE A:** Implement Python `feature_extractor.py` matching Java's logic.
- **PHASE B:** Feature Parity Testing. Feed identical PCAPs to both; assert 100% numerical match.
- **PHASE C:** Implement Python-side ONOS enforcement (bypassing `PredictionPublisher`).
- **PHASE D:** Switch Python pipeline to compute features internally from raw flow data instead of accepting 40 features.
- **PHASE E:** Update Java `FlowAssembler` to export raw flow stats (a generic telemetry payload) directly to Python's new ingest endpoint.
- **PHASE F:** Retire `PredictionPublisher` and Java `BatchWorker`.
- **PHASE G:** Retire Java `MLEngine`.
- **PHASE H:** Retire `common-ml-core`.

## 17. Tests Required at Every Stage
- `BatchMLEngineTest.java` adapted to test telemetry export format.
- PCAP Replay Parity Suite (Crucial for Phase B).
- Real-device 150-flow validation run (Crucial for Phase D).

## 18. Rollback Strategy
Keep `MLEngine.java` and `/batch_predict` fully operational on a toggle switch (e.g., `application.properties: ml.transport.mode=legacy_features | raw_telemetry`). If the Python extractor degrades performance, the switch can be flipped back to Java without code changes.

## 19. Performance Benchmark Plan
Measure and compare Phase 4C vs Target Architecture:
- Feature extraction latency (Java CPU vs Python Numpy CPU)
- Transport overhead (JSON serialization size and time for 40-floats vs raw-flow-stats)
- End-to-end latency (Packet captured to ONOS enforcement time)
- **Goal:** Removing the Java->Python->Java round-trip should reduce end-to-end latency by at least 20%.

## 20. Files That Are Eventually Removable
- `common-ml-core/`
- `MLEngine.java`
- `PredictionPublisher.java`
- `PredictionRequest.java`

## 21. Files That MUST Remain
- `FlowAssembler.java`
- `CaptureManager.java`
- `TelemetryMetrics.java`
- `brain/api_server.py`
- `brain/inference_engine.py`

## 22. Risks
- **Numpy/GIL Bottleneck:** Java multithreading currently handles feature extraction well. Moving calculation-heavy operations (variances, std devs across thousands of packets) to Python might hit GIL limitations if not carefully vectorized or handled via `asyncio.to_thread`.
- **Feature Divergence:** Any slight variance in floating-point math between Java and Python could silently degrade ML model accuracy. Parity testing is absolutely critical.
- **ONOS Authentication:** Moving enforcement to Python requires ensuring `onos_client.py` has the same robust ONOS credentials and connection pooling as the Java client.

---
**STATUS:** AUDIT COMPLETE. AWAITING APPROVAL TO PROCEED WITH PHASE A (PYTHON FEATURE EXTRACTOR).
