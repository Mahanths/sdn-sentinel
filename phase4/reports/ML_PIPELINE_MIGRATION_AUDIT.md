# PHASE 4B: ML PIPELINE MIGRATION AUDIT

## 1. Executive Summary
This audit investigates the existing ML telemetry delivery pipeline to separate essential flow-assembly and feature-generation logic from legacy ONOS ML-transfer overhead. The recent experiment exposed a critical architectural bottleneck: the Java `telemetry-service` uses an 8-thread executor to fire individual, synchronous HTTP POST requests per-flow to the Python backend. When faced with 7,457 flows, this synchronous per-flow HTTP transfer saturated the Python API, triggering 6,349 Java read timeouts and yielding only a 14.9% ML delivery rate. The target architecture will consolidate all intelligence (including ML, volumetric, trust, and policy) into the Python layer by migrating from per-flow HTTP transfer to batched telemetry payloads.

## 2. Current Architecture
The current pipeline inherits a fragmented design stemming from when the ML model lived inside the ONOS controller:

- **Java Telemetry Service**: Performs packet capture, TCP/UDP flow tracking (`FlowAssembler`), feature extraction (`FeatureExtractor`), and initiates HTTP communication.
- **Python ML Service**: Receives telemetry via REST, executes Inference (Isolation Forest, XGBoost), correlates volumetric data, computes Trust, and executes Policy decisions.
- **ONOS**: Functions strictly as an OpenFlow enforcement and topology controller.

## 3. Complete Runtime Data Path
1. **OVS (`mirror0`)** → Sniffed by Java `CaptureManager.java`.
2. **Java `FlowAssembler.java`** → Aggregates raw packets into stateful flows based on the standard 5-tuple.
3. **Java `MLEngine.java`** → For qualified flows, calls `FeatureExtractor.java`.
4. **Java `FeatureExtractor.java`** → Converts flow states into a 40-feature vector schema.
5. **Java `MLEngine.java`** → Serializes the 40 features into JSON and sends a synchronous `POST /predict` HTTP request via `HttpURLConnection`.
6. **Python `api_server.py`** → Receives `/predict` (handled sequentially in Uvicorn worker).
7. **Python `SentinelInferenceEngine.py`** → Scales features, runs `IsolationForest` (anomaly score), and `XGBoost` (classification).
8. **Python `PolicyEngine.py`** → Updates device trust scores.
9. **Python `ONOSController.py`** → (If autonomous blocking were enabled) pushes OpenFlow block rules to ONOS via REST.

## 4. Java Component Inventory
Located in `telemetry-service/` and `common-ml-core/`:

- **`FlowAssembler.java`**: Class **A** (Required telemetry functionality)
- **`FeatureExtractor.java`**: Class **B** (Required feature generation - CIC-IDS-2017 feature engineering)
- **`MLEngine.java`**: Class **C** (Legacy ML-transfer functionality - synchronously posts to `/predict` using strict 5000ms timeouts)
- **`PredictionPublisher.java`**: Class **C** (Legacy ML-transfer functionality)
- **`PredictionRequest.java`**: Class **C** (Legacy DTO)
- **`CaptureManager.java`**: Class **A** (Required telemetry capability for raw packets)
- **`VolumetricAssembler.java`**: Class **A** (Required volumetric tracking)

## 5. Python Component Inventory
Located in `brain/`:

- **`api_server.py`**: Hosts `/predict`, `/batch_predict`, and telemetry ingress.
- **`SentinelInferenceEngine.py`**: Houses Isolation Forest and XGBoost.
- **`volumetric_detector.py`**: Evaluates L3/L4 volumetric thresholds.
- **`PolicyEngine.py`**: Calculates trust, correlates evidence, manages enforcement logic.
- **`ONOSController.py`**: Integrates with ONOS.

## 6. 40-Feature Contract
The feature contract is defined in Java's `FeatureExtractor.FEATURE_SCHEMA` and aligns perfectly with the Python models. These features are extracted from the `FlowAccumulator` metrics. Key features include:

| Feature # | Name | Java Source | Python Consumer | Required? |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Fwd Packet Length Mean | `accumulator.getFwdPktLenMean()` | `IsolationForest` | YES |
| 2 | Bwd IAT Std | `accumulator.getBwdIatStd()` | `IsolationForest` | YES |
| 3 | Flow Bytes/s | Calculated | `XGBoost` | YES |
| ... | ... | ... | ... | YES |
| 40 | Bwd Packet Length Min | `accumulator.getBwdPktLenMin()` | `IsolationForest` | YES |

The Python model explicitly depends on exactly this 40-feature structure. 

## 7. 7,457 -> 1,108 Bottleneck Analysis
**Root Cause**: The bottleneck is the **synchronous HTTP per-flow transfer** combined with **Java timeout configurations**.
- **Java Side**: `MLEngine.java` executes `POST /predict` using an 8-thread executor pool (`Telemetry-Export-*`). It sets a 2000ms connect timeout and a 5000ms read timeout.
- **Python Side**: `api_server.py` handles requests synchronously. 
- **The Failure**: When 7,457 flows completed simultaneously, Java blasted 7,457 HTTP requests. Python processed them successfully, but due to queue depth and single-worker sequential inference, latency spiked to an average of ~1.5s and a P99 of ~4.7s. 
- **Result**: 6,349 requests exceeded the 5000ms Java read timeout and were forcefully aborted (`pipeline.quality.http.timeout.read`). The Python ML inference *itself* is quite fast, but the HTTP protocol overhead and threading limits blocked delivery.

## 8. Legacy ONOS ML Components
- The directory `onos-security-app/src/main/java/org/sdnsentinel/security/service/ml/FeatureExtractor.java` contains remnants of the ONOS-hosted ML engine. The `telemetry-service` was created to separate the data plane from ONOS, but it unfortunately replicated the ONOS habit of doing "per-flow" analysis instead of streaming batched telemetry to the intelligence layer.

## 9. Enforcement Path Audit
- The ML path reaches `predict()`, increments trust scores in `soc_store`, and evaluates if blocking is needed.
- `ONOSController.enforce_policy(mac, "isolate")` is triggered.
- **Safety**: Inside `api_server.py` and `onos_client.py`, the `autonomous_blocking = false` global configuration is strictly honored. Traffic remains observation-only.

## 10. Current Dependency Graph
```mermaid
graph TD
    subgraph "CURRENT"
    A[Java Telemetry: CaptureManager] -->|Raw Packets| B[Java FlowAssembler]
    B -->|Qualified Flow| C[Java FeatureExtractor]
    C -->|40 Features per Flow| D[Java MLEngine]
    D -->|Synchronous POST /predict x 7457| E{Bottleneck}
    E --> F[Python API Server]
    F --> G[SentinelInferenceEngine]
    G --> H[Decision/Trust]
    H --> I[ONOS Enforcement]
    end
    
    style B stroke:#0f0,stroke-width:2px
    style C stroke:#0f0,stroke-width:2px
    style D stroke:#f00,stroke-width:2px
    style E fill:#f00,stroke:#fff,stroke-width:4px
```
*Green = Required telemetry; Red = Legacy/Bottleneck*

## 11. Target Architecture
```mermaid
graph TD
    A[OVS mirror0] --> B[Java Telemetry Service]
    B -->|Flow & Feature Telemetry Batches| C[Python ML Engine]
    
    subgraph "Python ML Engine"
    C --> D[Isolation Forest]
    C --> E[XGBoost]
    C --> F[Volumetric Correlation]
    F --> G[Trust Manager & Policy]
    end
    
    G --> H[ONOS SDN Controller]
    H -->|OpenFlow| I[OVS Dataplane]
```

## 12. Migration Options A/B/C

**OPTION A: Java Feature Extraction → Batched Python ML**
- **Approach**: Keep `FeatureExtractor.java`. Update Java to aggregate 40-feature arrays into lists and use `POST /batch_predict`.
- **Advantages**: Easiest migration. Minimal disruption to known-working CIC-IDS-2017 math. Directly eliminates the HTTP bottleneck.
- **Disadvantages**: Business logic (features) is still split between Java and Python.
- **Risk**: Low. 

**OPTION B: Java Telemetry → Python Feature Extraction → Python ML**
- **Approach**: Java sends raw flow statistics (packets, bytes, timings). Python extracts the 40 features.
- **Advantages**: Moves ALL intelligence to Python.
- **Disadvantages**: Requires porting complex CIC-IDS feature math accurately to Python without regressions. High effort.
- **Risk**: High.

**OPTION C: Hybrid Python Inference Owner**
- **Approach**: Java produces the established 40-feature contract. Python owns all downstream correlation, storage, trust, and ONOS communications. Legacy ONOS ML APIs are cleanly deprecated.
- **Advantages**: Balances low risk with maximum architectural cleanliness.

## 13. Complexity Reduction Candidates
- `telemetry-service/src/main/java/org/sdnsentinel/telemetry/MLEngine.java` (Replace with a `TelemetryBatchExporter`).
- `brain/api_server.py`: Deprecate individual `/predict` in favor of `/batch_predict`.
- Legacy `onos-security-app/src/main/java/org/sdnsentinel/security/service/ml/` folder (Can be safely deleted, as it is obsolete).

## 14. Risks
- Batching introduces a slight delay in detection (e.g., waiting 1 second to batch flows before sending).
- If the batch size is too large, the Python API could still experience memory pressure.

## 15. Recommended Migration Strategy
**Option A/C is strongly recommended.** The Java `FeatureExtractor.java` perfectly implements the required CIC-IDS-2017 math and operates at ~403µs latency. We should retain it as part of the telemetry layer. The migration should focus entirely on replacing `MLEngine.java`'s synchronous `POST /predict` loops with a batched payload submitted to `api_server.py`'s existing `/batch_predict` endpoint.

## 16. Exact Files That Would Change
1. `telemetry-service/src/main/java/org/sdnsentinel/telemetry/MLEngine.java` (Refactored to buffer and batch requests).
2. `brain/api_server.py` (Ensure `/batch_predict` handles the unified JSON contract).

## 17. Files That Must NOT Change
- `common-ml-core/src/main/java/org/sdnsentinel/ml/FeatureExtractor.java`
- `brain/SentinelInferenceEngine.py` (XGBoost / IF Models)
- `brain/traffic_agent.py`
- `brain/volumetric_detector.py`

## 18. Verification Plan
- Deploy batched API changes while keeping `autonomous_blocking=false`.
- Run a 10,000+ packet real-device test.
- Assert that ML Delivery Coverage increases from 14.9% to ~100%, and timeout errors fall to 0.

## 19. Phase 4C Proposed Steps
1. Re-write Java `MLEngine.java` to accumulate flows in a `ConcurrentLinkedQueue`.
2. Schedule a periodic thread (e.g., every 500ms) to drain the queue and send to `/batch_predict`.
3. Validate latency and throughput on the Python backend.
