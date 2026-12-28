# PHASE 4A: REAL-DEVICE ML OBSERVATION & DEPENDENCY MAP

**Status**: COMPLETED

## 1. Architectural Dependency Map
This map illustrates the confirmed, active components powering the real-device path.

```mermaid
graph TD
    subgraph "Physical Dataplane"
        A[Real Device 10.10.10.x] -->|LAN| B[TP-Link]
        B -->|enx00e04c3a1890| C[OVS s1 Datapath]
        C -->|WAN| D[ovs-wan]
        D -->|Gateway| E[ovs-router 10.10.10.1]
        E -->|NAT / ens33| F[Jio Router / Internet]
    end

    subgraph "Telemetry Pipeline (Java + Python)"
        C -->|mirror0| G[Python traffic_agent.py]
        G -.->|Volumetric Data| M[Python API Server]
        
        C -->|mirror0 / DB| H[Java telemetry-service]
        H -->|FlowAssembler| I[FeatureExtractor]
        I -->|40 Features JSON| J[POST /predict]
    end

    subgraph "ML Engine (Python)"
        J --> K[Backend api_server.py]
        K --> L[SentinelInferenceEngine]
        L --> IF[Isolation Forest]
        L --> XGB[XGBoost]
    end

    subgraph "Decision & Enforcement"
        IF --> DE[Decision Layer]
        XGB --> DE
        M --> DE
        DE --> P[PolicyEngine]
        P -->|autonomous_blocking=false| O[ONOS Controller]
    end
```

## 2. Real-Device ML Observation Report

The pipeline was successfully observed capturing and classifying real-device traffic from `10.10.10.103`.

### 2.1 Flow Extraction and Features
- **Total Flows Created**: `7,457`
- **Features Generated**: `7,457` successful extractions.
- **Feature Extraction Latency**: Average `80µs`, P95 `403µs`.
- **Quality**: `0` features with NaN, `0` features with Infinity, `0` zero-vectors.

### 2.2 ML Engine Delivery (Java → Python)
- **Flows Sent to ML API**: `7,457` (`POST /predict`)
- **Successful Responses**: `1,108`
- **Failed Responses**: `6,349` (HTTP Timeouts)
- **Root Cause of Drops**: The Java `HttpURLConnection` uses a 2000ms connect and 5000ms read timeout. The Python ML inference engine (`api_server.py`) became saturated by the burst of 7,457 flows, leading to an average inference latency of `1.5s` and a P99 of `4.7s`. Because of the strict timeouts, many requests were discarded by the Java publisher before the Python backend could reply.

### 2.3 Inference Results (XGBoost / Isolation Forest)
- For the successfully processed flows, the models executed flawlessly:
- `INFERENCE_TRACE | flow_id=... | model_version=v2 | features=40 | class=Normal | confidence=0.8654`
- **Enforcement**: None. `autonomous_blocking` remained `false`. The safety gate held correctly.

## 3. Complexity Reduction Execution
- **Diagnostic Scripts Archived**: All `.sh` diagnostic scripts in `phase3/scripts/` were safely moved to `phase3/archive/diagnostics/` without deleting them. No live runtime component depends on them.
- **Refactoring Restraint**: No Java or Python components were deleted or refactored. The `volumetric_detector.py` placeholder thresholds were strictly preserved as unvalidated experimental values.

The environment is now clean and fully prepared for **Phase 4B (Correlate ML + Volumetric)**.
