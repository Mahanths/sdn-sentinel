# Phase 4B: Parallel ML Shadow Validation Report

**Date**: 2026-08-17  
**Duration**: ~5 minutes of real-device traffic  
**Decision**: **PASS WITH INCONCLUSIVE FLOWS**

---

## 1. Objective

Validate the Python feature extractor (`brain/feature_extractor.py`) against the
Java feature extractor (`FeatureExtractor.java` / `FlowAccumulator.java`) using
**real device traffic** captured from the production network.

This is a **shadow-only** validation. The production Phase 4C pipeline was not modified.
No enforcement actions were taken. `autonomous_blocking` remained `false` throughout.

## 2. Environment

| Component | Detail |
|---|---|
| API Server | Python 3.12, Uvicorn, port 5000 |
| Telemetry Service | Java 21, Phase 4B JAR with observation buffer |
| ONOS | Connected, `of:0000000000000001` MASTER |
| OVS | s1, OpenFlow 1.3, mirror0 active |
| Real Device | 10.10.10.103 via TP-Link / OVS |
| WAN | ens33 (192.168.29.98) — NOT attached to OVS |
| Gateway | ovs-router (10.10.10.1/24) |
| Models | scaler_v2, Isolation Forest v2, XGBoost v2 |
| `autonomous_blocking` | `false` |

## 3. Architecture

```
                         REAL DEVICE (10.10.10.103)
                             │
                           TP-Link
                             │
                         OVS / s1
                             │
                          mirror0
                             │
                     Java CaptureManager
                             │
                      FlowAssembler
                             │
                  ┌──────────┴──────────┐
                  │                     │
             PRODUCTION             SHADOW
                  │                     │
       Java FeatureExtractor     Raw observations
                  │               (max 500/flow)
             40 features                │
                  │              Python extractor
                  │                     │
                  │                40 features
                  │                     │
                  └──────────┬──────────┘
                             │
                        COMPARATOR
                             │
                 ┌───────────┴──────────┐
                 │                      │
            Feature parity       Shadow inference
                 │                      │
          MATCH/MISMATCH/         IF + XGBoost
          INCONCLUSIVE            comparison
                 │                      │
                 └──────────┬───────────┘
                            │
                        LOG ONLY
```

## 4. Shadow Mechanism

### Observation Buffer (Java)
- `FlowAccumulator.PacketObservation` records: timestamp, packet length, direction,
  header length, PSH flag, URG flag, TCP window
- Bounded at `MAX_SHADOW_OBSERVATIONS = 500` per flow
- `observationsTruncated` flag set when flow exceeds limit
- Buffer populated **before** production accumulation — zero impact on production math

### Shadow Validator (Python)
- Bounded queue: capacity 1000, dedicated worker thread
- Worker runs off the asyncio event loop — no production latency impact
- Classification:
  - **MATCH**: `observations_truncated == false` AND all 40 features within tolerance (1e-5)
  - **MISMATCH**: `observations_truncated == false` AND features differ
  - **INCONCLUSIVE**: `observations_truncated == true`
- Shadow inference via `SentinelInferenceEngine` (same models as production)
- Structured JSONL logging to `phase4/shadow_logs/`

## 5. Feature Parity Results

| Metric | Value |
|---|---:|
| Real flows observed | 281 |
| Eligible for full parity (non-truncated) | 249 |
| Truncated flows (INCONCLUSIVE) | 32 |
| **Feature comparisons** | **249** |
| **Feature MATCHES** | **249** |
| **Feature MISMATCHES** | **0** |
| **Maximum feature deviation** | **0.0** |
| Feature tolerance | 1e-5 |

### Interpretation

**100% feature parity** on all 249 eligible real-device flows. The Python feature
extractor produced identical results to the Java feature extractor across all 40
features for every non-truncated flow.

The 32 INCONCLUSIVE flows had >500 packets — the observation buffer was correctly
truncated and classified as INCONCLUSIVE (not MISMATCH). These flows represent
~11.4% of total traffic and are expected for long-lived connections.

## 6. Inference Parity Results

| Metric | Value |
|---|---:|
| Inference comparisons | 281 |
| **Class agreement** | **281/281 (100%)** |
| Class disagreements | 0 |

### Per-flow inference detail

The shadow log shows both production and shadow inference results for each flow.
Production and shadow paths agreed on the predicted class (attack/benign) for
every single flow — 100% class agreement.

## 7. Performance Results

| Metric | Value |
|---|---:|
| Python feature extraction avg | 0.33 ms |
| Python feature extraction P95 | 1.18 ms |
| Python feature extraction P99 | 1.39 ms |
| Shadow inference avg | 31.83 ms |
| Shadow inference P95 | 53.45 ms |
| Shadow inference P99 | 82.00 ms |

### Interpretation

Python feature extraction is extremely fast (sub-millisecond average, ~1ms P95).
Shadow inference latency (~32ms avg) is well within acceptable bounds and would
not be a bottleneck even in the production path.

## 8. Shadow Queue Statistics

| Metric | Value |
|---|---:|
| Shadow queue capacity | 1000 |
| Shadow queue max depth | 0 |
| **Shadow queue drops** | **0** |
| Production queue drops | 0 |
| Production ML delivery | Healthy |

The shadow queue never backed up — the worker thread processed all jobs immediately.
No shadow or production jobs were dropped.

## 9. Phase 4C Production Regression

| Metric | Status |
|---|---|
| Production ML delivery | ✅ Healthy |
| HTTP timeouts | ✅ 0 |
| Batch queue drops | ✅ 0 |
| Prediction success | ✅ 281 flows processed |
| API health | ✅ READY |

The shadow system did not degrade production ML delivery.

## 10. Safety Verification

| Check | Result |
|---|---|
| `autonomous_blocking` | ✅ `false` |
| `enforce_policy` calls | ✅ All `state=normal` (no blocking) |
| `ENFORCEMENT_INSTALLED` | ✅ 0 |
| `OpenFlow enforcement` | ✅ 0 |
| `blocked` actions | ✅ 0 |
| `isolate` actions | ✅ 0 |
| `rate_limit` actions | ✅ 0 |
| OVS flow modifications | ✅ None (baseline matches) |
| Routing modifications | ✅ None |
| ens33 modifications | ✅ None |
| Shadow validator enforcement access | ✅ None (read-only component) |

**No enforcement actions occurred during the test.**

## 11. Sample Shadow Log Entry

```json
{
    "flow_id": "10.10.10.254-10.10.10.101:137-17",
    "timestamp": "2026-08-16T18:36:10.658298+00:00Z",
    "observations_count": 1,
    "observations_truncated": false,
    "feature_status": "MATCH",
    "feature_mismatches": [],
    "feature_mismatch_count": 0,
    "max_abs_deviation": 0.0,
    "python_extraction_ms": 0.056,
    "inference_status": "COMPARED",
    "inference_class_agreement": true,
    "production_is_attack": false,
    "shadow_is_attack": false,
    "shadow_inference_ms": 128.17
}
```

## 12. Problems Encountered

1. **API server startup**: Required manual `PYTHONPATH=.` and `setsid` to keep
   the process alive in background. The project orchestrator handles this normally.
2. **Telemetry service**: Required `sudo` for pcap capture (expected behavior).
3. **ONOS component config**: Non-critical 207 error for `HostContextManager`
   component (pre-existing, not related to Phase 4B).

None of these affected the validity of the shadow validation results.

## 13. Files Modified

| File | Change |
|---|---|
| `common-ml-core/.../FlowAccumulator.java` | Added `PacketObservation` buffer (500 cap) |
| `telemetry-service/.../MLEngine.java` | Serialize `packet_observations` in payload |
| `brain/shadow_validator.py` | **NEW** — Shadow comparison engine |
| `brain/api_server.py` | Wire shadow validator + `/shadow/metrics` endpoint |
| `scratch/shadow_test.py` | Synthetic shadow test suite |

## 14. Final Gate Decision

### **PASS WITH INCONCLUSIVE FLOWS**

**Evidence:**

- **249/249 eligible flows achieved 100% feature parity** (max deviation: 0.0)
- **281/281 flows achieved 100% inference class agreement**
- **0 feature mismatches** on any real-device traffic
- **32 flows correctly classified as INCONCLUSIVE** (truncated, not parity failures)
- **0 shadow queue drops**, **0 production queue drops**
- **0 enforcement actions** — `autonomous_blocking` remained `false`
- Phase 4C production pipeline remained fully operational

**Conclusion:**

The Python feature extractor (`brain/feature_extractor.py`) produces identical
features to the Java feature extractor on real device traffic. Combined with the
Phase 4A synthetic parity proof, this provides strong evidence that Python can
safely replace Java as the authoritative feature extraction layer.

---

## 15. Next Steps (NOT executed — awaiting approval)

Phase 4C: Make Python the authoritative ML owner:
- Python owns: feature extraction, preprocessing, IF, XGBoost, trust, decision
- Java retains: telemetry, packet capture, flow assembly
- Progressively retire: `MLEngine`, `PredictionPublisher`, `common-ml-core`

**This report is evidence only. No architectural migration has been performed.**
