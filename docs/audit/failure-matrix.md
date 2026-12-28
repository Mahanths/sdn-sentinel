# SDN Sentinel — Architectural Failure Mode & Recovery Matrix (`Audit 19`)

**Document Title**: Architectural Failure Mode & Recovery Matrix  
**Version**: v1.0.0-foundation  
**Date**: 2026-07-12  
**Status**: ✅ Verified & Enforced (`v1.0-foundation`)  

---

## 1. Executive Summary

The **SDN Sentinel v1.0 Foundation Architecture** is engineered for resilience against data corruption, high-frequency network event flooding, configuration drift, and downstream controller service unavailability. 

This document classifies every foundational failure mode, defines its automated recovery behavior, specifies the structural design guardrails preventing cascading failures, and links each mode to verified regression test cases.

---

## 2. Failure Mode Classification & Recovery Specifications

### 2.1 Storage Layer Desynchronization (`FM-001`)

* **Failure Description**: Concurrent read/write contention on `SecurityStoreService` during high-frequency policy updates or multi-threaded REST API access.
* **Impact**: Potential race conditions, lost updates, or inconsistent state snapshots between `PolicyEngine` and `REST` endpoints.
* **Detection Mechanism**: Internal thread contention monitoring and map state nullity checks during `ConcurrentMap` operations.
* **Automated Recovery / Containment**:
  * **Zero-Lock Atomic Operations (`Rule 1 & Rule 7`)**: All mutations enforce atomic `ConcurrentHashMap.compute()`, `putIfAbsent()`, or `replace()` semantics. If a concurrent modification occurs, thread-safe primitives guarantee serializable state transitions without thread deadlock or state corruption.
* **Verification Evidence**:
  * `SecurityStoreImplTest.java`: `testConcurrentComputeInvariants()`, `testConcurrentReadWriteThreadSafety()`.

---

### 2.2 Malformed or Malicious REST API Payloads (`FM-002`)

* **Failure Description**: External client submits malformed JSON, incomplete DTO fields (`policyId = null`, `action = UNKNOWN`), or out-of-range numeric properties to `/security/v1/policies`.
* **Impact**: Potential backend `NullPointerException` or injection of invalid policy states into `SecurityStoreService`.
* **Detection Mechanism**: `DtoMapper.toDomain()` strict input validation and Jackson JSON deserialization error handlers.
* **Automated Recovery / Containment**:
  * **DTO Isolation & Boundary Rejection (`Rule 2`)**: The REST layer immediately catches `IllegalArgumentException` or validation failures, aborts execution before calling `SecurityStoreService`, and returns a clean `HTTP 400 Bad Request` or `HTTP 422 Unprocessable Entity` with diagnostic error JSON (`{"error": "Invalid policy structure"}`).
* **Verification Evidence**:
  * `PolicyWebResourceTest.java`: `testPostPolicyValidation()`, `testMalformedJsonReturns400()`.
  * `DtoMapperTest.java`: `testNullFieldValidationThrowsException()`.

---

### 2.3 Configuration Corruption or Missing Assets File (`FM-003`)

* **Failure Description**: The primary bootstrap file `cfg/protected-assets.json` is missing, unreadable due to filesystem permissions, or corrupted with invalid JSON syntax during runtime or initialization.
* **Impact**: Failure to identify critical infrastructure (e.g., DNS servers, AD controllers), risking either open network vulnerability or total traffic drop.
* **Detection Mechanism**: `ProtectedAssetsLoader` catches `IOException` or `JsonParseException` during disk read or `FileWatchService` notification (`Audit 10`).
* **Automated Recovery / Containment**:
  * **Safe-Defaults Fallback (`Rule 1 & RCA-001`)**: `ProtectedAssetsRegistryImpl.registerAssets()` intercepts the failure, logs a high-severity alert (`SECURITY_ALERT`), and automatically provisions `DEFAULT_ASSETS` (hardcoded critical infrastructure fallback definitions) to ensure protection continuity without crashing the OSGi container.
* **Verification Evidence**:
  * `ProtectedAssetsRegistryImplTest.java`: `testSafeDefaultsOnCorruptFile()`, `testMissingFileLoadsDefaults()`.

---

### 2.4 Event Flapping & Cyclic Feedback Loops (`FM-004`)

* **Failure Description**: High-frequency host oscillation (`HOST_ADDED` $\leftrightarrow$ `HOST_REMOVED` rapid flapping) from faulty switch ports or malicious MAC spoofing.
* **Impact**: Event queue saturation on `SecurityEventBus`, thread exhaustion on ONOS core packet threads, and potential recursive event feedback loops.
* **Detection Mechanism**: `HostContextManager` queue saturation counters and `InternalHostListener` event deduplication filters.
* **Automated Recovery / Containment**:
  * **Asynchronous Decoupling (`Rule 3`)**: Core packet threads are immediately released (`$\le 0.8\text{ ms}$`) upon queue insertion.
  * **Loop Freedom Guarantee (`Rule 5`)**: `HostContextManager` strictly separates consumption (`HostEvent`) from emission (`SecurityEvent`). It never subscribes to `SecurityEvent`, rendering cyclic feedback loops architecturally impossible.
  * **24-Hour Context Retention (`Rule 6`)**: Flapping or temporarily disconnected hosts retain their security context exact TTL across network flaps without leaking memory.
* **Verification Evidence**:
  * `HostContextManagerTest.java`: `testLoopFreedomNoEventEcho()`, `testHostFlappingQueueResilience()`.

---

### 2.5 Downstream Datapath / Core Service Unavailability (`FM-005`)

* **Failure Description**: `FlowObjectiveService` or `IntentService` inside ONOS core becomes temporarily unavailable, saturated, or throws an exception when `AppComponent.submitEnforcement()` attempts datapath installation.
* **Impact**: Failure to push hardware rules for quarantine or blocking.
* **Detection Mechanism**: `submitEnforcement()` try-catch block intercepting `ServiceNotFoundException` or `ONOSException`.
* **Automated Recovery / Containment**:
  * **[STAGE-4/5-INSERTION-POINT] Error Handling**: `submitEnforcement()` logs a structured `STAGE-4/5-INSERTION-POINT` error, emits a compensating `POLICY_VIOLATION_ENFORCEMENT_FAILED` event to `SecurityEventBus`, and returns cleanly without crashing or blocking the calling `PolicyEngineImpl` evaluation thread.
* **Verification Evidence**:
  * `AppComponentTest.java`: `testSubmitEnforcementHandlesServiceFailure()`, `testLogMarkerEmitOnFailure()`.

---

## 3. Comprehensive Failure Matrix Summary Table

| Failure ID | Component Layer | Failure Trigger / Condition | Detection Mechanism | Automated Recovery / Guardrail | Regression Test Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **FM-001** | `SecurityStore` | Concurrent multi-threaded read/write contention | Internal `ConcurrentMap` contention handling | Atomic CAS / `computeIfAbsent()` serializability (`Rule 1`) | `SecurityStoreImplTest.java` |
| **FM-002** | `REST Layer` | Malformed JSON / incomplete `PolicyDto` payload | `DtoMapper` input validation & Jackson parser | Abort & return `HTTP 400/422`, 0 storage mutation (`Rule 2`) | `PolicyWebResourceTest.java` |
| **FM-003** | `Assets Registry` | Corrupt or missing `protected-assets.json` on disk | `IOException` / `JsonParseException` intercept | Safe-Defaults Fallback (`DEFAULT_ASSETS` loaded) (`Rule 1`) | `ProtectedAssetsRegistryImplTest.java` |
| **FM-004** | `Event Bus` | Host rapid flapping / cyclic event reflection | Queue capacity check & exact type isolation | Loop Freedom (`Rule 5`) & Async Decoupling (`Rule 3`) | `HostContextManagerTest.java` |
| **FM-005** | `Enforcement` | `FlowObjectiveService` unavailable or throws exception | `submitEnforcement()` exception boundary | `STAGE-4/5-INSERTION-POINT` log + async error event | `AppComponentTest.java` |

---

## 4. Architectural Guarantee for Future Extensions

All future Stage 4/5 production extensions (`TrustManagerService`, `ML Enforcement Pipeline`, `Hardware Telemetry`) MUST be integrated within these exact failure containment boundaries. Under no circumstances may an extension introduce unhandled checked exceptions across OSGi component boundaries or bypass atomic state primitives.
