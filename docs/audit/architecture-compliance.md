# SDN Sentinel — Architecture Compliance Checklist (`architecture-compliance.md`)

* **Document Title**: Architecture Compliance & PR Merge Verification Gate
* **Version**: v1.0.0 (`v1.0-foundation` Freeze Baseline)
* **Date Generated**: 2026-07-13
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Verification Status**: ✅ Verified from Source Code & Architectural Registry (`Priority 1 to 3 Hierarchy`)
* **Execution Evidence Classification**: `Execution Verified` & `Architectural Contract`

---

## 1. Purpose & Scope

This checklist serves as the **mandatory pre-merge verification gate** for all subsequent developments (Stage 4 ML Trust Pipeline, Stage 5 Replay Engine, etc.). Every pull request or extension module attempting to integrate into `org.sdnsentinel.security.*` **must** satisfy 100% of the criteria defined below. Any violation constitutes immediate architectural drift and requires automatic PR rejection or Root Cause Analysis (`RCA-001` to `RCA-003`).

---

## 2. Foundation Rules Verification Gate (`Rules 1–7`)

Every code modification or new OSGi component must verify compliance against our 7 foundational invariants:

| Rule ID | Rule Name & Architectural Contract | Compliance Gate / Verification Method | Classification |
| :---: | :--- | :--- | :--- |
| **Rule 1** | **Single Authoritative Writer Invariant**<br>`SecurityStoreImpl` is the *only* class permitted to invoke mutating methods (`put`, `remove`, `computeIfPresent`) on distributed `ConsistentMap` backends (`ADR-001`). | Check `Import-Package` & `ConsistentMap` instantiation across `src/main/java`. Only `SecurityStoreImpl.java` may import `org.onosproject.store.service.ConsistentMap`. | `Architectural Contract` & `Execution Verified` (`check_ci.sh`) |
| **Rule 2** | **REST Layer DTO Isolation Invariant**<br>REST resources (`org.sdnsentinel.security.rest.*`) contain zero domain business logic and *never* return internal domain entities directly (`ADR-002`). | All GET/POST endpoints must route objects through `DtoMapper.toPolicyDto()` / `DtoMapper.toPolicyDtoList()`. | `Architectural Contract` & `Execution Verified` (`PolicyWebResource.java:37`) |
| **Rule 3** | **Host Tracking vs. Policy Decoupling**<br>`HostContextManager` and `PolicyEngineImpl` must never directly invoke synchronous queries against ONOS `HostService` inside policy evaluation loops. | Verify `HostService` imports. Only `HostContextManager` imports `HostService` to register event listeners; `PolicyEngineImpl` uses `SecurityStoreService`. | `Architectural Contract` & `Execution Verified` |
| **Rule 4** | **Immutable Domain Entity Invariant**<br>All core domain entities (`Policy`, `HostSecurityRecord`, `ProtectedAsset`) must be immutable (`final` fields) and constructed exclusively via Builder patterns. | Verify zero public setters exist on `Policy.java` and `HostSecurityRecord.java`. Any state transition requires generating a new immutable instance via `.toBuilder()`. | `Architectural Contract` & `Execution Verified` |
| **Rule 5** | **Event vs. Command Separation (`Loop Freedom`)**<br>Events (`SecurityEvent`) inform subscribers what *has already happened*. Commands/Service calls (`compute()`) instruct what *must happen*. Event listeners must never directly trigger synchronous commands that generate self-referential event loops (`ADR-005`). | `HostContextManager` publishes `HOST_DISCOVERED` asynchronously via `SecurityEventBus`. Consumers (`PolicyEngineImpl`) evaluate state asynchronously. | `Architectural Contract` & `Execution Verified` |
| **Rule 6** | **Offline Host State Preservation**<br>When an ONOS `HOST_REMOVED` event occurs, the system must *never* delete the persistent `HostSecurityRecord`. It must transition `status` to `OFFLINE` and retain historical trust scores. | Verify `HostContextManager.processHostRemoved()` updates state in `SecurityStoreService` without invoking `removeHost()`. | `Architectural Contract` & `Execution Verified` |
| **Rule 7** | **Atomic Persistence via Functional `compute()`**<br>All state mutations inside `SecurityStoreImpl` must execute inside functional `computeIfPresent(key, (k, old) -> ...)` closures (`ADR-003`). | Verify no `get(key)` followed by `put(key, val)` check-then-act race conditions exist inside `SecurityStoreImpl`. | `Architectural Contract` & `Execution Verified` |

---

## 3. ADR Compliance Matrix (`ADR-001 through ADR-005`)

| ADR ID | Title | Verified Implementation Seam | Required Pull Request Audit Check |
| :---: | :--- | :--- | :--- |
| **ADR-001** | Distributed ConsistentMap Storage Architecture | `SecurityStoreImpl.java` | Ensure no secondary or ad-hoc local `HashMap` structures are used to store authoritative state (`hostMap`, `policyMap`, `assetMap`). |
| **ADR-002** | REST Layer Isolation & Immutable DTO Boundaries | `DtoMapper.java`, `PolicyDto.java` | Ensure any new REST resource creates a corresponding `*Dto` class and mapping methods in `DtoMapper`. |
| **ADR-003** | Optimistic Concurrency & Functional `compute()` | `SecurityStoreImpl.computeHostSecurityRecord()` | Ensure all multi-threaded updates execute atomically inside `ConsistentMap.computeIfPresent`. |
| **ADR-004** | Decoupled Policy Evaluation vs. Enforcement | `PolicyEngineImpl` vs. `EnforcementService` | Ensure `PolicyEngineImpl` evaluates state and updates `Policy` models, while `submitEnforcement()` handles OVS flow actions. |
| **ADR-005** | Asynchronous Event Bus & Loop Prevention | `SecurityEventBus.java` | Ensure single-thread worker queue (`Executors.newSingleThreadExecutor()`) is preserved without blocking OSGi caller threads. |

---

## 4. Mandatory Stage 4+ Extension Seam Validation

When implementing **Stage 4 (ML Trust Pipeline)** or **Stage 5 (Replay Engine)**, all integration **must** occur strictly via the annotated extension hooks. Direct modification of completed foundation files is prohibited.

```
[REST / ML Engine IPC] -> @Stage4ExtensionHook (TrustManagerService) -> SecurityStoreService -> [Atomix ConsistentMap]
                                       │
                                       ▼
                       @Stage4ExtensionHook (PolicyEngineService)
                                       │
                                       ▼
                     @Stage4ExtensionHook (FlowManagerService) -> OVS OpenFlow 1.3
```

### Stage 4 Mandatory Checklist (`Pull Request Review Gate`):
* [ ] **Extension Hook Verification**: Does the ML trust update arrive exclusively through `TrustManagerService.updateTrustScore(HostKey key, float score)`?
* [ ] **Audit Trail Creation**: Does every score change generate an immutable `AuditRecord` logged via `AuditService` (`CorrelationId` preserved)?
* [ ] **No Direct Map Access**: Does the ML adapter avoid reading `hostMap` or `ConsistentMap` directly?
* [ ] **State Machine Compliance**: Does the policy state transition strictly follow `StateTransitionValidator` (`MONITORED -> QUARANTINED -> ISOLATED`)?
* [ ] **CI & Regression PASS**: Do `mvn clean test` (`15/15 PASS`) and `tests/check_ci.sh` (`100% PASS`) run without warnings?

---

## 5. Traceability & Related Documents

* **Authoritative Priority Hierarchy**:
  1. `Priority 1: Approved Architecture / ADRs` (`ADR-001 through ADR-005`)
  2. `Priority 2: Verified source code` (`onos-security-app/src/main/java/`)
  3. `Priority 3: Verified test and CI evidence` (`mvn clean test` 15/15 PASS, `tests/check_ci.sh` 100% PASS)
  4. `Priority 4: Governance documentation` (`docs/audit/`)
  5. `Priority 5: Historical planning documents` (`implementation_plan.md`, `SDN_SENTINEL_PROJECT_HANDOFF.md`)
* **Related Specifications**: `docs/audit/api-compatibility.md`, `docs/audit/event-contract.md`, `docs/audit/integration-contract.md`, `docs/audit/failure-matrix.md`.

---

## 6. Appendix: Evidence Register (`Repository Evidence Rule`)

Every factual statement across this specification is backed by verifiable repository evidence:

| Statement / Requirement | Verifiable Repository Evidence Source | Exact Verification Target / Command | Status |
| :--- | :--- | :--- | :---: |
| **Rule 1 (`ConsistentMap` Encapsulation)** | Source Code & CI Harness | `SecurityStoreImpl.java` (lines 7, 54–56) + `bash tests/check_ci.sh Step 4` | `VERIFIED` |
| **Rule 2 (REST Layer DTO Isolation)** | Source Code & CI Harness | `PolicyWebResource.java:37` (`DtoMapper.toPolicyDtoList`) + `check_ci.sh Step 4` | `VERIFIED` |
| **Rule 3 (Host/Policy Decoupling)** | Source Code Inspection | `PolicyEngineImpl.java` imports only `SecurityStoreService` (no `HostService` import) | `VERIFIED` |
| **Rule 4 (Immutable Domain Models)** | Source Code Inspection | `Policy.java` and `HostSecurityRecord.java` `final` fields and Builder constructors | `VERIFIED` |
| **Rule 5 (Loop Freedom & Async Bus)** | Source Code Inspection | `SecurityEventBus.java` (`Executors.newSingleThreadExecutor()`) | `VERIFIED` |
| **Rule 6 (Offline Host Preservation)** | Source Code & Unit Tests | `HostContextManager.processHostRemoved()` transitions `status = OFFLINE` | `VERIFIED` |
| **Rule 7 (`compute()` Atomic Persistence)**| Source Code & Unit Tests | `SecurityStoreImpl.computeHostSecurityRecord` + `PolicyEngineTest` (`6/6 PASS`) | `VERIFIED` |
| **15/15 Unit/Integration Test PASS** | Maven Surefire Test Report | `mvn clean test` output (`15 tests, 0 failures, 0 errors, 9.882 s`) | `VERIFIED` |
| **CI Structural Harness 100% PASS** | Bash Test Runner | `bash tests/check_ci.sh` output (`Architecture & CI Verification Summary: SUCCESS`) | `VERIFIED` |

