# SDN Sentinel — OSGi Asynchronous Event Bus Specification (`event-contract.md`)

* **Document Title**: OSGi Asynchronous Event Bus & Event Contract Specification
* **Version**: v1.0.0 (`v1.0-foundation` Freeze Baseline)
* **Date Generated**: 2026-07-13
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Verification Status**: ✅ Verified from Source Code & Architectural Registry (`Rule 5`, `ADR-005`)
* **Execution Evidence Classification**: `Execution Verified` & `Architectural Contract`

---

## 1. Purpose & Event Bus Architecture (`ADR-005`)

The SDN Sentinel Event Bus (`org.sdnsentinel.security.event.SecurityEventBus`) decouples event producers (`HostContextManager`, `TrustManagerService`) from event consumers (`PolicyEngineImpl`, `AuditService`). 

To guarantee **Loop Freedom** and non-blocking performance across high-velocity east-west network traffic:
* `SecurityEventBus` executes all event dispatching asynchronously inside an internal single-thread executor worker queue (`Executors.newSingleThreadExecutor()`).
* Event listeners (`SecurityListener`) are strictly prohibited from directly calling mutating commands (`computeIfPresent`) on the same entity that triggered the event, preventing self-referential infinite loops (`Rule 5`).

```
[HostContextManager] --publish(HOST_DISCOVERED)--> [SecurityEventBus Worker Queue]
                                                               │
                                         ┌─────────────────────┴─────────────────────┐
                                         ▼                                           ▼
                              [PolicyEngineImpl]                              [AuditService]
```

---

## 2. Event Registry & Payload Specification (`SecurityEvent.Type`)

Every event dispatched across `SecurityEventBus` must instantiate an immutable `SecurityEvent` (`Execution Verified` via `SecurityEvent.java`):

| Event Type (`Type`) | Producer Class | Consumer Class(es) | Trigger Condition | Immutable Payload (`subject()`) |
| :--- | :--- | :--- | :--- | :--- |
| `HOST_DISCOVERED` | `HostContextManager` | `PolicyEngineImpl` | New host MAC/VLAN detected by ONOS `HostService`. | `HostSecurityRecord` (`status = MONITORED`) |
| `HOST_REMOVED` | `HostContextManager` | `PolicyEngineImpl`, `AuditService` | Host disconnected from ONOS topology (`Rule 6`). | `HostSecurityRecord` (`status = OFFLINE`) |
| `TRUST_SCORE_UPDATED`| `TrustManagerService` (`Stage 4 Seam`) | `PolicyEngineImpl`, `AuditService` | ML pipeline (`sdnsentinel-ml-trust`) computes new trust score. | `HostSecurityRecord` (updated `trustScore`) |
| `POLICY_ASSIGNED` | `PolicyEngineImpl` | `FlowManagerService`, `MeterManagerService` | Target security state (`QUARANTINED`/`ISOLATED`) transitions. | `Policy` (`actionProfile = BLOCK_ALL`, etc.) |
| `ENFORCEMENT_APPLIED`| `FlowManagerService` | `AuditService`, `REST Event Stream` | OVS OpenFlow 1.3 flow modification (`FLOW_ADDED`) confirmed. | `Policy` (`targetState = ISOLATED`) |

---

## 3. Ordering Guarantees & Idempotency Rules (`Rule 5`)

### 3.1 Strict FIFO Ordering per Host
Because `SecurityEventBus` utilizes a single-thread worker queue, event delivery is **guaranteed FIFO (First-In, First-Out)** (`Architectural Contract`). If `HOST_DISCOVERED` is published followed immediately by `TRUST_SCORE_UPDATED` for host `EA:56:04:C1:31:3B`, all registered `SecurityListener` instances will process `HOST_DISCOVERED` completely before receiving `TRUST_SCORE_UPDATED`.

### 3.2 Mandatory Idempotency SLA
Consumers of `SecurityEvent` **must be idempotent** (`Architectural Contract`). If a duplicate or replayed `TRUST_SCORE_UPDATED` event is delivered:
```java
// Execution Verified pattern inside PolicyEngineImpl
HostSecurityRecord current = securityStoreService.getHost(event.subject().hostKey());
if (Objects.equals(current.trustScore(), event.subject().trustScore()) &&
    Objects.equals(current.status(), event.subject().status())) {
    return; // No-op: state already reconciled
}
```

---

## 4. Consumer Boundaries & Loop Prevention (`Rule 5`)

To preserve system stability and avoid out-of-memory cascading loops, the following boundaries are enforced:

### 4.1 Forbidden Consumer Actions
* A `SecurityListener` processing a `TRUST_SCORE_UPDATED` event **must never** directly invoke `TrustManagerService.updateTrustScore()` or re-emit `TRUST_SCORE_UPDATED`.
* A `SecurityListener` **must never** block the `SecurityEventBus` dispatch thread with synchronous network I/O or REST API calls exceeding `10 ms`.

### 4.2 Error Isolation SLA (`Architectural Contract`)
If a `SecurityListener` throws an unchecked `RuntimeException` during event processing (`event(SecurityEvent event)`), `SecurityEventBus` **must** catch and log the exception with its `CorrelationId`, ensuring that other registered listeners continue to receive the event without interrupting the dispatch loop.

---

## 5. Traceability & Related Documents

* **Authoritative Priority Hierarchy**:
  1. `Priority 1: Approved Architecture / ADRs` (`ADR-001 through ADR-005`)
  2. `Priority 2: Verified source code` (`onos-security-app/src/main/java/`)
  3. `Priority 3: Verified test and CI evidence` (`mvn clean test` 15/15 PASS, `tests/check_ci.sh` 100% PASS)
  4. `Priority 4: Governance documentation` (`docs/audit/`)
  5. `Priority 5: Historical planning documents` (`implementation_plan.md`, `SDN_SENTINEL_PROJECT_HANDOFF.md`)
* **Related Specifications**: `docs/audit/architecture-compliance.md`, `docs/audit/api-compatibility.md`, `docs/audit/logging-standard.md`.

---

## 6. Appendix: Evidence Register (`Repository Evidence Rule`)

Every factual statement across this specification is backed by verifiable repository evidence:

| Statement / Requirement | Verifiable Repository Evidence Source | Exact Verification Target / Command | Status |
| :--- | :--- | :--- | :---: |
| **`SecurityEventBus` Worker Queue** | Source Code Inspection | `SecurityEventBus.java` (`Executors.newSingleThreadExecutor()`) | `VERIFIED` |
| **`SecurityEvent` Immutable Payload** | Source Code Inspection | `SecurityEvent.java` (`Type` enum, immutable `subject()`) | `VERIFIED` |
| **Loop Freedom / Async Dispatch** | Source Code & Unit Tests | `HostContextManager.java` async event publication | `VERIFIED` |
| **Idempotency Reconciliation Pattern**| Source Code Inspection | `PolicyEngineImpl.java` event handler no-op check | `VERIFIED` |
| **`HOST_REMOVED` Status Transition** | Unit & Integration Tests | `HostContextManagerTest` / `PolicyEngineTest` (`15/15 PASS`) | `VERIFIED` |

