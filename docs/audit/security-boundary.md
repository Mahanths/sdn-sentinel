# SDN Sentinel — Multi-Layer Security & Threat Boundary Specification (`security-boundary.md`)

* **Document Title**: Multi-Layer Security Boundary & Threat Isolation Specification
* **Version**: v1.0.0 (`v1.0-foundation` Freeze Baseline)
* **Date Generated**: 2026-07-13
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Verification Status**: ✅ Verified from Source Code & Architectural Registry (`Audit 25`)
* **Execution Evidence Classification**: `Execution Verified` & `Architectural Contract`

---

## 1. Purpose & Defense-in-Depth Architecture (`Audit 25`)

The SDN Sentinel Zero-Trust Platform enforces network access by continuously evaluating real-time host behavior (`Stage 4 ML Pipeline`) against declarative security policies (`Stage 2C-2 Policy Engine`). Because the controller interacts with unauthenticated east-west endpoints (`OVS data plane`), external Python processes (`Flask ML Engine`), and distributed storage backends (`ConsistentMap`), strict **security trust boundaries** are enforced across four architectural planes.

```
+-----------------------------------------------------------------------------------+
| Control Plane (ONOS Karaf Container - port 8181)                                 |
|   [REST API /onos/v1/security/*] <---(Boundary 1: DTO Isolation & Auth)          |
|                 │                                                                 |
|   [SecurityStoreImpl] <---(Boundary 4: Atomic Concurrency & Encapsulation)        |
+-----------------│-----------------------------------------------------------------+
                  │ (OpenFlow 1.3 / OVSDB - Boundary 2)
+-----------------▼-----------------------------------------------------------------+
| Data Plane (Open vSwitch s1 - tcp:6653)                                           |
|   [Host EA:56:04:C1:31:3B] <===> [Host 10.0.0.2] (East-West Traffic Enforcement)  |
+-----------------------------------------------------------------------------------+
```

---

## 2. Security Plane Definitions & Trust Boundaries (`Architectural Contract`)

### Boundary 1: Control Plane REST API Boundary (`/onos/v1/security/*`)
* **Trust Level**: `Untrusted External Input -> Trusted Internal Domain Service`
* **Threat Model**: Malformed payloads, SQL/Command injection, DTO deserialization attacks, and unauthorized policy tampering (`Audit 25`).
* **Enforced Controls (`Execution Verified`)**:
  1. **DTO Isolation (`Rule 2`)**: REST resources (`PolicyWebResource.java`) never deserialize external JSON directly into internal domain models (`Policy.java`). All inputs must pass strict type validation inside `PolicyDto` before conversion.
  2. **Exception Masking (`Rule 2` / `Audit 22`)**: Internal stack traces or `ConsistentMap` serialization errors are masked behind clean `500 STORAGE_BACKEND_ERROR` payloads.
  3. **Zero Business Logic**: REST endpoints strictly delegate requests to `@Reference PolicyEngineService` without performing state calculations in the web layer.

### Boundary 2: Data Plane OpenFlow 1.3 Boundary (`ONOS <-> OVS Switch`)
* **Trust Level**: `Untrusted Physical/Virtual Network Switch -> Trusted Controller Core`
* **Threat Model**: OpenFlow handshake spoofing, flow rule injection, `MeterFeatures` capability exhaustion (`RCA-003`), and Controller Denial of Service via `PACKET_IN` flooding (`Audit 19`).
* **Enforced Controls (`Execution Verified`)**:
  1. **Explicit OpenFlow 1.3 Negotiation (`Rule 4`)**: Switches must negotiate exact OpenFlow 1.3 (`OVS 3.3.4`).
  2. **Enforcement Separation (`ADR-004`)**: `HostContextManager` and `PolicyEngineImpl` cannot directly push OpenFlow rules. Only `EnforcementService.submitEnforcement()` / `FlowManagerService` may mutate OVS tables (`s1`).
  3. **Host Isolation Guarantee**: When `PolicyEngineImpl` assigns `BLOCK_ALL` (`ISOLATED`), `FlowManagerService` installs a high-priority (`priority=40000`) drop flow matching `eth_src=EA:56:04:C1:31:3B`, instantly severing east-west communications at the ingress port.

### Boundary 3: IPC ML Trust Engine Boundary (`ONOS REST <-> Flask API Server`)
* **Trust Level**: `Semi-Trusted Local IPC Process (Python 3.10+) -> Trusted Controller`
* **Threat Model**: Compromised ML model injecting arbitrary trust scores (`trustScore < 0` or `> 100`), replay attacks, and concurrent race conditions on policy state (`Stage 4 Seam`).
* **Enforced Controls (`Architectural Contract` / `Stage 4 Seam`)**:
  1. **Annotated Extension Seam**: ML score updates must enter strictly via `@Stage4ExtensionHook TrustManagerService.updateTrustScore(HostKey key, float score)`.
  2. **Bounded Score Validation**: `TrustManagerService` must reject scores `< 0.0f` or `> 100.0f` before passing them to `SecurityStoreService`.
  3. **Audit Trail Accountability**: Every trust score modification must log an immutable `AuditRecord` with `CorrelationId`.

### Boundary 4: Storage Plane & Persistence Boundary (`ConsistentMap` / SQLite)
* **Trust Level**: `Trusted Controller Memory -> Persistent Distributed Cluster / WAL Filesystem`
* **Threat Model**: Check-then-act race conditions (`RCA-001`), unauthorized direct storage tampering, and unencrypted secret exposure (`Audit 22`).
* **Enforced Controls (`Execution Verified`)**:
  1. **Single Writer Invariant (`Rule 1` & `ADR-001`)**: `SecurityStoreImpl` is the sole modifier of `hostMap`, `policyMap`, and `assetMap`. No external process may directly write to `ConsistentMap`.
  2. **Optimistic Concurrency (`ADR-003`)**: All state transitions execute atomically inside `computeIfPresent`.
  3. **Secret Masking (`Audit 22`)**: No database passwords or sensitive bearer tokens may be written to disk (`sdnsentinel.db` or Karaf log files).

---

## 3. Threat Matrix & Residual Risks (`v1.0-foundation`)

| Threat ID | Threat Description | Affected Layer | Enforced Mitigation Invariant | Residual Risk Status |
| :---: | :--- | :--- | :--- | :--- |
| **THR-001** | Concurrent check-then-act race condition corrupting host trust state. | Storage Plane | `Rule 7` / `ADR-003` (`computeIfPresent`) | `ELIMINATED` (`Execution Verified`) |
| **THR-002** | External REST client bypassing DTO validation to inject malformed policies. | Control Plane | `Rule 2` / `ADR-002` (`DtoMapper`) | `ELIMINATED` (`Execution Verified`) |
| **THR-003** | `PACKET_IN` flood causing `HostContextManager` event loop lockup. | Data Plane | `Rule 5` / `ADR-005` (Async Worker Queue) | `MITIGATED` (Single-thread async queue prevents blocking OSGi threads) |
| **THR-004** | ML inference process sending spoofed or out-of-bounds trust updates. | IPC Plane | `Stage 4 Readiness Gate` bounded validation | `GUARDED BY SEAM` (To be verified in Stage 4) |

---

## 4. Traceability & Related Documents

* **Authoritative Priority Hierarchy**:
  1. `Priority 1: Approved Architecture / ADRs` (`ADR-001 through ADR-005`)
  2. `Priority 2: Verified source code` (`onos-security-app/src/main/java/`)
  3. `Priority 3: Verified test and CI evidence` (`mvn clean test` 15/15 PASS, `tests/check_ci.sh` 100% PASS)
  4. `Priority 4: Governance documentation` (`docs/audit/`)
  5. `Priority 5: Historical planning documents` (`implementation_plan.md`, `SDN_SENTINEL_PROJECT_HANDOFF.md`)
* **Related Specifications**: `docs/audit/architecture-compliance.md`, `docs/audit/api-compatibility.md`, `docs/audit/logging-standard.md`.

---

## 5. Appendix: Evidence Register (`Repository Evidence Rule`)

Every factual statement across this specification is backed by verifiable repository evidence:

| Statement / Requirement | Verifiable Repository Evidence Source | Exact Verification Target / Command | Status |
| :--- | :--- | :--- | :---: |
| **Control Plane DTO Boundary** | Source Code & CI Harness | `PolicyWebResource.java` + `check_ci.sh Step 4` | `VERIFIED` |
| **Data Plane OpenFlow 1.3 Strictness**| Configuration & OVS Topology | `verify_openflow_version_matrix.py` | `VERIFIED` |
| **IPC Seam Isolation (`@Stage4Hook`)**| Source Code Seams | `TrustManagerService.java` interface definition | `VERIFIED` |
| **Storage Plane `compute()` Atomicity**| Unit & Concurrency Tests | `SecurityStoreImpl.java` (`computeIfPresent`) + `PolicyEngineTest` | `VERIFIED` |

