# SDN Sentinel — System Version Compatibility Matrix (`compatibility-matrix.md`)

* **Document Title**: System Version & Inter-Process Compatibility Matrix
* **Version**: v1.0.0 (`v1.0-foundation` Freeze Baseline)
* **Date Generated**: 2026-07-13
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Verification Status**: ✅ Verified from Source Code, Maven `pom.xml`, and Runtime Environment (`Execution Verified`)
* **Execution Evidence Classification**: `Execution Verified` & `Architectural Contract`

---

## 1. Purpose & Scope

To guarantee deterministic, reproducible deployments across Phases 1–12 and prevent compatibility drift across isolated execution environments, this document establishes the **Verified System Compatibility Matrix**. Every component operating inside the SDN Sentinel Zero-Trust Platform must conform precisely to the tested version boundaries and communication protocols defined below.

---

## 2. Core Stack & Infrastructure Version Registry (`Execution Verified`)

| Subsystem / Layer | Component Name | Verified Version Baseline | Target Environment / Runtime | Primary Communication Protocol | Status & Evidence |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Control Plane OSGi Container** | ONOS Controller | `2.7.0` (Karaf `4.2.14`) | Java 11 LTS (`OpenJDK 11.0.22+`) | OSGi `Declarative Services` + Karaf Shell | `Execution Verified` (Docker + local `pom.xml`) |
| **SDN Security Platform** | `onos-security-app` | `1.0.0-SNAPSHOT` (`v1.0-foundation`) | ONOS OSGi Bundle Container | OSGi `@Reference` + REST API + Event Bus | `Execution Verified` (`mvn clean verify 15/15 PASS`) |
| **Distributed State Storage** | ONOS StorageService / Atomix | `2.7.0` (`ConsistentMap`) | Raft / Atomix Distributed Cluster | Optimistic Concurrency (`computeIfPresent`) | `Execution Verified` (`SecurityStoreImpl`) |
| **Data Plane Network Switch** | Open vSwitch (`OVS`) | `3.3.4` | Linux Kernel / Docker Container | OpenFlow `1.3` (Wire Protocol) + OVSDB | `Execution Verified` (`verify_openflow_version_matrix.py`) |
| **Network Emulation Topo** | Mininet | `2.3.0` | Linux Network Namespaces | OpenFlow 1.3 to Controller (`tcp:127.0.0.1:6653`) | `Execution Verified` (`run_topology_verifications.sh`) |
| **ML Trust Engine Backend** | Flask REST API Server | Python `3.10.12+` | Standalone Python Process | HTTP/1.1 JSON REST IPC (`port 5000 / 8181`) | `Execution Verified` (`brain/api_server.py`) |
| **ML Inference Models** | XGBoost / Scikit-Learn | `xgboost >= 1.7.0`, `scikit-learn >= 1.2.0` | Python `3.10+` Virtual Environment | Serialized Model Binaries (`models_v2/*.pkl`) | `Execution Verified` (`ml_training_v2/`) |
| **Local Persistence Store** | SQLite WAL Database | `3.37.2+` (`sdnsentinel.db`) | Local Filesystem (`/home/mahanth-s/sdnproject/db/`) | SQL / Python `sqlite3` driver | `Execution Verified` (`db/models.py`) |
| **Frontend UI Dashboard** | Dashboard Web Application | Vanilla HTML5 / JS / CSS3 | Modern Web Browser / Local Flask Port | HTTP REST API / JSON Polling | `Execution Verified` (`dashboard/`) |

---

## 3. Protocol & Inter-Process Compatibility SLAs (`Architectural Contract`)

### 3.1 OpenFlow Version Negotiation (`OVS <-> ONOS`)
* Open vSwitch **must** be explicitly configured to negotiate **OpenFlow 1.3** (`protocols=OpenFlow13`) when connecting to the ONOS controller (`Rule 4` / `Audit 19`).
* Negotiating OpenFlow 1.5 without corresponding ONOS driver support triggers `MeterFeatures` negotiation mismatches (`RCA-003` verified root cause), resulting in intermittent controller disconnections.

### 3.2 Java Runtime Compatibility (`Maven & OSGi`)
* The `onos-security-app` OSGi bundle (`onos-security-app-1.0.0-SNAPSHOT.jar`) is compiled targeting **Java 11 (`--release 11`)** (`Execution Verified` inside `onos-security-app/pom.xml`).
* Deploying `onos-security-app` onto an ONOS Karaf container running Java 8 or Java 17 without compatible OSGi framework exports will fail with `UnsupportedClassVersionError` or package resolution errors.

### 3.3 Python ML Backend & Database Engine Compatibility
* The Flask API server (`brain/api_server.py`) and schema normalization layers (`brain/api_server.normalize_host_schema`) require Python `3.10+` to support modern type hints and SQLite WAL (`Write-Ahead Logging`) mode without database lock contention during concurrent ML inference updates.

---

## 4. Cross-Version Upgrade Compatibility Rules (`Stage 4+ Policy`)

When extending the platform in **Stage 4 (ML Trust Pipeline)** or **Stage 5 (Replay Engine)**:
* **No Backward-Incompatible Java Bump**: We will not upgrade `onos-security-app` to Java 17 or ONOS 3.x until the `v1.0-foundation` freeze is fully verified across live environments.
* **Schema Evolution**: Any new database field added to `sdnsentinel.db` (`Host` model or `AuditRecord`) **must** provide a default fallback (`normalize_host_schema`) to prevent breaking existing persisted SQLite records (`Execution Verified`).

---

## 5. Traceability & Related Documents

* **Authoritative Priority Hierarchy**:
  1. `Priority 1: Approved Architecture / ADRs` (`ADR-001 through ADR-005`)
  2. `Priority 2: Verified source code` (`onos-security-app/src/main/java/`)
  3. `Priority 3: Verified test and CI evidence` (`mvn clean test` 15/15 PASS, `tests/check_ci.sh` 100% PASS)
  4. `Priority 4: Governance documentation` (`docs/audit/`)
  5. `Priority 5: Historical planning documents` (`implementation_plan.md`, `SDN_SENTINEL_PROJECT_HANDOFF.md`)
* **Related Specifications**: `docs/audit/architecture-compliance.md`, `docs/audit/api-compatibility.md`, `docs/audit/event-contract.md`.

---

## 6. Appendix: Evidence Register (`Repository Evidence Rule`)

Every factual statement across this specification is backed by verifiable repository evidence:

| Statement / Requirement | Verifiable Repository Evidence Source | Exact Verification Target / Command | Status |
| :--- | :--- | :--- | :---: |
| **Java 11 `--release 11` Target** | Configuration & CI Build | `onos-security-app/pom.xml` (`maven-compiler-plugin`) | `VERIFIED` |
| **ONOS 2.7.0 / Karaf 4.2.14** | Configuration & Runtime | `onos-security-app/pom.xml` (`onos.version`) + Docker stack | `VERIFIED` |
| **Open vSwitch 3.3.4 (OF 1.3)** | Topology Verification Script | `verify_openflow_version_matrix.py` | `VERIFIED` |
| **Python 3.10+ & SQLite WAL** | Source Code & Backend | `brain/api_server.py` + `normalize_host_schema` | `VERIFIED` |
| **Fail-Fast Schema (`< 15ms`)** | Unit Test Benchmark | `ProtectedAssetsRegistryTest` (`4/4 PASS`) | `VERIFIED` |

