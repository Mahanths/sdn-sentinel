# SDN Sentinel — Technical Debt & Refactoring Report

* **Document Title**: Technical Debt & Refactoring Report
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [KNOWN_ISSUES.md](KNOWN_ISSUES.md), [README.md](README.md), [missing_components.md](missing_components.md)

---

## 1. [DEBT-001] Duplicate Model Assets & State Fragmentation
`✅ Verified from Source Code` | **Priority**: `MEDIUM` | **Stage**: `Stage 4` | **Owner**: `ML Platform Team`

### 1. Triplicate ML Model Pickles
- **Issue**: Identical trained V2 model binary files (`xgboost_model_v2.pkl`, `isolation_forest_v2.pkl`, `scaler_v2.pkl`, `label_encoder_v2.pkl`) are duplicated across three directories:
  1. `/home/mahanth-s/sdnproject/models_v2/`
  2. `/home/mahanth-s/sdnproject/brain/models_v2/`
  3. `/home/mahanth-s/sdnproject/ml_training_v2/models_v2/`
- **Impact**: Increases repository size (approx 12MB per copy) and can lead to version drift if one directory is updated during retraining while the API server loads from another.
- **Recommendation**: Retain only the root `/home/mahanth-s/sdnproject/models_v2/` path as the single source of truth. Update `api_server.py` and `train_v2_adapted.py` to reference this path.

### 2. Database Fragmentation
- **Issue**: Multiple SQLite database files exist in the workspace:
  - `sdnsentinel.db` (Active database file in the workspace root).
  - `brain/sdn_sentinel.db.archived` (Archived SQLite file in `/brain`).
  - `sdn_sentinel_pre_rebuild_backup.db.archived` (Backup database).
  - `sdnsentinel_corrupt_backup.db` (Corrupted database).
- **Impact**: Creates confusion for developers trying to inspect database state. Scripts running in different subdirectories can write to different SQLite files if relative paths are incorrectly resolved.
- **Recommendation**: Enforce an absolute path reference to `sdnsentinel.db` in the root folder via environment variables or central configuration. Delete corrupt and archived backups.

---

## 2. [DEBT-002] Hardcoded Credentials & Protocol Vulnerabilities
`✅ Verified from Source Code` | **Priority**: `HIGH` | **Stage**: `Stage 4` | **Owner**: `Core Security Team`

Source: `brain/onos_client.py`, `brain/onos_bootstrap.py`

- **Issue**: Credentials for ONOS controller access (`onos` / `rocks`) are hardcoded in class constructors:
  ```python
  class ONOSBootstrap:
      def __init__(self, onos_ip="127.0.0.1", onos_port=8181, user="onos", password="rocks"):
  ```
- **Impact**: Exposing credentials in source control presents a security risk. In addition, the use of cleartext HTTP basic authentication leaves credentials vulnerable to interception on the control network.
- **Recommendation**: Move controller authentication settings to environment variables (`ONOS_USER`, `ONOS_PASSWORD`) and use HTTPS instead of HTTP.

---

## 3. [DEBT-003] Synchronous Network Call Blockade
`✅ Verified from Source Code` | **Priority**: `HIGH` | **Stage**: `Stage 4` | **Owner**: `Core Security Team`

Source: `brain/onos_client.py`

- **Issue**: `ONOSClient` uses `requests` library calls, which block the calling thread. During policy engine reconciliation, HTTP calls can take up to 5 seconds to time out.
- **Impact**: Blocks the FastAPI event loop, resulting in API latency spikes for other endpoints (e.g. `/predict`).
- **Recommendation**: Refactor HTTP calls in `onos_client.py` using `httpx` to run requests asynchronously.

---

## 4. [DEBT-004] Unbounded Cache Memory Leaks
`✅ Verified from Source Code` | **Priority**: `MEDIUM` | **Stage**: `Stage 4` | **Owner**: `ML Platform Team`

Source: `brain/anti_spoofing_detector.py`

- **Issue**: The `AntispoofingDetector` class maintains two registries:
  - `self.device_registry` (`MAC -> DeviceRecord`)
  - `self.ip_mac_map` (`IP -> MAC`)
  These tables grow with every unique device observed and do not evict old records.
- **Impact**: In environments with high device rotation, this can lead to memory exhaustion over long runtimes.
- **Recommendation**: Implement an eviction policy (e.g., Least Recently Used) or set a maximum cache size.

---

## 5. [DEBT-005] Inactive Docker Compose Services
`✅ Verified from Source Code` | **Priority**: `LOW` | **Stage**: `Stage 4` | **Owner**: `DevOps Team`

Source: `docker-compose.yml`

- **Issue**: Earlier versions of the stack used MongoDB, which is still defined in the Docker environment. The current V2 stack uses SQLite, leaving MongoDB unused.
- **Impact**: Unused containers consume host CPU and memory resources.
- **Recommendation**: Remove unused services from `docker-compose.yml` and clean up the Docker environment.

---

## 6. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Missing Components Report](missing_components.md)
- Proceed to [KNOWN_ISSUES.md](KNOWN_ISSUES.md)
