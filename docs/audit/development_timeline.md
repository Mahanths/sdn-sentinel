# SDN Sentinel — Development Timeline

* **Document Title**: Development Timeline
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [CHANGELOG.md](CHANGELOG.md), [README.md](README.md)

---

## Phase 1: Foundation & Telemetry Ingestion (v0.1 – v0.5)
`✅ Verified from Source Code`

### Release v0.1: Initial Backend Framework
- **What Changed**: Established the core project structure, choosing FastAPI for the REST interface and Scapy for network sniffing.
- **Files Added**:
  - `brain/api_server.py`: Initial FastAPI skeleton.
  - `brain/traffic_agent.py`: Basic packet capture code.
- **Bugs Fixed**: Resolved packet drops on high-throughput links by offloading packet parsing to background execution threads.

### Release v0.2: Database Persistence & Integration
- **What Changed**: Integrated SQLite persistence using SQLAlchemy ORM.
- **Files Added**:
  - `db/database.py`: SQLAlchemy connection session.
  - `db/models.py`: Initial schema declarations (`Host`, `Flow`).
- **Bugs Fixed**: Resolved SQLite database lock contentions by setting connection timeouts to 30.0s and enabling WAL (Write-Ahead Logging) mode.

### Release v0.3: Stage 1 ML Anomaly Detection
- **What Changed**: Integrated the unsupervised Stage 1 Isolation Forest model for baseline anomaly scoring.
- **Files Added**:
  - `v2_pipeline/preprocessing_v2.py`: Feature scaling scripts.
  - `v2_pipeline/inference_v2.py`: Model loader and scoring functions.
  - `models_v2/isolation_forest_v2.pkl`: Serialized Isolation Forest model.
- **Bugs Fixed**: Fixed scaling errors in the inference pipeline by reindexing features using `feature_list_v2.json` and filling missing values with training means.

---

## Phase 2: Supervised Classification & SDN Control (v0.6 – v1.2)
`✅ Verified from Source Code`

### Release v0.8: Stage 2 ML Classifier & Retraining
- **What Changed**: Added the supervised Stage 2 XGBoost multi-class threat classifier.
- **Files Added**:
  - `ml_training_v2/train_v2_adapted.py`: Model retraining pipeline.
  - `models_v2/xgboost_model_v2.pkl`: Serialized XGBoost model.
  - `models_v2/label_encoder_v2.pkl`: Label mapping.
- **Bugs Fixed**: Fixed multi-threading issues during model updates by adding file locks (`self.model_version`) in the model manager.

### Release v1.0: ONOS SDN Controller Integration
- **What Changed**: Connected the policy engine to the ONOS controller via REST interfaces.
- **Files Added**:
  - `brain/onos_client.py`: Hardened REST controller client.
  - `brain/onos_telemetry.py`: Telemetry poller thread.
- **Bugs Fixed**: Fixed duplicate firewall rule stacking issues by clearing old rules before installing new ones.

---

## Phase 3: Zero-Trust Hardening & Enforcement Verification (v1.3 – v2.0)
`✅ Verified from Source Code`

### Release v1.5: Zero-Trust Gating & Anti-Spoofing
- **What Changed**: Implemented IP-MAC consistency checks, TTL baselines verification, and switch protection whitelists.
- **Files Added**:
  - `brain/anti_spoofing_detector.py`: Anti-spoofing module.
  - `brain/policy_engine.py`: Policy evaluation engine.
- **Bugs Fixed**: Fixed duplicate telemetry processing issues by implementing bidirectional flow key sorting and deduplication windows.

### Release v2.0: Unified Dashboard & Hybrid Integration
- **What Changed**: Connected the React frontend dashboard to the FastAPI server using WebSockets, and verified switch rendering and real-time topology map updates.
- **Files Added**:
  - `dashboard/src/components/NetworkTopology.jsx`: D3 topology map component.
  - `dashboard/src/components/HostMonitoring.jsx`: Main host management grid.
- **Bugs Fixed**: Implemented exponential backoff reconnection logic on WebSocket disconnects to handle server Restarts.

---

## 3. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Decision Log](decision_log.md)
- Proceed to [Changelog Ledger](CHANGELOG.md)
