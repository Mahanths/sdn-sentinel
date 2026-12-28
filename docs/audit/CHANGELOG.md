# SDN Sentinel — Changelog Registry

* **Document Title**: Changelog Registry
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [development_timeline.md](development_timeline.md), [README.md](README.md)

---

## v0.1 (Phase 1 Foundation) — 2026-02-10
`✅ Verified from Source Code`

- **Added**: Initial FastAPI framework structure in `brain/api_server.py`.
- **Added**: Core Scapy packet sniffer thread in `brain/traffic_agent.py`.
- **Added**: Basic configuration parameters in `config/sentinel_config.yaml`.
- **Optimized**: Fixed initial packet parsing drops by offloading sniffer processing to background threads.

---

## v0.2 (Phase 1 Persistence) — 2026-02-25
`✅ Verified from Source Code`

- **Added**: SQLite database connection session in `db/database.py`.
- **Added**: SQLAlchemy model schemas (`Host`, `Flow`, `Alert`) in `db/models.py`.
- **Added**: DB setup scripts in `brain/database.py`.
- **Optimized**: Enabled Write-Ahead Logging (`journal_mode=WAL`) and normal synchronization mode (`synchronous=NORMAL`) on the SQLite session to prevent writer lockouts.

---

## v0.3 (Stage 1 ML Anomaly Detection) — 2026-03-12
`✅ Verified from Source Code`

- **Added**: Unsupervised Stage 1 Isolation Forest model binary.
- **Added**: Feature scaling and reindexing functions in `v2_pipeline/preprocessing_v2.py` and `v2_pipeline/inference_v2.py`.
- **Optimized**: Imputed missing flow features with training data mean values to prevent scaling errors in inference.

---

## v0.8 (Stage 2 ML Threat Classification) — 2026-04-18
`✅ Verified from Source Code`

- **Added**: Supervised Stage 2 XGBoost multi-class threat classifier.
- **Added**: Model retraining script `ml_training_v2/train_v2_adapted.py`.
- **Optimized**: Implemented file locks in the model manager to prevent race conditions during model retraining updates.

---

## v1.0 (ONOS SDN Controller Integration) — 2026-05-15
`✅ Verified from Source Code`

- **Added**: Hardened REST client interface for the ONOS controller in `brain/onos_client.py`.
- **Added**: Background ONOS topology collector in `brain/onos_telemetry.py`.
- **Optimized**: Implemented automatic policy rule cleanup to prevent stale firewall rules on switches.

---

## v1.5 (Zero-Trust Gating & Anti-Spoofing) — 2026-06-10
`✅ Verified from Source Code`

- **Added**: IP-MAC consistency verification and TTL baseline signature checks in `brain/anti_spoofing_detector.py`.
- **Added**: Switch protection whitelist and priority gating in `brain/policy_engine.py`.
- **Optimized**: Sorted bidirectional flow keys to prevent duplicate telemetry alerts.

---

## v2.0 (Unified React Dashboard) — 2026-06-25
`✅ Verified from Source Code`

- **Added**: React frontend application inside the `/dashboard` directory.
- **Added**: D3-based network topology mapping in `dashboard/src/components/NetworkTopology.jsx`.
- **Added**: WebSocket update listener with exponential backoff reconnection logic.
- **Optimized**: Verified component rendering and visual status color mappings.

---

## 8. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Development Timeline](development_timeline.md)
- Proceed to [PROJECT_STATE.md](PROJECT_STATE.md)
