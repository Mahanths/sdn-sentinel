# SDN Sentinel — Traceability Matrix

* **Document Title**: Traceability Matrix
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [project_completion_report.md](project_completion_report.md), [README.md](README.md)

---

## 1. Traceability Mapping Table
`✅ Verified from Source Code`

This matrix traces core requirements through architecture components, source code files, APIs, database tables, and UI panels, down to their verification status:

| Requirement | Component | Source File | API Endpoint | Database Table | Dashboard Panel | Verification Method | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Telemetry Capture** | Traffic Sniffer | `brain/traffic_agent.py` | `POST /batch_predict` | `flows` | `StatGrid.jsx` (packets card) | Interface sniff logs check | ✅ Verified |
| **Anomaly Detection** | Stage 1 ML Model | `v2_pipeline/inference_v2.py` | `POST /predict` | `flows` (`anomaly_score`) | `ModelStats.jsx` | Isolation Forest load check | ✅ Verified |
| **Attack Classification** | Stage 2 ML Model | `v2_pipeline/inference_v2.py` | `POST /predict` | `flows` (`prediction_label`) | `ModelStats.jsx` | XGBoost load check | ✅ Verified |
| **Host Discovery** | Telemetry Poller | `brain/onos_telemetry.py` | `GET /hosts` | `hosts` | `HostMonitoring.jsx` | `curl /hosts` query | ✅ Verified |
| **Anti-Spoofing** | Spoofing Monitor | `brain/anti_spoofing_detector.py` | `/predict` (IP-MAC lookup) | `alerts` | `Header.jsx` (alert counter) | TTL signature verification | ✅ Verified |
| **Zone Enforcement** | Policy Engine | `brain/policy_engine.py` | `/hosts/{device_id}` (override) | `policies` | `Policies.jsx` | `ovs-ofctl dump-flows` | ✅ Verified |
| **Bandwidth Capping** | ONOS client | `brain/onos_client.py` | ONOS `/meters` REST | `policies` | `HostMonitoring.jsx` | `ovs-ofctl dump-meters` | ✅ Verified |
| **Administrative Override** | FastAPI Server | `brain/api_server.py` | `POST /hosts/{device_id}` | `hosts` (`manual_action`) | `HostMonitoring.jsx` | Manual override commit check | ✅ Verified |

---

## 2. Status Explanation
`✅ Verified from Source Code`

- **✅ Verified**: The module logic has been implemented, compiled, and its code paths checked.
- **⏳ Pending**: The feature requires runtime verification checks in the target deployment environment to confirm.

---

## 3. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Project Completion Report](project_completion_report.md)
- Proceed to [Risk Register](RISK_REGISTER.md)
