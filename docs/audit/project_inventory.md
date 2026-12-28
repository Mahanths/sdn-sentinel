# SDN Sentinel — Master Project Inventory

* **Document Title**: Master Project Inventory
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [README.md](README.md), [file_audit_report.md](file_audit_report.md)

---


## Workspace Inventory & Classifications
`✅ Verified from Source Code`

Every file in the SDN Sentinel project is categorized under a specific subsystem and severity tier to establish an official management ledger.

### Subsystem Classification

- **Control Plane (`brain`)**: Manages telemetry aggregation, policy evaluation, API endpoints, and ONOS integration.
- **Database Layer (`db`)**: Defines ORM database models, migrations, and connections.
- **Machine Learning Pipeline (`v2_pipeline` / `ml_training_v2`)**: Includes two-stage inference (Isolation Forest + XGBoost), preprocessing, and retraining scripts.
- **React Dashboard UI (`dashboard`)**: Interactive frontend for live SDN topology, alerts, and node details.
- **Infrastructure Orchestration (`scripts`)**: Network bootstrapping, switch telemetry, traffic generation, and repair routines.

---

### File Registry

#### Tier 1: Critical Files
These files are essential for system operation. Altering these files will impact system stability, classification accuracy, or SDN enforcement.

| Relative Path | Size (Bytes) | Subsystem | Classification | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `brain/api_server.py` | 287,045 | Control Plane | Critical | Main API server running FastAPI. Manages the SOCStore cache, WebSocket broadcasts, REST endpoints, and background reconciliation loops. |
| `brain/onos_client.py` | 58,512 | Control Plane | Critical | Interface for ONOS controller interaction. Handles REST requests, flow cookies, safety gating, OVS datapath validation, and Direct OVS fallback commands. |
| `brain/onos_telemetry.py` | 14,197 | Control Plane | Critical | Background telemetry collector. Discovers switches and hosts from ONOS and syncs them with SOCStore with stabilization gating. |
| `brain/traffic_agent.py` | 25,875 | Control Plane | Critical | Scapy packet sniffer. Aggregates flows, extracts 40 CICFlowMeter features, posts batch telemetry, and enforces local iptables rules. |
| `brain/policy_engine.py` | 5,590 | Control Plane | Critical | Map trust scores to SDN enforcement actions (`normal`, `rate_limit`, `isolate`, `blocked`) and triggers the ONOS client. |
| `brain/policy_state_manager.py`| 4,621 | Control Plane | Critical | Manage local host firewall rules (`iptables`/`ip6tables`) and clear `conntrack` cache states to prevent duplicate rule stacking. |
| `brain/anti_spoofing_detector.py`| 5,768 | Control Plane | Critical | Sniffs IP-MAC consistency, tracks TTL variations for OS spoofing detection, and issues trust score penalties. |
| `brain/flow_validator.py` | 2,576 | Control Plane | Critical | Sanitizes feature vectors before sending them to the ML pipeline to filter malformed data. |
| `brain/policy_zones.py` | 1,896 | Control Plane | Critical | Maps network endpoints and switches to security zones (Trusted, Guest, Quarantine, Honeypot, Infrastructure). |
| `v2_pipeline/inference_v2.py` | 8,332 | ML Pipeline | Critical | Executes two-stage prediction (Isolation Forest decision function + XGBoost classifier) with fallback mechanisms. |
| `ml_training_v2/train_v2_adapted.py`| 19,496 | ML Pipeline | Critical | Model training pipeline. Loads CICIDS2018/CVE datasets, fits StandardScaler, fits Isolation Forest on normal rows, and trains XGBoost classifier. |
| `db/models.py` | 9,792 | Database Layer | Critical | SQLAlchemy schemas for SQLite database mapping hosts, alerts, predictions, actions, and port stats. |
| `db/database.py` | 1,350 | Database Layer | Critical | Initializes SQLAlchemy SQLite engine and sessions. Enables WAL mode. |
| `dashboard/src/App.jsx` | 36,478 | React Frontend | Critical | Main dashboard container. Runs WebSocket connection, updates dashboard views, and manages core hooks. |
| `dashboard/src/components/NetworkTopology.jsx`| 16,502 | React Frontend | Critical | Visualizes network architecture, switches, hosts, and paths using D3/Cytoscape. |
| `dashboard/src/components/HostMonitoring.jsx` | 19,869 | React Frontend | Critical | Displays detailed hosts tables, filters, enrollment, and manual override status. |
| `dashboard/src/components/Policies.jsx` | 13,103 | React Frontend | Critical | Manages security zone assignments, rules list, and manual isolation override triggers. |
| `dashboard/src/components/ModelStats.jsx` | 10,038 | React Frontend | Critical | Visualizes prediction counts, threat breakdowns, and classification confidence scores. |
| `dashboard/src/components/TrustScores.jsx` | 8,823 | React Frontend | Critical | Renders trust score gauges, history charts, and decaying metrics logs. |
| `dashboard/src/components/FlowForensics.jsx` | 10,835 | React Frontend | Critical | Interactive search grid for flow records, protocols, packet counts, and predictions. |
| `start_project.sh` | 4,125 | Orchestration | Critical | Stack orchestrator script. Runs check_topology.sh, boots FastAPI backend, logs errors, launches traffic agent, and starts dev dashboard. |

#### Tier 2: Important Files
These files support critical operations. They include utility modules, configs, and startup tools.

| Relative Path | Size (Bytes) | Subsystem | Classification | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `brain/onos_bootstrap.py` | 3,983 | Control Plane | Important | Verifies and boots ONOS applications (lldp, hostprovider, proxyarp, fwd). |
| `brain/export_manager.py` | 4,066 | Control Plane | Important | Manages forensic reports in CSV and JSON formats. |
| `brain/production_verify.py` | 3,908 | Control Plane | Important | Performs health checks, trust continuity validations, and external IP verification. |
| `brain/simulate_attack.py` | 3,593 | Control Plane | Important | Simulates malicious traffic flows (DoS, Probe) for pipeline validation. |
| `brain/verify_accuracy.py` | 3,098 | Control Plane | Important | Validates model prediction results against expected test categories. |
| `config.json` | 212 | Orchestration | Important | Configuration parameters mapping interface names and monitored subnets. |
| `Dockerfile` | 640 | Orchestration | Important | Docker container configuration for backend deployment. |
| `docker-compose.yml` | 630 | Orchestration | Important | Docker Compose descriptor starting ONOS controller, MongoDB (unused), and services. |
| `ml_training_v2/label_mapping.py`| 2,345 | ML Pipeline | Important | Normalizes dataset class strings to canonical labels (Benign, DoS/DDoS, Probe, Infiltration, Web Attack, Bot). |
| `v2_pipeline/preprocessing_v2.py`| 930 | ML Pipeline | Important | Performs normalization and mapping on telemetry feature structures. |
| `v2_pipeline/split_and_scale_v2.py`| 1,802 | ML Pipeline | Important | Handles data splitting and feature scaling configurations. |
| `v2_pipeline/data_loader_v2.py` | 6,456 | ML Pipeline | Important | Prepares local CSV logs for inference feeding. |
| `v2_pipeline/anomaly_model_v2.py`| 2,737 | ML Pipeline | Important | Wrappers for Isolation Forest anomaly scoring model. |
| `v2_pipeline/classifier_model_v2.py`| 3,754 | ML Pipeline | Important | Wrappers for XGBoost threat classification model. |
| `dashboard/package.json` | 827 | React Frontend | Important | Node project configuration defining dependencies and dev server scripts. |
| `dashboard/vite.config.js` | 161 | React Frontend | Important | Vite build environment config. |
| `dashboard/tailwind.config.js` | 671 | React Frontend | Important | Tailwind CSS styling rules. |
| `dashboard/src/main.jsx` | 229 | React Frontend | Important | Bootstrapping script for mounting React App DOM. |
| `dashboard/src/index.css` | 2,264 | React Frontend | Important | Main styles mapping Tailwind directives. |
| `dashboard/src/components/Header.jsx` | 3,176 | React Frontend | Important | Renders main header bar showing system connectivity and health status. |
| `dashboard/src/components/Sidebar.jsx` | 3,271 | React Frontend | Important | Renders left navigation bar. |
| `dashboard/src/components/StatGrid.jsx` | 2,713 | React Frontend | Important | Renders stat cards (Hosts, Flows, Alerts, Retraining state). |
| `dashboard/src/components/AlertPanel.jsx` | 2,382 | React Frontend | Important | Displays scrolling alerts feed. |
| `dashboard/src/components/DeviceDetailsModal.jsx`| 9,817 | React Frontend | Important | Detailed device modal including history and manual override. |
| `dashboard/src/components/SecurityAnalytics.jsx`| 2,199 | React Frontend | Important | Renders analytics charts. |
| `scripts/check_topology.sh` | 17,694 | Orchestration | Important | Validates Mininet links, OVS controllers, and ONOS API health. |
| `scripts/repair_sdn.sh` | 14,177 | Orchestration | Important | Automates OVS rebuilding, ONOS restarting, and Mininet flushing. |
| `scripts/start_sdn.sh` | 8,687 | Orchestration | Important | Starts Mininet topology under ONOS control. |
| `scripts/stop_sdn.sh` | 1,896 | Orchestration | Important | Clears Mininet networks and OVS controller connections. |
| `scripts/mininet_traffic.py` | 5,242 | Orchestration | Important | Replays synthetic network traffic in Mininet. |
| `scripts/attack_replay.py` | 2,716 | Orchestration | Important | Executes simulated DDoS, PortScan, and Infiltration attacks. |
| `scripts/list_blocks.sh` | 3,368 | Orchestration | Important | Outputs active iptables rules and OVS flows. |
| `scripts/backup_data.sh` | 1,149 | Orchestration | Important | Script backing up databases and model pkl files. |
| `stop_project.sh` | 823 | Orchestration | Important | Stops all background backend APIs, agents, and dashboards. |

#### Tier 3: Supporting Files
These files include helper utilities, unit tests, configurations, and reference markdown guides.

| Relative Path | Size (Bytes) | Subsystem | Classification | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `brain/__init__.py` | 50 | Control Plane | Supporting | Initializes python package workspace. |
| `brain/check_models.py` | 264 | Control Plane | Supporting | Basic test checking if model pickle files can be loaded. |
| `brain/cleanup_db.py` | 2,284 | Control Plane | Supporting | Deletes mock hosts and resets state logs. |
| `brain/migrate_db.py` | 1,545 | Control Plane | Supporting | Runs basic SQLite column initialization. |
| `brain/mininet_verification.py` | 2,841 | Control Plane | Supporting | Utility script verifying controller pings inside Mininet. |
| `brain/test_phase6.py` | 2,926 | Control Plane | Supporting | Basic sanity test for ONOS client. |
| `db/__init__.py` | 0 | Database Layer | Supporting | Package initialisation. |
| `db/migrate_add_tables.py` | 1,735 | Database Layer | Supporting | Runs database migrations for policy rules. |
| `ml_training_v2/__init__.py` | 1,558 | ML Pipeline | Supporting | Package initialisation. |
| `ml_training_v2/evaluate_v2.py` | 10,269 | ML Pipeline | Supporting | Renders classification metrics report. |
| `v2_pipeline/__init__.py` | 0 | ML Pipeline | Supporting | Package initialisation. |
| `tests/__init__.py` | 16 | Tests | Supporting | Test suite initialisation. |
| `tests/test_ml_and_db.py` | 7,711 | Tests | Supporting | Tests ML inference and DB mappings. |
| `tests/test_onos_gating_and_tiers.py`| 6,426 | Tests | Supporting | Tests subnet filtering, gating, and trust mapping. |
| `tests/test_policy_engine.py` | 4,673 | Tests | Supporting | Tests policy mapping and ONOS routing. |
| `tests/test_trust_engine.py` | 5,011 | Tests | Supporting | Tests trust decay and recovery functions. |
| `dashboard/.gitignore` | 253 | React Frontend | Supporting | gitignore for dashboard folder. |
| `dashboard/postcss.config.js` | 80 | React Frontend | Supporting | postcss rules. |
| `dashboard/eslint.config.js` | 568 | React Frontend | Supporting | Linter configuration. |
| `dashboard/index.html` | 361 | React Frontend | Supporting | Main entry page for dashboard container. |
| `dashboard/src/App.css` | 2,891 | React Frontend | Supporting | App CSS styles. |
| `dashboard/src/assets` | - | React Frontend | Supporting | Frontend asset resources. |
| `dashboard/src/services` | - | React Frontend | Supporting | Services APIs wrappers. |
| `.gitignore` | 800 | Orchestration | Supporting | Workspace-wide git ignore rules. |
| `requirements.txt` | 577 | Orchestration | Supporting | Workspace pip packages list. |
| `brain/backend_requirements.txt` | 515 | Orchestration | Supporting | Backend-specific pip packages list. |
| `check_duplicates.py` | 1,879 | Control Plane | Supporting | Checks database for duplicate IP mappings. |
| `check_health.py` | 201 | Orchestration | Supporting | Basic server connection ping. |
| `check_model_dims.py` | 653 | ML Pipeline | Supporting | Inspects trained models for feature count. |
| `check_training.sh` | 1,292 | ML Pipeline | Supporting | Script verifying training datasets existence. |
| `cleanup_duplicates.py` | 2,912 | Control Plane | Supporting | Resolves duplicate IP mappings in database. |
| `syntax_check.py` | 4,228 | Orchestration | Supporting | Script executing code syntax analysis. |
| `test_api_flow.py` | 2,306 | Tests | Supporting | Replays single flow prediction requests. |
| `test_flows_dump.py` | 355 | Tests | Supporting | Simple script querying flow table database. |
| `test_hosts_dump.py` | 481 | Tests | Supporting | Simple script querying host database. |
| `PHASE_6_10_COMPLETION_REPORT.md`| 2,469 | Reference | Supporting | Completion report for ONOS implementation phases. |
| `README.md` | 13,063 | Reference | Supporting | High-level system descriptions and start guides. |
| `docs/` | - | Reference | Supporting | Project markdown guide documentation files. |

#### Tier 4: Generated Files
These files are automatically generated during system operation (logs, local databases, model pickles). They are not committed to source control.

| Relative Path | Subsystem | Classification | Purpose |
| :--- | :--- | :--- | :--- |
| `sdnsentinel.db` | Database Layer | Generated | Primary SQLite database file for hosts and logs. |
| `sdnsentinel.db-wal` | Database Layer | Generated | Write-Ahead Log for concurrent SQLite transactions. |
| `sdnsentinel.db-shm` | Database Layer | Generated | Shared Memory file used by SQLite WAL mode. |
| `enforcement_journal.json` | Control Plane | Generated | Stores active safety-gate approved SDN enforcement rules. |
| `models_v2/` | ML Pipeline | Generated | Active binary models (`scaler_v2.pkl`, `isolation_forest_v2.pkl`, `xgboost_model_v2.pkl`, `label_encoder_v2.pkl`, `feature_list_v2.json`). |
| `logs/backend.log` | Control Plane | Generated | Console logs for FastAPI backend server. |
| `logs/agent.log` | Control Plane | Generated | Console logs for traffic agent. |
| `logs/dashboard.log` | React Frontend | Generated | Console logs for Vite dashboard dev server. |
| `*.log` (Root) | Reference | Generated | Archived runtime log files. |

#### Tier 5: Deprecated & Unused Files
These files represent legacy components, corrupted databases, or test leftovers. They should be archived or deleted.

| Relative Path | Subsystem | Classification | Purpose / Status |
| :--- | :--- | :--- | :--- |
| `zerotrust_framework/` | Legacy Framework | Deprecated | Legacy directory superseded by the v2 models and hybrid-SDN architecture. |
| `sdnsentinel_corrupt_backup.db` | Database Layer | Deprecated | Corrupted database backup; should be removed. |
| `sdn_sentinel.db.archived` | Database Layer | Deprecated | Outdated SQLite database file. |
| `sentinel.db.archived` | Database Layer | Deprecated | Outdated SQLite database file. |
| `test_flows_out.txt` | Control Plane | Unused | Leftover stdout files from CLI tests. |
| `test_hosts_out.txt` | Control Plane | Unused | Leftover stdout files from CLI tests. |

---

## 3. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [File Audit Report](file_audit_report.md)
- Proceed to [Architecture Document](architecture_document.md)

