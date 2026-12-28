# SDN Sentinel — Configuration Audit Report

* **Document Title**: Configuration Audit Report
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [PROJECT_STATE.md](PROJECT_STATE.md), [README.md](README.md)

---

## 1. YAML Configuration: `config/sentinel_config.yaml`
`✅ Verified from Source Code`

This file governs backend telemetry, model configurations, and policy priorities:

| Section | Parameter | Default Value | Purpose | Where Loaded |
| :--- | :--- | :--- | :--- | :--- |
| **`onos`** | `ip` | `"127.0.0.1"` | IP address of the ONOS REST API server. | `brain/onos_client.py` |
| **`onos`** | `port` | `8181` | Port of the ONOS REST API server. | `brain/onos_client.py` |
| **`onos`** | `poll_interval` | `2.0` | Seconds between telemetry collection polls. | `brain/onos_telemetry.py` |
| **`ovs`** | `bridge_name` | `"ovs-br0"` | Target Open vSwitch bridge. | `brain/onos_client.py` |
| **`server`** | `port` | `5000` | FastAPI server listening port. | `brain/api_server.py` |
| **`ml`** | `models_dir` | `"models_v2"` | Folder containing serialized pickles. | `v2_pipeline/inference_v2.py` |
| **`ml`** | `malicious_threshold`| `0.5` | Minimum probability to classify a flow as attack. | `brain/api_server.py` |
| **`trust`** | `initial_score` | `70.0` | Default trust score for newly discovered devices. | `brain/api_server.py` |
| **`policy`** | `protected_ips` | `["127.0.0.1", "10.0.0.100", ...]` | IPs that cannot be isolated or blocked. | `brain/policy_engine.py` |
| **`policy`** | `cookie_namespace` | `"0x5D4E000000000000"` | OpenFlow cookie header mask. | `brain/onos_client.py` |
| **`traffic`** | `interface` | `"any"` | Raw socket packet interface to sniff. | `brain/traffic_agent.py` |
| **`database`** | `url` | `"sqlite:////...db"` | SQLite database connection string. | `db/database.py` |

---

## 2. Docker Compose: `docker-compose.yml`
`✅ Verified from Source Code`

Defines container infrastructure and network permissions:

- **`services.brain.network_mode`**: Set to `"host"`. Required for the Scapy traffic agent to sniff packets directly on the host interface.
- **`services.brain.privileged`**: Set to `true`. Required for the container to modify routing tables and iptables rules on the host.
- **`services.brain.volumes`**: Maps host files to container directories:
  - `./brain/sdn_sentinel.db` mapped to `/app/brain/sdn_sentinel.db` (persists state).
  - `./models_v2` mapped to `/app/models_v2` (makes model files available for inference).
- **`services.dashboard.ports`**: Maps container port 3000 to host port 3000.

---

## 3. Python Backend Dependencies: `brain/backend_requirements.txt`
`✅ Verified from Source Code`

Core Python libraries required by the FastAPI server and ML pipeline:

- **`fastapi==0.104.1`**: Core API server framework.
- **`uvicorn==0.24.0`**: ASGI server manager.
- **`pandas==2.0.3`**: Data manipulation library used for feature reindexing.
- **`numpy==1.24.3`**: Array manipulation library used for preprocessing.
- **`scikit-learn==1.3.0`**: Machine learning library containing Isolation Forest model classes.
- **`xgboost==2.0.0`**: Gradient boosting classifier library.
- **`sqlalchemy==2.0.23`**: ORM used to interact with the SQLite database.
- **`scapy==2.5.0`**: Packet sniffer library used by the traffic agent.

---

## 4. Frontend Configuration files
`✅ Verified from Source Code`

### `dashboard/vite.config.js`
- **Purpose**: Defines Vite build plugins and dev server settings.
- **Content**: Configures React plugins (`@vitejs/plugin-react`) to compile JSX components.

### `dashboard/tailwind.config.js`
- **Purpose**: Defines Tailwind css utility styles and theme overrides.
- **Content**: Configures HSL color mappings to style trust and enforcement states:
  - `trust.high`: mapped to `--trust-high` HSL variable (Green).
  - `trust.med`: mapped to `--trust-med` HSL variable (Amber).
  - `trust.low`: mapped to `--trust-low` HSL variable (Red/Orange).
  - `attack`: mapped to `--attack` variable (Red).

---

## 5. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [API Documentation](api_documentation.md)
- Proceed to [Database Documentation](database_documentation.md)
