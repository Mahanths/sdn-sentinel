# SDN Sentinel — Engineering Guidelines

* **Document Title**: Engineering Guidelines
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [README.md](README.md)

---

## 1. Coding Conventions & Standards
`✅ Verified from Source Code`

### 1. Python Codebase (Control Plane & ML)
- **Style Compliance**: Code must conform to PEP8 standards.
- **Naming Conventions**:
  - Variable and function names must use snake_case (`reconcile_onos_flows`).
  - Class names must use PascalCase (`ONOSClient`).
  - Constants must use UPPER_CASE (`COOKIE_NAMESPACE`).
- **Docstrings**: Classes and public methods must include descriptive docstrings detailing arguments and exceptions.

### 2. Frontend React Codebase
- **Style Compliance**: Code should follow modern ES6 conventions.
- **Components Structure**: Components must be modular and structured as functional components with hooks.
- **Aesthetics**: Follow the Tailwind and CSS guidelines to maintain a sleek dark theme.

---

## 2. Directory Structure Map
`✅ Verified from Source Code`

```
/home/mahanth-s/sdnproject/
├── brain/                  # FastAPI control server, ONOS client, Scapy sniffer
├── config/                 # YAML configuration profiles
├── dashboard/              # React frontend workspace (Vite)
│   ├── src/                # Components and layout hooks
│   └── public/             # Static web resources
├── db/                     # Declarative database models (SQLAlchemy)
├── docs/                   # Documentation directories
│   └── audit/              # Audit reports and ledger files
├── ml_training_v2/         # Model retraining scripts and datasets
├── models_v2/              # Serialized machine learning models
├── scripts/                # Launch scripts and systemd definitions
└── v2_pipeline/            # Two-stage preprocessing and inference pipeline
```

---

## 3. Logging Policies
`✅ Verified from Source Code`

- **Log Level**: Use `INFO` for normal operational logs, `WARNING` for transient issues (e.g. SQLite database locked retries), and `ERROR` for failures requiring attention.
- **Format**: Include timestamp, log level, and the originating module name:
  ```python
  logging.basicConfig(format="%(asctime)s - %(levelname)s - [%(name)s] - %(message)s")
  ```
- **Rotations**: Logs must be configured to rotate once they reach 50 MB, keeping up to 5 historical log files.

---

## 4. Testing & Verification Rules
`✅ Verified from Source Code`

- **Unit Tests**: Place unit tests in the `/tests` directory. Run tests using `pytest` to verify API endpoints and trust calculations.
- **SDN Topology Simulation**: Use Mininet to simulate network topologies and verify policy engine enforcement actions (`normal`, `rate_limit`, `isolate`, `blocked`).
- **Telemetry Verification**: Verify flow tables and bandwidth throttling rules directly on switches using OVS tools:
  ```bash
  sudo ovs-ofctl dump-flows s1 -O OpenFlow13
  ```

---

## 5. Deployment & Version Control Rules
`✅ Verified from Source Code`

- **Versioning**: Follow Semantic Versioning guidelines (e.g. `vMajor.Minor.Patch`).
- **Commit Messages**: Use semantic commit structures:
  - `feat: <description>`: For new features.
  - `fix: <description>`: For bug fixes.
  - `docs: <description>`: For documentation updates.
- **Deployment**: Deploy services using the `docker-compose.yml` stack. Manage startup and teardown states using the `sdn-sentinel.service` systemd unit.

---

## 6. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Startup Guide](startup_guide.md)
- Proceed to [Recovery Guide](recovery_guide.md)
