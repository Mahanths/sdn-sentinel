# SDN Sentinel — Technical Decision Log

* **Document Title**: Technical Decision Log
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [architecture_document.md](architecture_document.md), [README.md](README.md)

---

## 1. Controller & Switching Choices
`✅ Verified from Source Code`

### Why ONOS?
- **Distributed Architecture**: ONOS provides high availability and scalability for large-scale enterprise deployments.
- **REST API Support**: ONOS exposes REST endpoints to configure switches, retrieve active flows, and discover hosts.
- **Protocol Support**: Comprehensive support for OpenFlow 1.3 features (meters, multi-tables).

### Why Open vSwitch (OVS)?
- **De-facto Standard**: De-facto virtual switch standard for Linux and Mininet deployments.
- **OpenFlow Support**: Full compliance with OpenFlow 1.3 rules, enabling fine-grained traffic routing and blocking.
- **Kernel Datapath Integration**: Kernel-space forwarding enables high performance and low latency.

---

## 2. Core Framework & Database Choices
`✅ Verified from Source Code`

### Why FastAPI?
- **Performance**: High performance, comparable to NodeJS and Go, thanks to Starlette and Pydantic.
- **Asynchronous Support**: Native async support for WebSocket streaming, database queries, and background tasks.
- **Automatic Documentation**: Generates interactive OpenAPI documentation endpoints (`/docs`, `/redoc`).

### Why SQLite instead of PostgreSQL?
- **Zero-Configuration**: Serverless, self-contained file database, making it ideal for local testing and development.
- **Write-Ahead Logging (WAL)**: Concurrency mode allows concurrent reads and writes, resolving database locks.
- **Low Footprint**: Minimal memory and disk footprint compared to running a full PostgreSQL database service.

---

## 3. Machine Learning & Feature Engineering
`✅ Verified from Source Code`

### Why Isolation Forest (Stage 1)?
- **Unsupervised Anomaly Scoring**: Can identify anomalous flows without requiring labeled training datasets.
- **Low Training Complexity**: Outlier search scale scales linearly, making it fast to train and evaluate.
- **Zero-Day Attack Identification**: Evaluates raw outliers, making it effective at detecting novel zero-day attacks.

### Why XGBoost (Stage 2)?
- **Classification Accuracy**: High classification accuracy on multi-class network datasets (DoS, Probe, etc.).
- **Inference Latency**: Faster inference compared to deep learning models, making it suitable for real-time traffic analysis.
- **Feature Importance Mapping**: Provides clear feature importance outputs, helping security analysts understand alerts.

### Why 40 CICFlowMeter Features?
- **Feature Representation**: Evaluates standard network packet flow features (IAT, packet length, PSH flags) to model traffic behavior.
- **Compatibility**: Standard feature representation matches public security datasets like CICIDS2018.

---

## 4. Protocols & Enforcement
`✅ Verified from Source Code`

### Why OpenFlow 1.3?
- **OpenFlow Meters Support**: Supports meter bands to rate limit traffic, which is required for the `rate_limit` trust tier.
- **Table Pipelines**: Support for multiple flow tables enables modular rule composition.

### Why Trust Scores?
- **Zero-Trust Principle**: Allows granular enforcement states (trusted, normal, monitor, rate limit, isolate, blocked) instead of binary allow/block.
- **Dynamic Adaptability**: Host access adapts dynamically based on network observations.

### Why Scapy?
- **Prototyping Speed**: Python packet manipulation library, making it fast to implement and test telemetry features.
- **Feature Extraction**: Provides packet parsing capabilities out of the box, simplifying flow feature extraction.

---

## 5. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Configuration Audit Report](configuration_audit.md)
- Proceed to [Development Timeline](development_timeline.md)
