# SDN Sentinel — Known Issues & Workarounds

* **Document Title**: Known Issues & Workarounds
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [technical_debt.md](technical_debt.md), [missing_components.md](missing_components.md), [README.md](README.md)

---

## 1. Active Backend & Control Plane Bugs
`✅ Verified from Source Code`

### 1. Unbounded Memory Cache in `anti_spoofing_detector.py`
- **Description**: The `AntispoofingDetector` tracks devices in `self.device_registry` and MAC/IP mappings in `self.ip_mac_map` without an eviction policy, which can lead to memory exhaustion over long runtimes in dynamic networks.
- **Impact**: Medium (slow memory growth).
- **Temporary Workaround**: Periodically restart the API server to clear the in-memory cache, or configure a cron job to restart the service during maintenance windows.

### 2. SQLite Database Lock Contentions
- **Description**: Background scanner sweeps and telemetry polls can write to the SQLite database concurrently, occasionally leading to database locks despite WAL mode optimizations.
- **Impact**: Medium (can delay telemetry commits).
- **Temporary Workaround**: The database wrapper implements an exponential backoff retry mechanism (up to 5 attempts over 30 seconds) to handle locked states.

---

## 2. Ingestion & Traffic Collection Bugs
`✅ Verified from Source Code`

### 1. Scapy Packet Sniffing Performance Bottlenecks
- **Description**: Scapy is implemented in Python and runs in user space, which can lead to packet drops on high-throughput interfaces (e.g. >100 Mbps).
- **Impact**: High (can lead to incomplete telemetry collection in busy environments).
- **Temporary Workaround**: Configure Scapy to capture only headers using interface filters (BPF filters), or restart the traffic agent if memory use spikes.

### 2. Cleartext credentials in ONOS Client REST API
- **Description**: The ONOS client sends default REST API credentials (`onos:rocks`) in cleartext over unencrypted HTTP requests on port 8181.
- **Impact**: High (security risk on shared networks).
- **Temporary Workaround**: Restrict port 8181 access to local hosts or private administration subnets.

---

## 3. Visual Frontend Dashboard Bugs
`✅ Verified from Source Code`

### 1. Redundant Rendering in Cytoscape Topology Graphs
- **Description**: The dashboard receives updates over WebSockets and re-renders the Cytoscape topology canvas on every update, occasionally causing visual flickering.
- **Impact**: Low (flickering in UI).
- **Temporary Workaround**: Minimize dashboard tabs switches and set the WebSocket polling rate to 5 seconds to reduce update frequency.

### 2. Manual UI Override Desync
- **Description**: Manual overrides on the dashboard can get out of sync with the backend journal on WebSocket connection drops.
- **Impact**: Medium.
- **Temporary Workaround**: Refresh the dashboard browser tab to force a full state sync with the backend database.

---

## 4. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Technical Debt Report](technical_debt.md)
- Proceed to [Risk Register](RISK_REGISTER.md)
