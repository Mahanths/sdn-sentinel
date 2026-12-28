# SDN Sentinel — Risk Register

* **Document Title**: Risk Register
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [KNOWN_ISSUES.md](KNOWN_ISSUES.md), [RECOVERY_GUIDE.md](RECOVERY_GUIDE.md), [README.md](README.md)

---

## 1. Risk Evaluation Registry
`✅ Verified from Source Code`

The register below tracks operational risks, detection mechanisms, mitigations, and fallback strategies:

### RISK-001: Packet Drops under High Network Load
- **Description**: Scapy traffic agent runs in user space, which can result in packet drops on links exceeding 100 Mbps.
- **Probability**: High
- **Impact**: High (can lead to incomplete telemetry data and missed threats).
- **Detection Method**: Compare Scapy received packet counts against OVS physical interface counters (`ovs-ofctl dump-ports`).
- **Mitigation**: Configure interface filters to capture only packet headers, and isolate the sniffer process on a dedicated CPU core.
- **Contingency Plan**: Migrate the traffic sniffer to a native packet capture engine (e.g. Libpcap or eBPF/XDP).
- **Current Status**: Open (Mitigations active).

---

### RISK-002: ONOS SDN Controller Connection Drop
- **Description**: The Open vSwitch bridge loses connection to the central ONOS controller due to network failures.
- **Probability**: Low
- **Impact**: High (breaks reactive forwarding rules installation).
- **Detection Method**: Query OVS bridge status: `is_connected` returns `false` under `ovs-vsctl show`.
- **Mitigation**: Configure OVS bridge fail mode to `secure` to prevent unauthenticated forwarding.
- **Contingency Plan**: Deploy local fallback rules using `ovs-ofctl` directly on the switch to route critical traffic.
- **Current Status**: Open (Mitigations active).

---

### RISK-003: SQLite Database Corruption
- **Description**: Power failures or write collisions corrupt the SQLite database file (`sdnsentinel.db`).
- **Probability**: Low
- **Impact**: High (loss of registered host profiles and audit logs).
- **Detection Method**: Startup check executes `PRAGMA integrity_check;` and throws an error if it doesn't return `ok`.
- **Mitigation**: Enable WAL mode (`journal_mode=WAL`) and set connection timeouts to 30.0s to manage concurrent writes.
- **Contingency Plan**: The initialization script backs up corrupted databases to `sdnsentinel_corrupt_backup.db` and rebuilds the tables.
- **Current Status**: Open (Mitigations active).

---

### RISK-004: Model Serialization Failures
- **Description**: Retraining output files get corrupted, preventing the API server from loading models on startup.
- **Probability**: Low
- **Impact**: High (prevents machine learning inference).
- **Detection Method**: `V2InferenceEngine._load_artifacts()` fails and throws a load exception.
- **Mitigation**: Validate the structure and format of newly trained models before copying them to `/models_v2`.
- **Contingency Plan**: Revert to the last known good baseline model binary saved in the backup directory.
- **Current Status**: Open (Mitigations active).

---

### RISK-005: Control Plane Interception
- **Description**: An attacker intercepts cleartext HTTP basic credentials (`onos:rocks`) on the control network.
- **Probability**: Medium
- **Impact**: High (unauthorized control over switches and routing).
- **Detection Method**: Log audit shows unauthorized API calls originating from unknown IP addresses.
- **Mitigation**: Configure ONOS to enforce HTTPS for REST APIs and change the default administrative credentials.
- **Contingency Plan**: Block unauthorized access using local firewalls (`iptables`) on the controller host.
- **Current Status**: Open (Mitigations active).

---

## 2. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Recovery Guide](RECOVERY_GUIDE.md)
- Proceed to [KNOWN_ISSUES.md](KNOWN_ISSUES.md)
