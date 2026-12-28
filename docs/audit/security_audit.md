# SDN Sentinel — Security Audit Report

* **Document Title**: Security Audit Report
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [file_audit_report.md](file_audit_report.md), [README.md](README.md), [KNOWN_ISSUES.md](KNOWN_ISSUES.md)

---

## 1. Subsystem Security Model
`✅ Verified from Source Code`

The SDN Sentinel leverages a zero-trust model where every device starts in a low-trust `initializing` state. Devices only progress to higher trust states through continuous validation of benign traffic.

### Threat Matrix & System Actions
| Threat Category | Target | Vector | Detection Source | System Defense / Mitigation |
| :--- | :--- | :--- | :--- | :--- |
| **ARP Spoofing** | Datapath | Fake MAC/IP bindings | `anti_spoofing_detector.py` | Immediate IP-MAC map inconsistency flag ➔ Decrement trust score by $-100.0$ ➔ ONOS Block flow. |
| **Denial of Service (DoS)** | Switch / Hosts | Traffic Flooding | `inference_v2.py` (XGBoost) | Classify flow as DoS (conf $>0.5$) ➔ Decrement trust by $-20.0 \times C$ ➔ Apply ONOS Meter rule / Block flow. |
| **Network Probing / Scan** | Topology | Port Scanning | `inference_v2.py` (XGBoost) | Classify flow as PortScan ➔ Decrement trust by $-20.0 \times C$ ➔ Apply ONOS Rate Limit flow. |
| **Man-in-the-Middle (MitM)** | Datapath | Intermediate route hijacking | `anti_spoofing_detector.py` | Check TTL variations in `detect_spoofing()` ➔ Flag OS Mismatch (conf $0.70$) ➔ Decrement trust by $-65.0$. |
| **Control Plane Hijacking** | Backend | Unauthorized API REST calls | `api_server.py` | Gating rules restrict `/predict` to traffic agent; whitelist limits controller REST. |

---

## 2. Anti-Spoofing & OS Fingerprinting Analysis
`✅ Verified from Source Code`

Source: `brain/anti_spoofing_detector.py`

### Mechanism
The anti-spoofing module executes three sequential validation steps on every active flow prediction:
1. **IP-MAC Consistency Verification**: Tracks a mapping of IP-to-MAC associations (`self.ip_mac_map`). If a flow contains a registered IP but has a different MAC address, an `IP_SPOOFING` alert is triggered.
   - **Certain Penalty**: If confidence $\ge 0.9$, a $-100.0$ trust score penalty is returned, immediately forcing the device to a `blocked` lifecycle state.
2. **TTL OS Fingerprint Signature Check**: Tracks a baseline TTL value (`record.ttl_baseline`) per MAC address. A variation larger than $10$ units triggers an `OS_MISMATCH` alert.
   - **Likely Penalty**: If confidence is in the $[0.7, 0.9)$ range, a $-65.0$ penalty is applied, which drops the trust score below the isolation threshold ($45.0$).
3. **Port Origin Heuristics**: Compares active TCP/UDP ports against a historical port set for the host. While not triggering an immediate block, port deviations are flagged as anomalies.

---

## 3. Policy Gating & Switch Immunity
`✅ Verified from Source Code`

Source: `brain/policy_engine.py`, `brain/onos_client.py`

To prevent denial of service of the control plane (self-isolation or grid deadlock), the policy engine implements safety gating:

### Whitelisting & Switch Immunity
- **Switch Protection**: Switches (e.g. `of:0000000000000001`) are classified early by the ONOS client. Standard lifecycle transitions are bypassed for switches. They are assigned an immutable status of `Trusted`, a trust score of $100.0$, and are marked as `enforcement_exempt = True`.
- **IP Protection Whitelist**: Any IP listed in `policy.protected_ips` (e.g. the ONOS controller host `10.0.0.100` or gateway `192.168.0.1`) cannot be blocked or isolated.
- **Enforcement Validation**: The ONOS client verifies datapath enforcement by executing `ovs-ofctl dump-flows` and comparing cookies. If a rule installation fails, it deletes the rule and falls back to a clean state to prevent stale rules from blocking traffic.

---

## 4. Vulnerabilities and Mitigations
`✅ Verified from Source Code`

### 1. Cleartext Controller Credentials
- **Vulnerability**: `onos_client.py` and `onos_bootstrap.py` transmit API credentials (`onos:rocks`) over unencrypted HTTP requests on port 8181.
- **Severity**: High
- **Exploit Scenarios**: A passive attacker sniffing traffic on the control subnet can extract credentials and make REST calls to modify the network topology.
- **Mitigation**: Configure ONOS to enforce HTTPS (TLS) on the REST interface, update credentials from default values, and pass them as environment variables instead of hardcoded strings.

### 2. Scanner Command Execution
- **Vulnerability**: `NetworkScanner._scan_loop()` in `api_server.py` uses shell execution (`subprocess.check_output(cmd, shell=True)`) to query routing tables.
- **Severity**: Medium
- **Exploit Scenarios**: If inputs to shell queries are not sanitized, a compromised device could attempt command injection.
- **Mitigation**: Avoid using `shell=True` and pass arguments as lists (`['ip', 'route', 'get', '8.8.8.8']`) or use native Python libraries (e.g., `pyroute2`).

### 3. Missing API Authentication
- **Vulnerability**: The FastAPI endpoints `/predict`, `/batch_predict`, and `/config` do not require authentication or API keys.
- **Severity**: High
- **Exploit Scenarios**: An attacker inside the network can spoof prediction POST requests to alter trust scores of arbitrary devices, or change configuration parameters to disable autonomous blocking.
- **Mitigation**: Implement token-based authentication (JWT or API keys) and restrict endpoint access to localhost or the traffic agent's IP address.

---

## 5. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Performance Audit Report](performance_audit.md)
- Proceed to [Risk Register](RISK_REGISTER.md)
