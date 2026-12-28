# SDN Sentinel — Architectural Gap & Missing Components Report

* **Document Title**: Architectural Gap & Missing Components Report
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [configuration_audit.md](configuration_audit.md), [README.md](README.md), [technical_debt.md](technical_debt.md)

---

## 1. Blueprint vs Actual Code Gaps
`✅ Verified from Source Code`

Several configuration parameters defined in the system blueprint (`sentinel_config.yaml`) are not implemented in the codebase:

### 1. Missing Redirection and Port Mirroring Policies
- **Blueprint**: `sentinel_config.yaml` defines priorities for redirection and port mirroring:
  - `policy.priorities.redirect`: `35000`
  - `policy.priorities.mirror`: `30000`
- **Actual Code**: `policy_engine.py` only implements four enforcement states: `normal`, `rate_limit`, `isolate`, and `blocked`. Redirection (e.g. to a Honeypot) and Port Mirroring are not implemented.
- **Impact**: Traffic from suspicious hosts cannot be mirrored or redirected for analysis, limiting security options.

### 2. Hardcoded Trust Penalties (Ignored Config Weights)
- **Blueprint**: `sentinel_config.yaml` specifies weights for trust calculation:
  - `trust.weights.anomaly_score`: `0.35`
  - `trust.weights.malicious_probability`: `0.35`
  - `trust.weights.historical_behavior`: `0.15`
  - `trust.weights.recovery_rate`: `0.10`
  - `trust.weights.time_decay`: `0.05`
- **Actual Code**: The trust scoring engine in `api_server.py` ignores these weights. Instead, it uses hardcoded values:
  - Benign recovery: Increases trust score by $+2.0 \times \text{confidence}$.
  - Attack penalty: Decrements trust score by $-20.0 \times \text{confidence}$.
  - Generic anomaly penalty: Decrements trust score by $-8.0 \times \text{confidence}$.
- **Impact**: Changes to the trust weights in `sentinel_config.yaml` will have no effect on system behavior, making configuration confusing.

### 3. Missing Auto-Unblock Execution Thread
- **Blueprint**: `sentinel_config.yaml` specifies a `flow_timeout` of 60 seconds for temporary enforcement rules.
- **Actual Code**: The background loops do not implement auto-unblocking. Once a device is blocked or isolated, its trust score remains low until it receives benign traffic (which is blocked by the OVS drop rule) or an administrator manually clears the block.
- **Impact**: Blocked devices can never recover automatically since they cannot generate the benign traffic required to rebuild trust.
- **Recommendation**: Implement a background task that automatically restores access to devices after the configured timeout expires.

---

## 2. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Technical Debt Report](technical_debt.md)
- Proceed to [Implementation Order Report](implementation_order.md)
