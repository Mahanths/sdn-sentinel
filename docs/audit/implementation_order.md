# SDN Sentinel — Implementation Timeline & Action Plan

* **Document Title**: Implementation Timeline & Action Plan
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [development_timeline.md](development_timeline.md), [README.md](README.md), [project_completion_report.md](project_completion_report.md)

---

## 1. Implementation Roadmap & Timeline
`✅ Verified from Source Code`

The roadmap is structured into four sequential phases to address code quality, security vulnerabilities, and feature gaps.

| Phase | Milestone / Task | Status | Priority | Estimated Effort | Dependencies | Target Schedule |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Phase 1** | **Two-Stage ML Pipeline & Telemetry** | Completed | Critical | - | - | Q1 2026 |
| **Phase 1** | **ONOS REST Integration & OVS datapath** | Completed | Critical | - | - | Q2 2026 |
| **Phase 1** | **React Frontend Dashboard** | Completed | High | - | - | Q2 2026 |
| **Phase 2** | **Project Auditing & Documentation** | In Progress | Critical | 3 Days | All completed code assets | Current |
| **Phase 3** | **Model & Database Consolidation** | Pending | High | 1 Day | Phase 2 Audit approval | Next Sprint |
| **Phase 3** | **Secure Credentials Management** | Pending | High | 1 Day | None | Next Sprint |
| **Phase 3** | **Non-blocking Asynchronous API** | Pending | Medium | 3 Days | `brain/onos_client.py` | Next Sprint |
| **Phase 4** | **Automatic Policy Unblocking** | Future | High | 2 Days | `brain/api_server.py` | Future Sprint |
| **Phase 4** | **Custom Config Trust weights** | Future | Medium | 1 Day | `brain/api_server.py` | Future Sprint |
| **Phase 4** | **Traffic Redirection & Mirroring** | Future | Low | 4 Days | ONOS REST interfaces | Future Sprint |

---

## 2. Action Plan Specifications
`✅ Verified from Source Code`

### Phase 3: Hardening & Consolidation
#### Task 3.1: Model & Database Consolidation
- **Description**: Consolidate model binary files to the root `/models_v2/` directory and remove duplicates from `/brain` and `/ml_training_v2`. Enforce absolute paths for `sdnsentinel.db` to prevent database fragmentation.
- **Priority**: High
- **Estimated Effort**: 1 Day
- **Risk**: Low (requires updating path references in `api_server.py` and `train_v2_adapted.py`).

#### Task 3.2: Secure Credentials Management
- **Description**: Replace hardcoded credentials in `onos_client.py` and `onos_bootstrap.py` with environment variable lookups. Configure ONOS to use HTTPS.
- **Priority**: High
- **Estimated Effort**: 1 Day
- **Risk**: Low.

#### Task 3.3: Non-blocking HTTP Client Refactoring
- **Description**: Refactor `onos_client.py` to use `httpx.AsyncClient` instead of the blocking `requests` library, preventing API freezes during network timeouts.
- **Priority**: Medium
- **Estimated Effort**: 3 Days
- **Risk**: Medium (requires updating calling functions in `api_server.py` to handle async/await patterns).

---

## 3. Phase 4: Feature Extensions
`✅ Verified from Source Code`

#### Task 4.1: Automatic Policy Unblocking
- **Description**: Implement a background loop in `api_server.py` that checks the age of active blocks. If a block exceeds the configured timeout, restore access automatically to allow the device to rebuild its trust score.
- **Priority**: High
- **Estimated Effort**: 2 Days
- **Risk**: Medium.

#### Task 4.2: Policy Redirect & Mirroring
- **Description**: Implement redirection (to Honeypots) and port mirroring rules using the ONOS REST API to expand threat response capabilities.
- **Priority**: Low
- **Estimated Effort**: 4 Days
- **Risk**: High (requires testing OpenFlow rule interactions in Mininet).

---

## 4. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Project Completion Report](project_completion_report.md)
- Proceed to [Development Timeline](development_timeline.md)
