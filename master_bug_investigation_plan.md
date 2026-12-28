# SDN Sentinel — Master Bug Investigation & Resolution Plan (Version 7.1)

This document serves as the authoritative, evidence-backed execution framework for discovering, proving, and resolving runtime bugs across the SDN Sentinel Zero-Trust Architecture.

---

## 1. Engineering Governance & Principles

1. **Scientific Rigor:** Every bug is investigated as a scientific hypothesis. No component is assumed guilty or innocent without runtime evidence.
2. **Authoritative Evidence:** Every conclusion must cite concrete logs (`backend.log`), OpenFlow tables (`ovs-ofctl dump-flows`), ONOS REST responses, or database state snapshots.
3. **Gate-by-Gate Verification:** Execution paths are traced step-by-step. The investigation halts at the first failing gate to prevent downstream noise from obscuring root causes.
4. **No Speculative Fixes:** Implementation is strictly prohibited until a root cause achieves **100% Proven Confidence**.
5. **Single-Issue Scope:** Fixes must address only the proven failure point with the smallest safe modification, preserving unrelated state machine logic.
6. **Backend Freeze Policy:** The SDN backend and enforcement pipeline (`enforcement engine`, `queue`, `ONOS programming`, `OVS programming`, `rollback logic`) are now production-stable and frozen. No modifications are permitted unless a regression test demonstrates a broken invariant. All Version 7.1 work focuses exclusively on frontend correctness, state synchronization, presentation, UI completeness, persistence, and Isolate packet validation.

---

## 2. Active Bug Portfolio & Status (BUG-004 to BUG-011)

| Bug ID | Title | Status | Evidence | Next Action |
| :--- | :--- | :--- | :--- | :--- |
| **BUG-004** | Block Enforcement Rollback (`expected=DROP actual=BLOCKED`) | ✅ **RESOLVED** | Runtime testing shows Block enforcement succeeds, OVS/OpenFlow rules install correctly, traffic is blocked, no rollback occurs. | Freeze implementation. Only regression-test after future changes. |
| **BUG-005** | Verify Button HTTP 400 | ✅ **RESOLVED** | Verify API returns HTTP 200. Dashboard request succeeds. | Keep regression tests. |
| **BUG-006** | Startup Handshake Blocker | ✅ **RESOLVED** | Startup sequence now completes successfully. | Closed. |
| **BUG-007** | Restore HTTP 504 Timeout | ✅ **RESOLVED** | Restore executes successfully without timeout. | Keep regression tests. |
| **BUG-008** | Degraded / Throttle Enforcement Rollback | ✅ **RESOLVED** | Phase 11 verifies end-to-end THROTTLE execution across all 12 layers: API -> queue -> agent -> ONOS -> OVS meter 201 installed -> flow references meter -> restore removes meter -> regression passes. | Closed with regression coverage. Frontend UI completion tracked in BUG-017. |
| **BUG-009** | ONOS Flow Installation Failure | ✅ **RESOLVED** | OVS and ONOS synchronize correctly. Flow installation succeeds. | Closed with regression coverage. |
| **BUG-010** | Startup Network / NAT Failure | ✅ **RESOLVED** | Startup reaches READY. Internet preserved. Controller connected. No FORWARD chain destruction. | Freeze implementation. |
| **BUG-011** | Interactive sudo Starvation | ✅ **RESOLVED** | Privilege preflight and non-interactive startup implemented. | Closed. |

---

## 3. New Bugs Discovered During Runtime Validation (BUG-012 to BUG-020)

### BUG-012 — Trust Score Synchronization Failure
* **Status:** 🔴 Open
* **Symptoms:** Verify succeeds. API returns success. Trust score remains 70%. UI never reflects the expected trust update.
* **Investigation Path:** `Dashboard -> POST /api/action -> apply_action_logic() -> PolicyStateManager -> SQLite -> Frontend Refresh`. Determine whether the failure is in Database update, API response, or UI refresh.

### BUG-013 — Dashboard Notification Synchronization Failure
* **Status:** 🔴 Open
* **Symptoms:** Block works correctly. Restore works correctly. Dashboard still displays `Enforcement Failure` although enforcement succeeded.
* **Scope:** Notification system only. Do **not** modify the enforcement engine.
* **Investigation Path:** `verify_ovs_rule() -> notification dispatcher -> React notification panel`.

### BUG-014 — Device Status Synchronization Failure
* **Status:** 🔴 Open
* **Symptoms:** Current device state displays `Blocked` while Recent Alerts show `Normal` (or vice versa). Dashboard displays conflicting states.
* **Investigation Path:** `SQLite -> API -> WebSocket -> React Store -> Device Card -> Recent Alerts`.

### BUG-015 — Trust Score UI Scaling Error
* **Status:** 🔴 Open
* **Symptoms:** Telemetry displays values like `10000%` instead of `100%`. Likely double multiplication (`value * 100` when already percentage or formatted).

### BUG-016 — Recent Security Event Timestamp Formatting
* **Status:** 🔴 Open
* **Symptoms:** Dashboard displays broken vertical text (`05 \n 03 \n 01`) instead of proper timestamps (`18:40:35` or `2 sec ago`).

### BUG-017 — Manual Policies UI Incomplete
* **Status:** 🟡 Enhancement / Functional Defect
* **Symptoms:** Current page contains only `Block` and `Unblock`.
* **Expected:** Must match Host Monitoring page actions: `Trust`, `Rate Limit`, `Isolate`, `Block`, `Restore`, `Reset`.

### BUG-018 — Missing Rate Limit Dashboard Implementation
* **Status:** ✅ **RESOLVED**
* **Evidence:** Phase 11 audit confirms `THROTTLE` action passes all 12 layers forward and reverse propagation checks, openflow meter installation succeeds (`Meter 201 on of:0000000000000001`), and flow rules verify cleanly in OVS datapath.

### BUG-019 — Isolate Policy Verification
* **Status:** 🟡 Open
* **Requirement:** Current Isolate feature requires runtime verification. Expected behavior allowed: Gateway, Controller, Optional DNS, Management traffic. Blocked: Internet, Lateral movement, Host-to-host communication. Verify with actual packet tests rather than just rule installation.

### BUG-020 — UI Enforcement State Persistence
* **Status:** 🔴 Open
* **Requirement:** After an enforcement action (`Block`), refreshing the browser or restarting API should preserve `Status: Blocked`. Verify persistence across refresh, dashboard reconnect, and API restart.

### BUG-021 — Crash Recovery SLA Failure (<5s)
* **Status:** ✅ **RESOLVED**
* **Evidence:** Phase 4 crash audit confirms API server recovers from `kill -9` ungraceful process annihilation to READY state in 3.779s (under 5.0s SLA).

---

## 4. Recommended Execution Order

### Phase A — UI State Synchronization
* Resolve BUG-012 (Trust Score Sync)
* Resolve BUG-013 (Dashboard Notification Sync)
* Resolve BUG-014 (Device Status Sync)

### Phase B — Dashboard Corrections
* Resolve BUG-015 (Trust Score 10000% Scaling Error)
* Resolve BUG-016 (Event Timestamp Formatting)
* Resolve BUG-017 (Manual Policies UI Actions Completion)

### Phase C — Complete Remaining Enforcement Features
* Resolve BUG-018 (Rate Limit End-to-End Implementation)
* Resolve BUG-019 (Isolate Packet Verification)

### Phase D — Stability & Persistence
* Resolve BUG-020 (UI State Persistence across Refresh/Restart)
* Run the full regression suite (`tests/run_all_audit_phases.sh`) after each fix to ensure BUG-004 through BUG-011 remain resolved.

---

## 5. 10 Permanent Project Invariants & Engineering Rules

1. **Rule 1:** Infrastructure rules never belong to enforcement chains.
2. **Rule 2:** Enforcement never edits or deletes infrastructure rules.
3. **Rule 3:** Infrastructure survives container restarts and script executions.
4. **Rule 4:** Every enforcement action must be 100% reversible.
5. **Rule 5:** Every cleanup must be selective (never global `iptables -F`). Only `iptables -F SDN_SENTINEL` is allowed.
6. **Rule 6:** Every verification must cite concrete runtime evidence.
7. **Rule 7:** No destructive netfilter or OpenFlow operations during startup.
8. **Rule 8:** All enforcement commands must be idempotent.
9. **Rule 9:** Every transaction must have an explicit timeout.
10. **Rule 10:** Every timeout must trigger a clean rollback.
