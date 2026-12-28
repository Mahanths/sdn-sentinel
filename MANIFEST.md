# SDN Sentinel — System Manifest (Version 7.1)

## Core Backend & Control Plane (Frozen Subsystem)
* `brain/api_server.py` — Main FastAPI REST Server & Enforcement Controller
* `brain/onos_client.py` — OpenFlow 1.3 REST Interface & Rule Injection Engine
* `brain/traffic_agent.py` — Live PCAP Capture & Feature Extraction Engine
* `brain/database.py` — SQLite WAL Connection Manager (`sdnsentinel.db`)

## Frontend React Dashboard (`dashboard/src/`)
* `components/FlowForensics.jsx` — Live Flow Forensics table with normalized telemetry confidence progress bars.
* `components/DeviceDetailsModal.jsx` — Host deep-dive modal with normalized telemetry confidence scaling.
* `components/ModelStats.jsx` — Machine learning model accuracy and feature importance display.
* `components/AlertPanel.jsx` — Real-time threat alert stream with non-wrapping relative timestamp formatter (`formatTimestamp`).
* `components/Header.jsx` — System header with live operational readiness and digital clock.
* `components/Policies.jsx` — Manual security policies interface supporting all 7 enforcement actions.

## Automated Audit Suite (`tests/`)
* `tests/run_all_audit_phases.sh` — Master audit campaign runner.
* `tests/audit_enforcement_12layers.py` — 12-layer verification harness.
* `tests/audit_isolate_pcap.py` — BUG-019 multi-path packet verification script.
* `tests/test_ui_persistence.py` — BUG-020 multi-tier persistence verification harness.
* `tests/audit_ui_consistency.py` — UI parity audit harness.

## Documentation & Deliverables
* `BUG_CLOSURE_REPORT.md` — Authoritative bug lifecycle report (BUG-004 to BUG-021).
* `PRODUCTION_READINESS_AUDIT_REPORT.md` — Complete architecture and test validation report.
* `PRODUCTION_CERTIFICATE.md` — Formal production readiness certificate.
* `master_bug_investigation_plan.md` — Master governance document.
