# SDN Sentinel — Database Documentation Reference

* **Document Title**: Database Documentation Reference
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [backend_audit.md](backend_audit.md), [README.md](README.md)

---

## 1. Relational Database Schema
`✅ Verified from Source Code`

The SQLite database (`sdnsentinel.db`) is structured using a centralized star schema, with the `hosts` table acting as the primary key anchor.

---

## 2. Table Schemas & Storage Specifications
`✅ Verified from Source Code`

### 1. Table: `hosts`
- **Purpose**: Stores active host registration profiles and trust scoring states.
- **Columns & Data Types**:
  - `mac` (TEXT, PRIMARY KEY): Canonical MAC address.
  - `ip` (TEXT): Last observed IP address.
  - `hostname` (TEXT): Resolved hostname.
  - `vendor` (TEXT): Device OUI manufacturer.
  - `entity_type` (TEXT, default `"endpoint"`): Type of host (e.g. switch, controller, endpoint).
  - `status` (TEXT, default `"initializing"`): Security status (trusted, normal, monitor, rate_limit, isolate, blocked, dormant).
  - `trust` (REAL, default `50.0`): Trust score value.
  - `manual_action` (TEXT, default NULL): Override action if set.
  - `packet_count` (INTEGER, default 0): Accumulated packet counter.
  - `byte_count` (INTEGER, default 0): Accumulated byte counter.
  - `flow_count` (INTEGER, default 0): Accumulated flow counter.
  - `last_seen` (REAL): Unix timestamp of last seen packet.
- **Indexes**:
  - `idx_hosts_entity` on `hosts(entity_type)`
  - `idx_hosts_status` on `hosts(status)`
  - `idx_hosts_trust` on `hosts(trust)`
- **Read/Write Profile**:
  - **Read Frequency**: High (queried on every flow prediction and dashboard poll).
  - **Write Frequency**: High (updated during flow evaluations and background decay sweeps).

---

### 2. Table: `flows`
- **Purpose**: Logs historical network flow predictions evaluated by the ML pipeline.
- **Columns & Data Types**:
  - `id` (TEXT, PRIMARY KEY): Generated UUID or composite key.
  - `src_ip` (TEXT): Source IPv4 address.
  - `dst_ip` (TEXT): Destination IPv4 address.
  - `src_mac` (TEXT): Source MAC address.
  - `dst_mac` (TEXT): Destination MAC address.
  - `protocol` (TEXT): Transport layer protocol.
  - `anomaly_score` (REAL): Stage 1 Isolation Forest anomaly score.
  - `prediction_label` (TEXT): Stage 2 XGBoost classification label.
  - `confidence` (REAL): XGBoost classifier prediction confidence.
  - `timestamp` (REAL): Unix timestamp of prediction.
- **Foreign Keys**:
  - `src_mac` references `hosts(mac)`.
- **Indexes**:
  - `idx_flows_ts` on `flows(timestamp)`
- **Read/Write Profile**:
  - **Read Frequency**: Medium (queried for dashboard tables and forensic investigations).
  - **Write Frequency**: High (written to for every evaluated packet flow).

---

### 3. Table: `alerts`
- **Purpose**: Stores active security alarms triggered by the system.
- **Columns & Data Types**:
  - `id` (TEXT, PRIMARY KEY): Unique alert identifier.
  - `mac` (TEXT): Target host MAC address.
  - `alert_type` (TEXT): Threat category (DoS, Infiltration, IP_SPOOFING, etc.).
  - `severity` (TEXT): Threat severity (Low, Suspicious, Critical).
  - `message` (TEXT): Description of the event.
  - `timestamp` (REAL): Unix timestamp.
- **Foreign Keys**:
  - `mac` references `hosts(mac)` (Cascade on delete).
- **Indexes**:
  - `idx_alerts_ts` on `alerts(timestamp)`
- **Read/Write Profile**:
  - **Read Frequency**: Medium (queried for dashboard alert banners).
  - **Write Frequency**: Medium (written to when anomalies exceed configured thresholds).

---

### 4. Table: `policies`
- **Purpose**: Tracks active OpenFlow enforcement rules deployed to switches.
- **Columns & Data Types**:
  - `id` (TEXT, PRIMARY KEY): Policy identifier.
  - `target_mac` (TEXT): Target host MAC address.
  - `action` (TEXT): Enforcement action (block, rate_limit, isolate).
  - `priority` (INTEGER): Flow priority value.
  - `active` (INTEGER, default 1): Boolean flag.
  - `created_at` (REAL): Creation timestamp.
  - `expires_at` (REAL): Timeout timestamp.
- **Foreign Keys**:
  - `target_mac` references `hosts(mac)`.
- **Read/Write Profile**:
  - **Read Frequency**: Medium (queried by the policy engine during reconciliation).
  - **Write Frequency**: Low (written to when enforcement states transition).

---

## 3. SQLite Concurrency & Update Rules
`✅ Verified from Source Code`

- **Cascade Rules**: Deleting a host profile from `hosts` cascades deletion to its associated records in `alerts`, `policies`, and `trust_score_history`.
- **Concurrency Isolation**: Database operations are run with Write-Ahead Logging (`journal_mode=WAL`) enabled, allowing concurrent reads while the background scanner or telemetry thread is writing.

---

## 4. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [API Documentation](api_documentation.md)
- Proceed to [Technical Debt report](technical_debt.md)
