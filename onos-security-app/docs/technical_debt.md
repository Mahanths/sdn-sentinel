# SDN Sentinel — Technical Debt Register (`docs/technical_debt.md`)

> [!IMPORTANT]
> **Strict Engineering Governance (`Rule 14`)**
> No scattered `TODO`, `FIXME`, or `XXX` comments are permitted across source code files. Any architectural refinement, pending optimization, or structural debt must be logged cleanly in this register with an explicit priority, owner, and resolution plan.

---

## Active Technical Debt Ledger

| Issue ID | Issue Description | Reason | Impact | Priority | Owner | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`TD-001`** | **WebSocket Live Event Streaming for Dashboard (`GET /dashboard/stream`)** | Slice 5 implemented pre-populated JSON snapshots (`GET /dashboard/status/{id}`) via polling; long-polling or WebSocket push is ideal for ultra-low latency dashboards. | Operators currently refresh or poll endpoints every `1-5s` during active demonstrations rather than receiving server-sent events (`SSE`). | `LOW` | Core Team | `PLANNED` (Post-Stage 6) |
| **`TD-002`** | **Dynamic Meter Band Tuning (`MeterProfile`)** | `SynFloodDemoScenario` uses a hardcoded 1000 pps meter profile (`MeterProfile`). Dynamic threshold tuning based on ML anomaly confidence scores would improve real-time adaptability. | Hardcoded QoS limits require manual profile adjustment for non-standard network topologies. | `MEDIUM` | ML Team | `PLANNED` (Stage 7) |
| **`TD-003`** | **Multi-Tenancy Role-Based Access Control (`AuthorizationValidator`)** | Currently supports role checking (`OperatorRole.OPERATOR`, `SECURITY_ADMIN`, `NETWORK_ENGINEER`). Multi-tenant domain isolation (e.g., Tenant A vs Tenant B switches) is not yet enforced. | All `SECURITY_ADMIN` operators have global visibility across all managed ONOS data-plane switches. | `LOW` | Security Team | `PLANNED` (Stage 7) |
