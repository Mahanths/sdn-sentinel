# SDN Sentinel — Architecture Decision Records Index (`ADR_INDEX.md`)

> [!IMPORTANT]
> **Architecture Constitution (`Rule 14` / `Invariant 12`)**
> Every architectural decision or boundary change requires an explicit ADR. This index tracks the permanent design decisions governing SDN Sentinel.

---

## Active & Reserved ADR Ledger

| ADR ID | Decision Title | Scope & Key Invariants | Status | Date |
| :--- | :--- | :--- | :--- | :--- |
| **`ADR-001`** | [Hub-and-Spoke Coordinator Architecture](./ADR-001.md) | Single-writer lock management (`LockManager`), sequential phase orchestration, recovery reconciliation. | `ACCEPTED` / `FROZEN` | 2026-06 |
| **`ADR-002`** | [Append-Only Repository & Event Journaling](./ADR-002.md) | Zero in-place SQL/map updates (`Rule 6`), event sourcing (`ExecutionJournal`), immutable DTO state folding. | `ACCEPTED` / `FROZEN` | 2026-06 |
| **`ADR-003`** | [Dataplane Adapter & Hardware Isolation](./ADR-003.md) | Read-only hardware observation (`Rule 8`), `OnosDataplaneAdapter` isolation (`Rule 15`), zero ONOS leakage. | `ACCEPTED` / `FROZEN` | 2026-06 |
| **`ADR-004`** | [Sequential Short-Circuit Verification Engine](./ADR-004.md) | 6-phase pipeline (`Device->Flow->Meter->Policy->Consistency->Drift`), 7-tier confidence scoring, fail-fast (`UNREACHABLE=20`). | `ACCEPTED` / `FROZEN` | 2026-07 |
| **`ADR-005`** | [Single-Writer Metrics Registry & Observability](./ADR-005.md) | Lock-free counters (`LongAdder`), zero client-side dashboard calculation (`Rule 10`), pre-computed `EnforcementDashboardDTO`. | `ACCEPTED` / `FROZEN` | 2026-07 |
| **`ADR-006`** | [Polymorphic Command Bus & Handler Registry](./ADR-006.md) | Switch-free dynamic dispatch (`CommandHandler`), audit separation (`CommandAuditRecord`), payload checksum immutability. | `ACCEPTED` / `FROZEN` | 2026-07 |
| **`ADR-007`** | [Demo Plugin Architecture & Deterministic Scenarios](./ADR-007.md) | Dynamic OSGi hot-swapping (`DemoScenario`), exact difficulty/topology metadata, self-verifying baselines (`100 score`). | `ACCEPTED` / `FROZEN` | 2026-07 |
| **`ADR-008`** | *Role-Based Access Control & Command Validation* | `OperatorRole` hierarchy (`OPERATOR`, `SECURITY_ADMIN`, etc.), ticket validation (`AuthorizationValidator`). | `RESERVED` (Sub-Slice 6.4A) | Pending |
| **`ADR-009`** | *Execution Journal Replay Engine* | Forensic transaction playback and state audit verification. | `RESERVED` (Sub-Slice 6.4B) | Pending |
| **`ADR-010`** | *Pre-Computed Dashboard WebSocket Streaming* | Server-Sent Events (`SSE`) and WebSocket push for real-time operator UI updates without polling (`TD-001`). | `RESERVED` (Stage 7) | Pending |
