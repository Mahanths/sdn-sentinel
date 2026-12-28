# SDN Sentinel — Audit Master Index

* **Document Title**: Audit Master Index
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: All audit documentation files

---

## 1. Document Directory Map
`✅ Verified from Source Code`

This document serves as the top-level table of contents and navigation guide for the SDN Sentinel master engineering audit repository. Below is a structured directory of all audit modules:

### 1. Project Overview & Architecture
* [architecture_document.md](architecture_document.md): Renders Cytoscape/D3 interaction diagrams, data ingestion telemetry pipelines, and trust score math.
* [dependency_graph.md](dependency_graph.md): Maps Python imports, React modules, Docker configurations, DB schema relationships, and Mininet physical nodes.

### 2. Codebase Audits & Specifications
* [project_inventory.md](project_inventory.md): Master workspace registry containing size, status, and classifications of all files.
* [file_audit_report.md](file_audit_report.md): File-by-file metrics audit (imports, functions, dependencies, call paths, performance, and completions).
* [backend_audit.md](backend_audit.md): FastAPI endpoint references, transaction retry mechanisms, and background worker threads.
* [dashboard_audit.md](dashboard_audit.md): React client components, WebSocket integrations, and topology renderings.
* [database_documentation.md](database_documentation.md): SQLAlchemy/SQLite column schemas, index layouts, and read/write frequencies.
* [api_documentation.md](api_documentation.md): Detailed REST routing schemas and JSON WebSocket stream specifications.

### 3. Machine Learning & Networking
* [ml_audit.md](ml_audit.md): Two-stage classifier pipeline details, feature scalers, hyperparameters, and retraining.
* [networking_audit.md](networking_audit.md): OpenFlow 1.3 flow tables, priority zones, cookie masking namespaces, and bandwidth meters.

### 4. Operations, Guides & Verification
* [runtime_verification.md](runtime_verification.md): Command execution log separating actual environment outputs, expected behaviors, and status tags.
* [startup_guide.md](startup_guide.md): Set-up instructions, environment preparations, Docker stack launches, and validation procedures.
* [recovery_guide.md](recovery_guide.md): Fault-tolerance manuals addressing database corruptions, controller disconnects, and switch drops.
* [engineering_guidelines.md](engineering_guidelines.md): Code layout standards, logging patterns, naming conventions, and commit/deployment rules.

### 5. Completion Status, Debt & Risks
* [project_completion_report.md](project_completion_report.md): Subsystem completion statistics, completed modules registries, and verification requirements.
* [PROJECT_STATE.md](PROJECT_STATE.md): Maturity indexes, blockers list, resolved bugs tracker, and configuration snapshots.
* [technical_debt.md](technical_debt.md): Duplicate model files, database fragmentation, blocking HTTP calls, and memory caches analysis.
* [missing_components.md](missing_components.md): Mismatches between configuration specifications and actual implementation modules.
* [KNOWN_ISSUES.md](KNOWN_ISSUES.md): Log of all current unresolved bugs, dashboard visual anomalies, and temporary workarounds.
* [RISK_REGISTER.md](RISK_REGISTER.md): Probability-impact registers, detection mechanisms, and mitigations.
* [FINAL_ACCEPTANCE_CHECKLIST.md](FINAL_ACCEPTANCE_CHECKLIST.md): Verification checklists required before production sign-off.
* [implementation_order.md](implementation_order.md): Priority roadmap timeline and effort estimations.
* [TRACEABILITY_MATRIX.md](TRACEABILITY_MATRIX.md): End-to-end requirement traceability mapping.
* [AI_CONTEXT_MEMORY.md](AI_CONTEXT_MEMORY.md): Authoritative knowledge capture for future AI systems working on this codebase.

### 6. Unified Consolidation
* [master_audit_consolidated.md](master_audit_consolidated.md): Unified single-file compilation of all 32 audit reports, operational guides, and checklists.

---

## 2. Navigate Documents
`✅ Verified from Source Code`

Use the sidebar or the links above to navigate between audit components. Every document contains links to its related documents at the end to support navigation.
