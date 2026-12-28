# SDN Sentinel — AI Context Memory Snapshot

* **Document Title**: AI Context Memory Snapshot
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [PROJECT_STATE.md](PROJECT_STATE.md), [README.md](README.md)

---

## 1. Project Objective & Scope
`✅ Verified from Source Code`

SDN Sentinel is a zero-trust Software Defined Networking (SDN) security framework. It combines machine learning anomaly detection with SDN control systems to identify and mitigate network-level threats in real-time.

---

## 2. System Architecture & Control Flows
`✅ Verified from Source Code`

The system architecture coordinates the flow of telemetry data, machine learning inference, and policy enforcement across the network:

```
                  ┌──────────────────────┐
                  │   React Dashboard    │
                  └──────────▲───────────┘
                             │ WebSocket updates
                  ┌──────────┴───────────┐
                  │  FastAPI API Server  │
                  └────▲────────────┬────┘
     /batch_predict    │            │
    (flow features)    │            │ get_hosts / enforce_policy
  ┌────────────────────┴──┐      ┌──▼───────────────────┐
  │ Traffic Agent (Scapy) │      │ ONOS REST / OVS CLI  │
  └──────────▲────────────┘      └──┬───────────────────┘
             │ sniff                │ OpenFlow 1.3
  ┌──────────┴────────────┐      ┌──▼───────────────────┐
  │   Network Endpoints   │◄─────┤  Open vSwitch (OVS)  │
  └───────────────────────┘      └──────────────────────┘
```

---

## 3. Important Implementation Decisions
`✅ Verified from Source Code`

1. **Two-Stage Machine Learning Ensemble**:
   - Stage 1 (Anomaly Detection): Unsupervised Isolation Forest model outputs an anomaly score based on 40 flow features.
   - Stage 2 (Threat Classification): If Stage 1 detects an anomaly, XGBoost classifies the threat category (DoS, Infiltration, etc.) and calculates a confidence score.
2. **Dynamic Trust Scoring**:
   - Host access adapts dynamically based on network observations. Trust scores range from 0 to 100, mapping to six enforcement states (trusted, normal, monitor, rate limit, isolate, blocked).
3. **SQLite Write-Ahead Logging (WAL)**:
   - Enabled to manage concurrent reads and writes from background scanning and telemetry tasks.

---

## 4. Environment Parameters & Locations
`✅ Verified from Source Code`

- **Active Services**: ONOS SDN Controller (Docker), FastAPI Backend, Scapy Traffic Agent, React Frontend (Vite).
- **Required Network Ports**:
  - `8181`: ONOS REST API.
  - `6653`: OpenFlow Switch Connection.
  - `5000`: FastAPI Backend REST / WebSockets.
  - `3000`: React Frontend Web UI.
- **Database Location**: `/home/mahanth-s/sdnproject/brain/sdnsentinel.db` (SQLite).
- **Model Directory Location**: `/home/mahanth-s/sdnproject/models_v2/` containing:
  - `isolation_forest_v2.pkl`
  - `xgboost_model_v2.pkl`
  - `feature_list_v2.json`
  - `label_encoder_v2.pkl`

---

## 5. Startup & Shutdown Operations
`✅ Verified from Source Code`

### Startup Sequence:
1. Start Docker containers: `docker-compose up -d onos`
2. Configure OVS bridge:
   ```bash
   sudo ovs-vsctl add-br s1
   sudo ovs-vsctl set-controller s1 tcp:127.0.0.1:6653
   sudo ovs-vsctl set bridge s1 protocols=OpenFlow13
   ```
3. Initialize the database schema: `python3 -m brain.database`
4. Start FastAPI server: `uvicorn api_server:app --host 0.0.0.0 --port 5000`
5. Start Traffic Agent: `sudo python3 brain/traffic_agent.py --interface s1`
6. Start Frontend: `npm run dev`

### Shutdown Sequence:
1. Terminate frontend dev server, traffic agent, and FastAPI processes.
2. Stop Docker containers: `docker-compose down`
3. Delete OVS bridge: `sudo ovs-vsctl del-br s1`

---

## 6. Future AI Bootstrapping Guide
`✅ Verified from Source Code`

When a new AI assistant begins work on this repository, they should execute the following steps:

1. **Read Core State Logs**:
   - Read `docs/audit/AI_CONTEXT_MEMORY.md` to understand system state.
   - Read `docs/audit/PROJECT_STATE.md` to check blockers and completion percentages.
2. **Verify SDN Infrastructure**:
   - Verify Docker containers status: `docker ps`
   - Verify OVS bridge connectivity: `sudo ovs-vsctl show`
   - Verify ONOS REST endpoints: `curl -s -u onos:rocks http://localhost:8181/onos/v1/devices`
3. **Verify Application Endpoints**:
   - Check FastAPI backend health: `curl -s http://localhost:5000/health` (requires backend start).
   - Check database schemas: `sqlite3 sdnsentinel.db ".tables"`
4. **Resume Development**:
   - Focus on Phase 3: database consolidation and async HTTP client refactoring.
   - Focus on Phase 4: background auto-unblocking thread implementation.

---

## 7. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Project State Ledger](PROJECT_STATE.md)
- Proceed to [Final Acceptance Checklist](FINAL_ACCEPTANCE_CHECKLIST.md)
