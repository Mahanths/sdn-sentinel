# SDN Sentinel — System Architecture Document

* **Document Title**: System Architecture Document
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [dependency_graph.md](dependency_graph.md), [README.md](README.md), [project_inventory.md](project_inventory.md)

---

## 1. Interaction Architecture Diagram
`✅ Verified from Source Code`

The diagram below maps the complete path of control, telemetry, and enforcement interactions from the security analyst down to the network endpoints.

```mermaid
graph TD
    User["👤 Security Analyst (Browser)"]
    Dashboard["💻 React Dashboard UI (Port 5173)"]
    API["⚡ FastAPI REST Server (Port 5000)"]
    SOCStore["🧠 SOCStore In-Memory Cache"]
    DB["🗄️ SQLite Database (sdnsentinel.db)"]
    Policy["🛡️ Policy Engine (L4 Enforcement)"]
    Trust["📈 Trust Scoring Engine"]
    MLPipeline["🤖 Two-Stage ML Inference (40/41 Features)"]
    ONOS["🌐 ONOS Controller (Port 8181)"]
    OVS["🔌 Open vSwitch (OVS dataplane)"]
    TrafficAgent["📡 Traffic Agent (Scapy Collector)"]
    Endpoints["🔌 Network Endpoints (Hosts h1-h4)"]

    %% Interactions
    User -- "1. Inspects / Triggers Manual Override" --> Dashboard
    Dashboard -- "2. WebSocket connection / REST actions" --> API
    API -- "3. Read/Write State Cache" --> SOCStore
    SOCStore -- "4. Commit audit logs / hosts state" --> DB
    API -- "5. Trigger Trust Calculation" --> Trust
    Trust -- "6. Evaluate Trust Decay & Recovery" --> SOCStore
    API -- "7. Directs actions" --> Policy
    Policy -- "8. Evaluates Rules & Immunities" --> ONOS
    MLPipeline -- "9. Generate anomaly score & threat class" --> API
    TrafficAgent -- "10. Capture packets & extract features" --> Endpoints
    TrafficAgent -- "11. Submit batch flows (/batch_predict)" --> API
    ONOS -- "12. Install/Delete OpenFlow Rules (Flow Tables)" --> OVS
    OVS -- "13. Block / Rate-Limit Traffic" --> Endpoints
    API -- "14. Telemetry Discovery (GET /hosts, /devices)" --> ONOS
    OVS -- "15. Validate rules (ovs-ofctl dump-flows)" --> Policy

    classDef critical fill:#f96,stroke:#333,stroke-width:2px;
    classDef important fill:#9cf,stroke:#333,stroke-width:1px;
    class API,Policy,Trust,MLPipeline,ONOS,TrafficAgent critical;
    class Dashboard,OVS,DB,SOCStore important;
```

---

## 2. Component Telemetry & Control Pipeline
`✅ Verified from Source Code`

### Telemetry Pipeline (Data Ingestion)
1. **Packet Capture**: The Scapy collector in `brain/traffic_agent.py` sniffs raw Ethernet frames from the configured interface.
2. **Bidirectional Aggregation**: Packets are grouped by 5-tuple (IP source, IP destination, source port, destination port, protocol).
3. **Feature Extraction**: When a flow finalizes (idle timeout, FIN/RST flags, or packet threshold), 40 CICFlowMeter features are computed.
4. **Validation Gating**: Features are sanitized by `brain/flow_validator.py` to ensure feature list alignment and prevent all-zero or malformed data injection.
5. **Inference Submission**: Validated features are POSTed as a JSON array to `http://localhost:5000/batch_predict`.

### Inference & Trust Pipeline (Processing)
1. **Inference Dispatching**: `brain/api_server.py` receives the batch prediction request and queries the `ModelManager` (referencing `v2_pipeline/inference_v2.py`).
2. **Two-Stage ML Inference**:
   - **Stage 1 (Unsupervised)**: The Isolation Forest scores the scaled features.
   - **Stage 2 (Supervised)**: The Isolation Forest anomaly score is appended as the 41st feature, and the XGBoost classifier predicts class labels (Benign, DoS, Probe, Infiltration, Web Attack) and probabilities.
3. **Trust Evolution**:
   - **Benign Flow**: Increment trust score by $+2.0 \times \text{confidence}$ (adjusted by benign streak, capped at $100.0$).
   - **Malicious Flow**: Decrement trust score by $-\text{penalty} \times \text{confidence}$ (penalty is $-20.0$ for attacks, $-8.0$ for generic anomalies, clamped at $0.0$).
4. **Spoofing Evaluation**: In parallel, `brain/anti_spoofing_detector.py` checks IP-MAC consistency and TTL OS signatures. Spoofing detections trigger immediate $-100.0$ (certain) or $-65.0$ (likely) penalties.

### Enforcement Pipeline (Control)
1. **State Reconciliation**: `SOCStore.reconcile_policy_state()` checks the new trust score and maps it to a lifecycle state and enforcement action.
2. **Safety Gate Verification**: Before committing rules to the datapath, `brain/onos_client.py` verifies:
   - The device is not on the permanent protection whitelist (e.g. gateway `10.0.0.100` or loopback `127.0.0.1`).
   - The enforcement is recorded in `/home/mahanth-s/sdnproject/enforcement_journal.json`.
3. **Enforcement Execution**:
   - **ONOS API Mode**: Pushes OpenFlow rules (DROP, METER bandwidth caps, or isolate) to ONOS REST endpoints (`/onos/v1/flows/{deviceId}`).
   - **OVS Fallback Mode**: Directly executes `ovs-ofctl add-flow` commands over SSH/local terminal on the target switch.
4. **Datapath Verification**: The ONOS client queries OVS via `ovs-ofctl dump-flows` to confirm the rule's cookie, priority, source, and action string match exactly.

---

## 3. Mathematical Models & Formulas
`✅ Verified from Source Code`

### Trust Evolution Formula
The trust score $T_t$ of a device at step $t$ is calculated dynamically based on network observations.

#### 1. On Benign Flow (Trust Recovery)
$$T_t = \min\left(100.0, T_{t-1} + \Delta T_{\text{benign}}\right)$$
$$\Delta T_{\text{benign}} = \text{base\_delta} \times C \times \left(1.0 + \frac{\min(S_b, 20)}{20.0}\right)$$
Where:
- $C$ is the ML prediction confidence (range $[0.0, 1.0]$).
- $S_b$ is the consecutive benign flow streak.
- $\text{base\_delta}$ depends on the device's lifecycle state:
  - `monitor`: $2.0$
  - `initializing`: $1.0$
  - `recovering` or other: $0.5$

#### 2. On Malicious Flow (Trust Penalty)
$$T_t = \max\left(0.0, T_{t-1} - \Delta T_{\text{malicious}}\right)$$
$$\Delta T_{\text{malicious}} = \text{penalty} \times C$$
Where:
- $\text{penalty} = 20.0$ if the XGBoost prediction class indicates an active attack (DoS, Probe, etc.).
- $\text{penalty} = 8.0$ if the flow is flagged as generic anomaly/malformed.

#### 3. Idle Decay Formula
Calculated in the background maintenance loop (every 40-second scanner cycle):
$$T_t = \max\left(30.0, T_{t-1} - \Delta T_{\text{decay}}\right)$$
$$\Delta T_{\text{decay}} = \frac{\Delta t_{\text{idle}}}{60.0} \times 0.05$$
Where:
- $\Delta t_{\text{idle}}$ is the idle time in seconds since the last active flow.
- Trust is clamped at a minimum of $30.0$ via idle decay to prevent unprovoked transitions to blocked states.
- Switches and Controllers are immune to idle decay.

---

## 4. 6-Tier Trust Levels & State Transitions
`✅ Verified from Source Code`

The system maps the numeric trust score into six operational security tiers.

| Tier | Trust Score Range | Lifecycle State | Enforcement Action | Operational Status |
| :--- | :--- | :--- | :--- | :--- |
| **1** | $[85.0, 100.0]$ | `trusted` | `normal` | Full SDN forwarding, regular monitoring. |
| **2** | $[70.0, 85.0)$ | `normal` | `normal` | Full SDN forwarding, regular monitoring. |
| **3** | $[60.0, 70.0)$ | `monitor` | `normal` | Inline ML inspection, frequent telemetry sampling. |
| **4** | $[45.0, 60.0)$ | `rate_limit` | `rate_limit` | Throttled bandwidth via OpenFlow meter. |
| **5** | $[30.0, 45.0)$ | `isolate` | `isolate` | Quarantined. Only ARP and DHCP forwarded. |
| **6** | $[0.0, 30.0)$ | `blocked` | `blocked` | Drop all ingress and egress packets on switch. |

### Lifecycle State Machine Transitions
Transitions are evaluated during every state update. Transitions must adhere to the validation matrix in `brain/api_server.py:is_transition_allowed()`.

```
                  ┌───────────────┐
                  │ Initializing  │
                  └───────┬───────┘
                          │ (Graduation)
                          ▼
                  ┌───────────────┐
                  │    Monitor    │◄─────────────────┐
                  └─┬─────┬─────┬─┘                  │
        ┌───────────┘     │     └───────────┐        │
        ▼                 ▼                 ▼        │ (Recovery)
   ┌─────────┐       ┌─────────┐       ┌─────────┐   │
   │RateLimit│       │ Isolate │       │ Blocked │───┘
   └─────────┘       └─────────┘       └─────────┘
```

#### Transition Constraints:
- Direct transition from `initializing` to `blocked` or `isolate` is blocked unless an attack is classified with confidence $>90\%$.
- Manual overrides bypass the trust scoring engine entirely, freezing the state until cleared by the analyst.

---

## 5. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Dependency Graph](dependency_graph.md)
- Proceed to [Networking Audit](networking_audit.md)
