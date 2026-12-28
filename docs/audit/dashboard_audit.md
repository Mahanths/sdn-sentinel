# SDN Sentinel — React Dashboard Architecture Audit

* **Document Title**: React Dashboard Architecture Audit
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [api_documentation.md](api_documentation.md), [README.md](README.md), [engineering_guidelines.md](engineering_guidelines.md)

---

## 1. Component Interface Specifications
`✅ Verified from Source Code`

Source: `dashboard/src/components/`

The dashboard is structured into individual React subcomponents:
- **`Header.jsx`**: Displays overall system status (e.g. `SDN Sentinel: Operational`), ONOS connection states, and global alert counts.
- **`Sidebar.jsx`**: Handles client routing/tab management (Dashboard, Hosts, Topology, Trust, Policies, ML Models, Forensics).
- **`StatGrid.jsx`**: Displays overview cards showing:
  - Active hosts count.
  - Telemetry flow throughput.
  - Number of blocked/isolated devices.
  - Model retraining status.
- **`NetworkTopology.jsx`**: Interactive D3/Force-directed SVG graph rendering the network structure.
- **`HostMonitoring.jsx`**: The main device registry grid showing MAC addresses, associated IPs, vendor OUIs, trust scores, and manual override options.
- **`TrustScores.jsx`**: Renders charts showing trust decay history and device status over time.
- **`Policies.jsx`**: Admin dashboard to manage security zones (Trusted, Quarantine, Guest) and manual rule overrides.
- **`ModelStats.jsx`**: Displays charts showing model accuracy, confusion matrices, and inference count history.
- **`FlowForensics.jsx`**: Renders the CSV export and database logs search table.
- **`DeviceDetailsModal.jsx`**: Multi-tab pop-up modal display detailing a host's history, active flows, and whitelist status.

---

## 2. WebSocket Real-Time Synchronization
`✅ Verified from Source Code`

Source: `dashboard/src/App.jsx`

The dashboard maintains state sync with the FastAPI backend using a persistent WebSocket connection:

### Connection Lifecycle:
1. **Instantiation**: `new WebSocket("ws://" + window.location.hostname + ":5000/ws")`
2. **Reconnection Engine**: If the WebSocket connection fails or drops, the dashboard attempts to reconnect using an exponential backoff algorithm:
   - **Initial Delay**: $1000$ ms.
   - **Multiplier**: $2$ (caps at $30,000$ ms delay).
3. **Atomic State Updates**:
   - Receives update payloads (e.g., `DEVICE_UPDATED` or `ALERT_GENERATED`).
   - Merges the updated host properties into the `hosts` state array in React:
     ```javascript
     setHosts(prev => {
       const idx = prev.findIndex(h => h.device_id === updatedHost.device_id);
       if (idx > -1) {
         const next = [...prev];
         next[idx] = updatedHost;
         return next;
       }
       return [updatedHost, ...prev];
     });
     ```
   - Triggers re-rendering only for affected child nodes.

---

## 3. Network Switch Rendering Engine
`✅ Verified from Source Code`

Source: `dashboard/src/components/NetworkTopology.jsx`

The network topology map displays Open vSwitch and ONOS controller linkages:

### D3 Node Classification:
- **Controller Node**: Renders as a Pink `#f43f5e` circle representing the central ONOS brain.
- **Switch Nodes**: Identified by ID prefixes (e.g. `of:`). Renders as a Cyan `#06b6d4` square labeled `OVS:xx`.
- **Switch Placement**: Switch coordinates are fixed horizontally in the center of the graph (`fx = width / 2`) to organize the layout.
- **Endpoint Nodes**: Circular nodes color-coded by their enforcement state:
  - `normal` / `trusted`: Green `#22c55e`
  - `rate_limit`: Amber `#f59e0b`
  - `isolate`: Orange `#ea580c`
  - `blocked`: Red `#ef4444`
  - `dormant`: Gray `#6b7280`

### Link Layout:
- **Switch-Gateway Link**: Renders control lines connecting OVS switches to the central controller.
- **Host-Switch Link**: Renders lines connecting endpoints to their attached switch port (`switch_port`).

---

## 4. Alert Visual Triggers
`✅ Verified from Source Code`

- **Counters**: Active alerts increment red count badges in the Header and Sidebar.
- **Color Coding**: Alerts are styled based on severity:
  - `Critical` (trust score $<30$ or active spoofing): Red text with a flashing border.
  - `Suspicious` (trust score $<60$): Orange background.
  - `Low`: Blue accent.
- **Device Details**: Selecting a flagged node highlights it in the topology map and opens the `DeviceDetailsModal` showing the alert history log.

---

## 5. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Backend Audit](backend_audit.md)
- Proceed to [API Documentation](api_documentation.md)
