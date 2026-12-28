# SDN Sentinel — Backend & Database Integration Audit

* **Document Title**: Backend & Database Integration Audit
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [api_documentation.md](api_documentation.md), [README.md](README.md), [database_documentation.md](database_documentation.md)

---

## 1. API Endpoint Catalog
`✅ Verified from Source Code`

Source: `brain/api_server.py`

| Route | Method | Payload / Arguments | Response Schema | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `/health` | GET | None | `{"status": "operational", "db_connected": true}` | Service readiness probe. |
| `/predict` | POST | Single flow features dictionary | Prediction results (`flow_result` schema) | Evaluates a single packet flow. |
| `/batch_predict` | POST | Array of flow features | Array of prediction results | Evaluates flow batches. |
| `/hosts` | GET | None | `{"hosts": [...]}` | Retrieves cached host inventory. |
| `/hosts/{device_id}` | GET | path: `device_id` | Host detail dictionary | Retrieves details for a specific MAC. |
| `/alerts` | GET | None | `{"alerts": [...]}` | Retrieves active security alerts. |
| `/config` | GET | None | Configuration JSON | Reads `config.json` parameters. |
| `/config` | POST | Configuration JSON | `{"status": "saved"}` | Updates `config.json` parameters. |
| `/network/topology` | GET | None | Topology map data (nodes, links) | Renders active cytoscape topologies. |
| `/admin/retrain` | POST | None | `{"status": "training_started"}` | Triggers background model training. |
| `/ws` | WebSocket | WS connection | Event payloads (`DEVICE_UPDATED`, etc.) | Feeds live event streams. |

---

## 2. Database Transaction Stability & Retry Logic
`✅ Verified from Source Code`

Source: `brain/api_server.py`

To address SQLite lock contention (since SQLite only allows a single writer at a time), the backend implements a transaction retry mechanism with exponential backoff:

### Retry Algorithm:
- **Max Retries**: $5$
- **Initial Backoff**: $0.1$ seconds
- **Retry Condition**: Catches `sqlalchemy.exc.OperationalError` (or `sqlite3.OperationalError`). If the error string contains `"locked"`, the retry loop is executed.
- **Backoff & Jitter**:
  $$\text{sleep\_time} = \text{backoff} + \text{random.uniform}(0, \text{backoff})$$
  $$\text{backoff} = \text{backoff} \times 2$$
  Adding random jitter prevents multiple threads from attempting to access the database at the same time.
- **Fail-Safe**: If the transaction fails after 5 attempts, a fatal error is raised, and the database connection rolls back (`db.rollback()`).

---

## 3. Background Thread Daemon Operations
`✅ Verified from Source Code`

Source: `brain/api_server.py`

The backend manages three background threads to handle telemetry and network discovery:

### 1. Network Discovery Scanner
- **Target**: `NetworkScanner._scan_loop()`
- **Interval**: 40 seconds (30s sleep + 10s processing)
- **Actions**:
  - Parses the local ARP cache (`/proc/net/arp`) to identify LAN devices.
  - Runs high-speed ARP sweeps on the monitored subnet.
  - Updates host metadata in the database.
  - Runs trust decay logic: reduces host trust scores by $-0.05$ per minute of idle time.

### 2. Active Flow Cache Expiration
- **Target**: `ModelManager._active_flow_maintenance()`
- **Interval**: 10 seconds
- **Actions**:
  - Scans `self.active_flows` cache.
  - Evicts flow entries that have been inactive for more than 60 seconds to prevent memory leaks.

### 3. ONOS Telemetry Poller
- **Target**: `ONOSTelemetryCollector._poll_loop()`
- **Interval**: 2.0 seconds
- **Actions**:
  - Queries `/onos/v1/hosts` and `/onos/v1/devices` to discover switches and active hosts.
  - Updates the topology map inside `SOCStore` cache.

---

## 4. WebSocket Broadcast System
`✅ Verified from Source Code`

Source: `brain/api_server.py`

```
  [Device State Update] ➔ [safe_broadcast(payload)] ➔ [ConnectionManager.broadcast(payload)] ➔ [WebSocket clients]
```

- **Manager**: `ConnectionManager` class.
- **Connection Registry**: Maintains a thread-safe list of active WebSocket connections (`self.active_connections`).
- **Broadcast Method**:
  ```python
  async def broadcast(self, message: dict):
      for connection in self.active_connections:
          try:
              await connection.send_json(message)
          except Exception:
              self.active_connections.remove(connection)
  ```
- **Updates**: Sends events (`DEVICE_UPDATED`, `ALERT_GENERATED`) to dashboard clients, keeping the UI up to date in real-time.

---

## 5. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Database Documentation](database_documentation.md)
- Proceed to [API Documentation](api_documentation.md)
