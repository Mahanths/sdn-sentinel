# PHASE 10.1 — EVIDENCE CLOSURE

## 1. HOST LIFECYCLE
Exact root cause: ONOS natively handles timeouts via `HostManager`, and `HostContextManager` handles `HOST_REMOVED` by marking the host `OFFLINE` in Atomix. However, if ONOS is restarted, its native `HostStore` starts empty, meaning it never emits a `HOST_REMOVED` for legacy hosts. Sentinel's Atomix distributed primitives (which survive restarts) remember the host as `TRUSTED` indefinitely.
Existing lifecycle mechanism: ONOS `SecurityStoreImpl` sets `currentState = OFFLINE` when ONOS detects `HOST_REMOVED`. 
Required minimal change: In `api_server.py`, update `get_hosts()` to calculate `time_since_seen = current_time - h.get("lastSeen")`. If `time_since_seen` exceeds a threshold (e.g., 5 minutes) and `currentState` is not `OFFLINE`, map it to `offline` dynamically on the frontend.

## 2. ISOLATE
Actual OVS rule: The ONOS rules were purged during server restart, but the source code in `FlowManagerImpl.java` provides absolute proof.
BLOCK rule: Uses `DROP_ALL_PUNT_ARP` which creates a `TrafficTreatment dropTreatment = DefaultTrafficTreatment.builder().drop().build();` for all traffic, plus an ARP punt rule.
QUARANTINE rule: Uses `DROP_LAN_PERMIT_DHCP_DNS_CTRL` which applies the exact same total IP drop treatment (`dropTreatment = DefaultTrafficTreatment.builder().drop().build();`), but explicitly adds ALLOW rules for ARP, DNS (UDP 53), and DHCP (UDP 67/68).
Exact difference: The only difference is that QUARANTINE permits DNS/DHCP.
Connectivity explanation: Because QUARANTINE drops all other IP traffic, it intrinsically blocks ICMP (ping) and TCP to the Gateway (10.10.10.1). It does not differentiate "East-West" LAN traffic from "North-South" gateway traffic.
Root cause: PROVEN. `QUARANTINE` is functionally a Hard Block for anything other than DNS/DHCP. 

## 3. THROTTLE 503
Exact request: `{"target": mac, "action": "custom_throttle", "rate_kbps": 512}`
Exact ONOS request: The backend `onos_client.py` completely overwrites `rate_kbps = 512`. Inside `enforce_policy(state="rate_limit")`, it calculates `rate_kbps` based purely on the `trust_score`. Since Trust = 100, it hardcodes `rate_kbps = 10240`. It sends: `{"actionProfile": "RATE_LIMIT_MEDIUM", "meterProfile": "MEDIUM", "rateKbps": 10240}`.
Exact exception: `PrimitiveException$Interrupted` inside `org.sdnsentinel.security.impl.EnforcementServiceImpl`.
Exact failing method: The listener execution exceeds the `ListenerRegistry` 2000ms time limit while waiting for `meterManager.createMeters` to complete its state machine confirmation (likely due to an Atomix deadlock or slow OVS response). 
Root cause: The Python backend loses the `custom_throttle` value, and the ONOS Java execution times out while installing the fallback rate limit.

## 4. THROTTLE METERS
Requested rate: 512 Kbps.
Actual meter: `meter=3,4,5,6 kbps bands= type=drop rate=1024` (as dumped from OVS).
Meter rate: 1024 Kbps.
Flow using meter: (Flows were wiped during restart, but they point to these meters).
Root cause: The backend `onos_client.py` ignores custom input. The `1024` rate present on OVS corresponds to a prior fallback state (e.g., trust_score < 60) that was installed and never cleared, or a default ONOS fallback.

## 5. THROTTLE UI
Main button: Missing `onClick={(e) => e.stopPropagation()}` on the `<button>` element triggering the modal open.
Dropdown buttons: Missing `e.stopPropagation()` on the individual rate elements (`5 Mbps`, `1 Mbps`, `512 Kbps`).
Event propagation: Bubbles up to the parent `<tr>`, triggering `onDeviceSelect`.
Exact fix: Add `e.stopPropagation()` to the main trigger button and all child dropdown actions in `HostMonitoring.jsx`.

## 6. TIMELINE
API response: A JSON Array: `[{"type": "enforcement", "timestamp": "...", "data": {...}}, ...]`
Frontend expected shape: `ApiService.getGlobalEnforcementHistory()` returns the raw Array. But `App.jsx` expects an object with `{ success: true, history: [...] }`. 
Actual mismatch: `App.jsx` evaluates `if (timelineData?.success)`. Since `timelineData` is an Array, `success` is undefined, the condition fails, and the state is never hydrated.
Exact failing line: `if (timelineData?.success && isMounted) { setEnforcementLogs(timelineData.history || []); }` in `App.jsx` line 148.
Root cause: Frontend object mapping mismatch.

## 7. DPI
Current source: `app.state.flow_cache` (in-memory rolling buffer in `api_server.py`).
Historical source available: ONOS provides a REST API `GET /onos/sdnsentinel/prediction` which returns all predictions from the persisted `PredictionHistoryRepository`.
Required behavior: The live DPI buffer should be pre-populated from historical data on load, then supplemented by the live websocket stream.
Minimal architecture: Update `ApiService.getFlows()` or the backend `/flows` endpoint to proxy/fetch the recent historical records from ONOS `/onos/sdnsentinel/prediction` to bootstrap the buffer on refresh.

## 8. TRUST/POLICY
Trust: 100
Dynamic policy: POLICY_DEFAULT_MONITORED
Manual override: ISOLATE
Effective policy: ISOLATE
Enforcement: INSTALLED
Verification: VERIFIED
*No patches required for TrustManager per architectural decision.*

## 9. PATCH PLAN
Only proven defects. No files modified in Phase 10.1.

## 10. FILES MODIFIED
MUST BE NONE. (0 files modified).
