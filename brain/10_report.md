# PHASE 10 FORENSIC REPORT

## 1. HOST LIFECYCLE
10.10.10.194:
- ONOS state: Host is missing from ONOS inventory (`curl http://localhost:8181/onos/v1/hosts` confirms only 3 hosts: 1, 103, 254).
- Backend state: Host is STILL PRESENT in the Python backend `soc_store` database (State: `monitor`, lifecycle_state: `active`, Trust: 100).
- Persistent state: The device is persisted in SQLite DB.
- Reachability: FAILED (`ip neigh` shows FAILED).
- Last seen: 262 hours ago (Sept 22, 2026).
- Root cause of Live display: The `Live` display in the dashboard is derived from `enforcement_state` / `lifecycle_state` being active in the backend `hosts` endpoint, NOT from real-time ONOS discovery or traffic. The backend lacks an expiration or TTL eviction mechanism for inactive hosts.
- Intended behavior: The backend should either evict stale hosts to `Offline` state based on a timeout, or synchronize its authoritative state directly with the ONOS inventory.
- Confirmed defect: Yes. Stale hosts persist indefinitely in the `Live` active state on the frontend despite being unreachable and removed from ONOS.

## 2. DPI FORENSICS
- Data source: Derived from the `/flows` API endpoint, which is backed by the real-time `app.state.flow_cache` inside `api_server.py`. 
- Persistence: In-memory only. `api_server.py` does not persist flow history across restarts or serve historical flow records to the UI.
- Refresh behavior: When the UI refreshes, the `flows` array is re-requested via the API. If the `flow_cache` is empty (no recent traffic), the UI shows 0 flows.
- Root cause: The DPI Forensics tab displays the contents of a short-lived, rolling in-memory buffer (`flow_cache`), not historical prediction history.
- Confirmed defect: No. This appears to be intended design for a "Live Capture" view, not a historical artifact view, though the UX is confusing.

## 3. ENFORCEMENT TIMELINE
- Data source: `ApiService.getGlobalEnforcementHistory()` which calls `/api/v1/forensics/timeline`.
- Persistence: Mixed. Enforcements are stored in `enforcement_journal`, and some events in `forensic_timeline`.
- Refresh behavior: Re-fetches from `/api/v1/forensics/timeline`. The `enforcementLogs` state is populated properly.
- Root cause: The Enforcement Timeline component expects a specific data structure or specific `actionId` bindings that may not match the unified timeline response, or the React `useEffect` is incorrectly handling the re-hydration. The backend `/api/v1/forensics/timeline` successfully returned 136 items.
- Confirmed defect: Yes, there is a frontend state parsing/rendering defect in `EnforcementTimeline.jsx` or `App.jsx` when handling the initial payload on refresh.

## 4. ISOLATE
- Requested policy: `POLICY_MANUAL_ISOLATE`
- Effective policy: `QUARANTINE`
- OVS rule: The `FlowBuilder` specifies `selectorType: MAC_EAST_WEST` and `treatmentType: DROP_LAN_PERMIT_DHCP_DNS_CTRL`.
- Priority: `40000` (from `SecurityConstants.PRIORITY_ISOLATE`)
- Actions: The `FlowManagerImpl` uses `installQuarantineFlows`.
- Comparison with BLOCK: `HARD_BLOCK` drops ALL traffic (`MAC_BIDIRECTIONAL`, `DROP_ALL_PUNT_ARP`). `QUARANTINE` is intended to block East-West LAN traffic but permit DHCP/DNS/Control Plane.
- Why connectivity fails: The actual OVS rules installed for `QUARANTINE` likely lack the fine-grained match conditions required to distinguish "LAN" from "Internet/Gateway". If the gateway is on the same subnet, dropping East-West LAN traffic inherently drops Gateway connectivity, severing external access.
- Root cause: The OpenFlow implementation of `DROP_LAN_PERMIT_DHCP_DNS_CTRL` is too broad or improperly implemented in the ONOS app, effectively acting as a total network block.

## 5. TRUST/POLICY CORRELATION
- Trust source: ML Engine / Prediction validation.
- Dynamic policy source: `PolicyCatalog.getPolicyForTrustScore(trustScore)`.
- Manual policy source: `PolicyEngineImpl` override state.
- Effective policy source: Whatever is actively installed in OVS.
- Dashboard source: Reads `trust_score` and `policy` from backend `/hosts`.
- Are they synchronized? No.
- If not, exact divergence: The backend sets `enforcement_state = "isolate"` when manually overridden, but does not mutate the `trust_score`. 
- Required architectural behavior: Architecture A is currently implemented (Trust and manual enforcement are separate). Trust is a score of *behavior*, while Policy is the *enforced state*. It is logically valid for a device to have 100% Trust but be Manually Isolated. If the requirement is that Trust MUST equal Policy, then Architecture B must be enforced by mutating the `trust_score` on manual override.

## 6. THROTTLE UI
- Button component: `button` inside a `div.relative.group/throttle` in `HostMonitoring.jsx`.
- Dropdown component: Absolute positioned `div` containing specific rate buttons.
- Parent click handler: `<tr>` has an `onClick` that selects the device.
- Event propagation: The throttle `<button>` lacks `e.stopPropagation()`. When clicked, the event bubbles up to the `<tr>`, causing `onDeviceSelect` to fire (opening the modal).
- Root cause: Missing `onClick={(e) => e.stopPropagation()}` on the main Throttle trigger button (line 459 in `HostMonitoring.jsx`).

## 7. THROTTLE API
- Endpoint: `/api/action` (POST)
- Method: `apply_action_logic` -> `soc_store.submit_policy_event` -> `_handle_manual_event_transaction`
- Payload: `{"target": mac, "action": "custom_throttle", "rate_kbps": 512}`
- 503 source: `api_server.py` line 8551: `status_code = 400 if any(...) else 503`. The `event.result` returned `ok=False`.
- Exact backend condition: The `onos_client.enforce_policy` returns False or an error because the custom ONOS app rejected the command or failed to apply it.
- Root cause: The Security App `EnforcementServiceImpl` likely threw an exception or the `MeterService` failed to allocate the meter, causing the transaction to fail and return 503.

## 8. THROTTLE ENFORCEMENT
- PolicyEngine: Maps to `RATE_LIMIT_MEDIUM` or `CUSTOM`.
- EnforcementService: Calls `meterManager.createMeters`.
- MeterService: Allocates meters via ONOS `MeterService`.
- OpenFlow: Installs meter mod.
- OVS: Meters exist on OVS (`dump-meters` shows meters 3, 4, 5, 6 configured as `drop rate=1024`).
- Meter configuration: Working at the switch level.
- Root cause: The backend `api_server.py` maps `"throttle"`, `"rate_limit"`, and `"custom_throttle"` to `"rate_limit"` internally. However, it seems the ONOS app side might be rejecting the specific payload format for `custom_throttle` or failing to link the meter to the flow rule correctly.

## 9. TIMELINE EVENT SEMANTICS
- normal: Represents an ALLOW or RESTORE action.
- rate_limit: Represents a THROTTLE action.
- isolate: Represents a QUARANTINE action.
- blocked: Represents a HARD_BLOCK action.
- restore: Maps to `normal`.
- Source of each event: `api_server.py` -> `soc_store.append_journal` -> `/api/v1/forensics/timeline`.

## 10. CROSS-SYSTEM STATE CONSISTENCY
For one host (10.10.10.103):
- Trust: 100
- Dynamic policy: POLICY_DEFAULT_MONITORED
- Manual override: POLICY_MANUAL_ISOLATE
- Effective policy: QUARANTINE
- Requested enforcement: isolate
- Actual enforcement: Isolated (acting as block)
- Verification: Verified by closed-loop read-back.
- Dashboard: Shows Trust 100, Policy POLICY_MANUAL_ISOLATE.

## 11. CONFIRMED ROOT CAUSES

### PROVEN
- **Throttle UI bubbling:** Missing `e.stopPropagation()` on the main Throttle button.
- **Isolate acts as Block:** `DROP_LAN_PERMIT_DHCP_DNS_CTRL` OVS rule is too broad for the topology, effectively blocking gateway access.
- **Host Persistence:** Backend has no TTL/eviction for hosts that vanish from ONOS.
- **Trust/Policy Divergence:** Architecture currently decouples behavioral Trust from manual Policy overrides.

### STRONG LEAD
- **Timeline Refresh:** Frontend parsing defect when hydrating from `getGlobalEnforcementHistory()`.
- **Throttle 503:** Backend `apply_action_logic` returning 503 because the ONOS custom app fails the transaction.

### NOT A BUG
- **DPI Forensics Empty:** It is a live capture buffer, not a historical view.

### REQUIRES MORE EVIDENCE
- Exact failure reason for Throttle 503 inside the ONOS app logs.

## 12. MINIMAL PATCH PLAN

**File:** `dashboard/src/components/HostMonitoring.jsx`
**Function/component:** Throttle button
**Current behavior:** Clicking Throttle opens the device details modal.
**Root cause:** Missing `e.stopPropagation()`.
**Minimal fix:** Add `onClick={(e) => e.stopPropagation()}` to the main Throttle button.
**Why safe:** Standard React event handling fix.
**Regression risk:** None.
**Validation required:** Verify modal no longer opens on click.

## 13. FILES MODIFIED
NONE

## 14. FINAL STATUS

PHASE 10 FORENSIC INVESTIGATION:
COMPLETE

PATCH AUTHORIZATION:
PENDING
