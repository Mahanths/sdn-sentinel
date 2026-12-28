## SDN SENTINEL — PHASE 14 CONTROLLED REMEDIATION PLAN

Patch A:
exact file: /home/mahanth-s/sdnproject/brain/api_server.py
exact method: get_hosts()
exact lines: 7549
exact current code:
```python
                    "policy": policy_reason if policy_reason else h.get("assignedPolicyId", "None"),
```
exact proposed code:
```python
                    "policy": policy_reason if policy_reason == "OBSERVATION_ONLY" else (h.get("assignedPolicyId") if h.get("assignedPolicyId") and h.get("assignedPolicyId") != "None" else (policy_reason or "None")),
```
risk: Low. Forces authoritative `assignedPolicyId` to take precedence over the local `soc_store` evaluation (`policy_reason`), correctly reflecting ONOS state in the UI while preserving the local `OBSERVATION_ONLY` bypass feature.
regression tests: Verify that a device physically limited by ONOS displays as `RATE_LIMIT` in the dashboard, and a device marked as `OBSERVATION_ONLY` locally retains that UI label.

Patch B:
exact file: /home/mahanth-s/sdnproject/dashboard/src/components/HostMonitoring.jsx
exact method: handleActionClick()
exact lines: 248
exact current code:
```javascript
            if (onAction) onAction(mac, action); // Triggers App.jsx poll lock
```
exact proposed code:
```javascript
            if (onAction) onAction(mac, action, rate_kbps); // Triggers App.jsx poll lock
```

exact file: /home/mahanth-s/sdnproject/dashboard/src/App.jsx
exact method: handleAction()
exact lines: 527, 532
exact current code:
```javascript
  const handleAction = useCallback(async (mac, action) => {
...
      const res = await ApiService.applyActionRest(mac, ip, action);
```
exact proposed code:
```javascript
  const handleAction = useCallback(async (mac, action, rate_kbps = 0) => {
...
      const res = await ApiService.applyActionRest(mac, ip, action, rate_kbps);
```
risk: Low. Fixes the parameter drop in the React prop chain that caused the second (duplicated) REST request to have a rate of 0, which triggered the ONOS 400 rejection.
regression tests: Verify `test_throttle_action.py` still succeeds, and clicking `512 kbps` Throttle in the dashboard UI correctly propagates the value without 400 HTTP errors.

Patch C:
contract decision: 50 -> remains 50 indefinitely unless attacked/recovery.
The existing contract is explicitly verified by `TrustManagerImplTest.testDimension9_IdempotentTrustUpdatesDesignB` (lines 373-388), which asserts that a BENIGN prediction produces a Delta of 0.0, DOES NOT advance `lastTrustUpdate`, and explicitly asserts `assertEquals(50.0f, result.getTrustScore())`. Design B prevents mathematical stagnation by avoiding writes on unchanged trust. Current implementation matches the contract perfectly (Difference: None). If Organic Maturation is required in the future, `TrustRecoveryPolicyImpl` will need a new time-based evaluation for hosts where `lastAttack == 0`, but for now:
no implementation.

Patch D:
deletion mechanism: No supported REST API exists. `SecurityStoreService.java` defines `removeHost(HostKey key)`, but `SecurityWebResource.java` has no `@DELETE` endpoint exposed to invoke it. 
affected records: 0.0.0.0 / 2A:FD:34:F4:0D:EC, 0.0.0.0 / AA:BB:CC:DD:EE:11, 0.0.0.0 / invalid_mac, 10.10.10.106, 10.10.10.128, 10.10.10.178.
historical preservation strategy: Preserve Python `soc_store` execution journals and `.json` forensic timelines on disk so the historical audit trail is retained. Delete only from the ONOS `ConsistentMap` (via a newly introduced REST endpoint or diagnostic shell) to stop pollution of live pipeline topology arrays.
no implementation.
