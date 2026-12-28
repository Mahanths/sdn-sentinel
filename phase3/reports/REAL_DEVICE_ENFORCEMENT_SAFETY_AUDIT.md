# REAL DEVICE ENFORCEMENT SAFETY AUDIT

**Status**: AUDIT COMPLETED
**Gate Decision**: GATE B — MORE DATA REQUIRED

## 1. Is Autonomous Enforcement Currently Active?
**YES.** 
If a new real device joins the network, the ML pipeline will track its flows and compute a Trust Score. If the device's traffic appears anomalous during its initialization period and drops the Trust Score below `60.0`, the `PolicyEngine.determine_enforcement()` method will instantly assign a penalty state (`rate_limit`, `isolate`, or `blocked`). This state is immediately transmitted to ONOS.

## 2. Can a real `10.10.10.x` device be blocked automatically?
**YES.**
The `api_server.py` does not discriminate against real devices. The `_apply_enforcement_with_journal()` method lacks any structural block against enforcing policies on real devices unless they are statically hardcoded in `PROTECTED_IPS` (e.g., infrastructure IPs). A real phone or laptop can and will be blocked automatically.

## 3. Which Configuration Value Enables It?
In the current runtime, enforcement is exclusively gated by:
```json
"enable_onos": true
```
**CRITICAL DISCOVERY:** Although `"autonomous_blocking": true` and `"enforcement_enabled": true` exist in `config.json`, a code audit reveals that **the Python backend completely ignores these flags when executing enforcement**. The `_apply_enforcement_with_journal()` logic never checks `GLOBAL_CONFIG["autonomous_blocking"]` before acting. If `enable_onos` is True, enforcement executes blindly.

## 4. Which Class/Module Performs the Enforcement?
1. **Decision Layer:** `brain/policy_engine.py` -> `PolicyEngine.determine_enforcement()` maps the trust score to an action.
2. **Execution Hook:** `brain/api_server.py` -> `_apply_enforcement_with_journal()` intercepts the state change.
3. **Network Dispatch:** `brain/onos_client.py` -> `ONOSController.enforce_policy()` pushes the REST payload to the ONOS controller to install the OpenFlow drop/meter rule.

## 5. Minimum Configuration Change Required for Observation-Only Mode
Because the Python logic fails to respect the intended `autonomous_blocking` safety flag, simply changing the JSON configuration is insufficient unless we disable `enable_onos` entirely (which would break host telemetry and topology syncing).

The **minimum, safest architectural change** is a two-step fix:
1. **Code Patch:** Modify `_apply_enforcement_with_journal()` in `api_server.py` to strictly evaluate `GLOBAL_CONFIG.get("autonomous_blocking") == True`. If false, it must skip calling ONOS while logging an "Observation Only" warning.
2. **Config Update:** Set `"autonomous_blocking": false` in `config.json`.

This cleanly decouples telemetry (which will remain active) from autonomous enforcement (which will be safely bypassed).
