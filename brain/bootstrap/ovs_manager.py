#!/usr/bin/env python3
"""
SDN Sentinel — Idempotent OVS Manager (Phase 6 / v8.1)
Responsibility: Manages Open vSwitch bridge s1 controller connection (tcp:127.0.0.1:6653),
                secure fail-mode enforcement, and asserts is_connected: true.
Inputs: BootstrapContext and target bridge/controller configuration.
Outputs: Boolean readiness assertions and structured status dictionaries.
Dependencies: feature (Layer 3).
Side effects: Sets OVS controller target and fail-mode in Open vSwitch database.
Recovery strategy: Delegates OVS reconnection and bridge reset to RecoveryManager.
"""

import os
import subprocess
import logging
from typing import Tuple, Optional, List, Dict, Any
from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.retry import RetryPolicy, FatalError
from brain.monitoring.logger import structured_logger
from brain.common.constants import (
    MANAGER_OVS, MANAGER_FEATURE, STATE_UNINITIALIZED,
    STATE_VERIFYING, STATE_ENSURING, STATE_READY, STATE_FAILED
)
from brain.bootstrap.base_manager import BaseManager

logger = logging.getLogger(__name__)

def run_cmd(cmd: str, timeout: int = 10) -> Tuple[str, str, int]:
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return res.stdout.strip(), res.stderr.strip(), res.returncode
    except Exception as e:
        return "", str(e), -1

class OVSManager(BaseManager):
    """
    Idempotent manager for OVS controller connectivity and secure fail-mode enforcement.
    """
    def __init__(self, context: Optional[BootstrapContext] = None):
        super().__init__(MANAGER_OVS, context)
        self.retry = RetryPolicy(attempts=15, delay=2.0, max_delay=3.0, exponential=False)
        self.fast_retry = RetryPolicy(attempts=5, delay=1.0, max_delay=2.0, exponential=False)

    def dependencies(self) -> List[str]:
        return [MANAGER_FEATURE]

    def ensure_controller(self, bridge: str = "s1", target: str = "tcp:127.0.0.1:6653") -> bool:
        """Idempotently sets OVS controller and OpenFlow protocol version.

        NOTE: fail-mode=secure is intentionally NOT set here. It is applied strictly
        by ensure_fail_mode_secure() AFTER ensure_connected() and
        ensure_forwarding_baseline() confirm the priority-100 NORMAL flow exists in
        both ONOS and OVS, preventing a data-plane blackhole on cold boot.

        WHY PROTOCOL PINNING (OpenFlow 1.3):
          OVS 3.3.4 supports OF1.0 through OF1.5. When protocols=[] (unset),
          OVS advertises all versions and ONOS negotiates the highest common version
          (OF1.5). ONOS then sends a METER_FEATURES_REQUEST expecting a 40-byte
          OF1.5 reply. OVS 3.3.4 responds with a 32-byte OF1.3-format reply.
          ONOS's Floodlight parser throws:
            OFParseError: Wrong length: Expected=40(40), got=32
          The session is terminated and OVS enters BACKOFF (is_connected=false).

          Pinning to OpenFlow13 forces both sides to negotiate OF1.3 exclusively,
          which both OVS 3.3.4 and ONOS 2.7 fully support with matching formats.
        """
        def _check():
            out_ctrl, _, _ = run_cmd(f"sudo -n ovs-vsctl get-controller {bridge} 2>/dev/null")
            if out_ctrl != target:
                logger.info(f"🔒 Setting OVS controller for {bridge} -> {target}...")
                run_cmd(f"sudo -n ovs-vsctl set-controller {bridge} {target}")

            # Pin to OF1.3 to prevent version mismatch with ONOS MeterFeatures negotiation
            out_proto, _, _ = run_cmd(f"sudo -n ovs-vsctl get bridge {bridge} protocols 2>/dev/null")
            if "OpenFlow13" not in out_proto or "OpenFlow15" in out_proto or "OpenFlow14" in out_proto:
                logger.info(f"🔒 Pinning {bridge} protocols -> OpenFlow13 (prevents OF1.5 MeterFeatures mismatch)...")
                run_cmd(f"sudo -n ovs-vsctl set bridge {bridge} protocols=OpenFlow13")

            return True

        return self.fast_retry.execute(_check, action_name=f"Ensure Controller ({bridge})")

    def ensure_connected(self, bridge: str = "s1") -> bool:
        """Asserts that OVS reports is_connected: true."""
        def _check():
            out, err, code = run_cmd("sudo -n ovs-vsctl show 2>/dev/null")
            if code == 0 and "is_connected: true" in out.lower():
                return True
            return False
            
        return self.retry.execute(_check, action_name=f"Ensure OVS Connected ({bridge})")

    @staticmethod
    def _onos_rest_config() -> Tuple[str, Optional[Tuple[str, str]], Dict[str, str]]:
        onos_base = "http://127.0.0.1:8181/onos/v1"
        _u = (os.environ.get("ONOS_USERNAME") or "").strip()
        _p = (os.environ.get("ONOS_PASSWORD") or "").strip()
        onos_auth = (_u, _p) if (_u and _p) else None
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        return onos_base, onos_auth, headers

    def _get_onos_device_id(self) -> Optional[str]:
        """Return first available ONOS switch DPID."""
        try:
            import requests as _req
        except ImportError:
            return None
        onos_base, onos_auth, _ = self._onos_rest_config()
        if not onos_auth:
            logger.error("❌ [OVS-MANAGER] ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")
            return None
        try:
            r = _req.get(f"{onos_base}/devices", auth=onos_auth, timeout=4)
            if r.status_code == 200:
                for d in r.json().get("devices", []):
                    if d.get("available"):
                        return d["id"]
        except Exception:
            pass
        return None

    def _onos_baseline_exists(self, device_id: Optional[str]) -> bool:
        """Check if our priority-100 NORMAL baseline flow is installed in ONOS."""
        try:
            import requests as _req
        except ImportError:
            return False
        onos_base, onos_auth, _ = self._onos_rest_config()
        if not device_id or not onos_auth:
            return False
        try:
            r = _req.get(f"{onos_base}/flows/{device_id}", auth=onos_auth, timeout=4)
            if r.status_code != 200:
                return False
            for f in r.json().get("flows", []):
                if f.get("appId") == "org.sdn.sentinel" and int(f.get("priority", 0)) == 100:
                    for instr in f.get("treatment", {}).get("instructions", []):
                        if instr.get("type") == "OUTPUT" and instr.get("port") in ("NORMAL", "65528", 65528):
                            return True
            return False
        except Exception:
            return False

    @staticmethod
    def _ovs_baseline_exists(bridge_name: str) -> bool:
        """Check if priority=100 actions=NORMAL baseline flow is present in OVS."""
        out, _, rc = run_cmd(f"sudo -n ovs-ofctl dump-flows {bridge_name} -O OpenFlow13 2>/dev/null")
        if rc != 0:
            return False
        return any("priority=100" in line and "actions=normal" in line.lower() for line in out.splitlines())

    def ensure_forwarding_baseline(self, bridge: str = "s1") -> bool:
        """
        Idempotently installs a low-priority NORMAL baseline forwarding flow.

        WHY ONOS REST API (NOT ovs-ofctl):
          Flows installed via ovs-ofctl are not tracked in ONOS's desired-state
          store.  When ONOS becomes MASTER of a switch (or after app activation),
          it performs a flow-table reconciliation and purges any flow it didn't
          install.  This causes the ovs-ofctl NORMAL rule to disappear within
          seconds of being installed, causing a total data-plane blackhole.

          Installing via ONOS REST API with appId='org.sdn.sentinel' makes ONOS
          own the flow.  It will never be purged because ONOS considers it part
          of its desired state.

        PRIORITY SAFETY:
          Priority=100 is far below all Sentinel enforcement rules (22000-50000).
          Blocked/isolated/rate-limited hosts always have their enforcement rules
          matched first.  This rule is the ultimate catch-all for normal traffic.
        """
        import json as _json
        try:
            import requests as _req
        except ImportError:
            _req = None

        onos_base, onos_auth, headers = self._onos_rest_config()

        def _install_via_onos(device_id):
            """Install NORMAL baseline via ONOS REST API (ONOS tracks this — won't purge it)."""
            if _req is None or not device_id or not onos_auth:
                return False
            payload = {
                "priority": 100,
                "timeout": 0,
                "isPermanent": True,
                "deviceId": device_id,
                "appId": "org.sdn.sentinel",
                "treatment": {"instructions": [{"type": "OUTPUT", "port": "NORMAL"}]},
                "selector": {"criteria": []},
            }
            try:
                resp = _req.post(
                    f"{onos_base}/flows/{device_id}",
                    data=_json.dumps(payload),
                    auth=onos_auth,
                    headers=headers,
                    timeout=6,
                )
                return resp.status_code in (200, 201)
            except Exception as e:
                logger.warning(f"⚠️ [BASELINE-FLOW] ONOS REST install failed: {e}")
                return False

        def _install_via_ovs(bridge_name):
            """Fallback: direct ovs-ofctl install (may be purged by ONOS reconciliation)."""
            if self._ovs_baseline_exists(bridge_name):
                logger.info(f"✅ [BASELINE-FLOW] OVS fallback: priority=100 NORMAL already present.")
                return True
            _, err_add, rc_add = run_cmd(
                f"sudo -n ovs-ofctl add-flow {bridge_name} "
                f"'table=0,priority=100,actions=NORMAL' -O OpenFlow13"
            )
            if rc_add != 0:
                raise RuntimeError(f"ovs-ofctl fallback failed: {err_add}")
            return True

        def _check():
            device_id = self._get_onos_device_id()

            if device_id and self._onos_baseline_exists(device_id):
                logger.info(
                    f"✅ [BASELINE-FLOW] Sentinel NORMAL flow already present in ONOS "
                    f"({device_id}, priority=100)"
                )
                return True

            if device_id and _install_via_onos(device_id):
                logger.info(
                    f"🌐 [BASELINE-FLOW] NORMAL baseline installed via ONOS REST API "
                    f"(appId=org.sdn.sentinel, priority=100). "
                    f"Enforcement rules (22000-50000) always override this."
                )
                return True

            # Fallback: direct ovs-ofctl (ONOS may purge — only used if ONOS is unreachable)
            logger.warning(
                "⚠️ [BASELINE-FLOW] ONOS REST API unreachable. "
                "Falling back to ovs-ofctl (flow may be purged by ONOS reconciliation)."
            )
            _install_via_ovs(bridge)
            logger.info(f"✅ [BASELINE-FLOW] OVS fallback NORMAL baseline installed on {bridge}.")
            return True

        return self.fast_retry.execute(_check, action_name=f"Ensure Forwarding Baseline ({bridge})")

    def ensure_fail_mode_secure(self, bridge: str = "s1") -> bool:
        """Enforce fail-mode=secure ONLY after OVS is connected AND baseline NORMAL flow exists in ONOS + OVS."""
        def _check():
            out_conn, _, rc_conn = run_cmd("sudo -n ovs-vsctl show 2>/dev/null")
            if rc_conn != 0 or "is_connected: true" not in out_conn.lower():
                logger.warning(f"⏳ [FAIL-MODE] Bridge {bridge} not connected to controller yet; refusing fail-mode=secure.")
                return False

            device_id = self._get_onos_device_id()
            if not device_id or not self._onos_baseline_exists(device_id):
                logger.warning(
                    f"⏳ [FAIL-MODE] Priority-100 NORMAL baseline not confirmed in ONOS ({device_id}); "
                    f"refusing fail-mode=secure on {bridge}."
                )
                return False

            if not self._ovs_baseline_exists(bridge):
                logger.warning(
                    f"⏳ [FAIL-MODE] Priority-100 NORMAL baseline not confirmed in OVS ({bridge}); "
                    f"refusing fail-mode=secure."
                )
                return False

            out_fail, _, _ = run_cmd(f"sudo -n ovs-vsctl get-fail-mode {bridge} 2>/dev/null")
            if out_fail != "secure":
                logger.info(f"🔒 Baseline NORMAL verified in ONOS+OVS; setting OVS fail-mode for {bridge} -> secure...")
                _, err_set, rc_set = run_cmd(f"sudo -n ovs-vsctl set-fail-mode {bridge} secure")
                if rc_set != 0:
                    logger.error(f"❌ [FAIL-MODE] Failed setting fail-mode=secure on {bridge}: {err_set}")
                    return False
            return True

        return self.fast_retry.execute(_check, action_name=f"Ensure Fail-Mode Secure ({bridge})")

    def ensure(self, bridge: str = "s1") -> bool:
        """Executes full OVS connectivity bootstrap idempotently."""
        self.update_lifecycle_state(STATE_ENSURING)
        try:
            with structured_logger.log_action("Topology", "OVSManager", "ensure_controller"):
                self.ensure_controller(bridge)
            with structured_logger.log_action("Topology", "OVSManager", "ensure_connected"):
                self.ensure_connected(bridge)
            with structured_logger.log_action("Topology", "OVSManager", "ensure_forwarding_baseline"):
                self.ensure_forwarding_baseline(bridge)
            with structured_logger.log_action("Topology", "OVSManager", "ensure_fail_mode_secure"):
                self.ensure_fail_mode_secure(bridge)

            self.context.update_state("Topology", ovs_ready=True, last_error=None)
            self.update_lifecycle_state(STATE_READY)
            return True
        except Exception as e:
            self.context.update_state("Topology", last_error=str(e), ovs_ready=False)
            self.update_lifecycle_state(STATE_FAILED, error=str(e))
            logger.error(f"❌ [OVS-FAIL] OVS connectivity bootstrap failed: {e}")
            raise

    def verify(self) -> bool:
        """Non-mutating verification check of OVS controller connection."""
        self.update_lifecycle_state(STATE_VERIFYING)
        out, _, code = run_cmd("sudo -n ovs-vsctl show 2>/dev/null")
        connected = (code == 0 and "is_connected: true" in out.lower())
        self.update_lifecycle_state(STATE_READY if connected else STATE_FAILED)
        return connected

    def repair(self) -> bool:
        """Delegates repair execution to centralized RecoveryManager."""
        from brain.recovery.recovery_manager import RecoveryManager
        return RecoveryManager(self.context).repair_target(MANAGER_OVS, "all")

    def status(self) -> Dict[str, Any]:
        """Returns structured OVS status dictionary."""
        out, _, code = run_cmd("sudo -n ovs-vsctl show 2>/dev/null")
        connected = (code == 0 and "is_connected: true" in out.lower())
        return {
            "name": MANAGER_OVS,
            "state": self.context.lifecycle_states.get(MANAGER_OVS, STATE_UNINITIALIZED),
            "is_connected": connected,
        }

if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    mgr = OVSManager()
    try:
        success = mgr.ensure()
        sys.exit(0 if success else 40)
    except Exception as e:
        logger.error(f"Fatal error during OVS bootstrap: {e}")
        sys.exit(40)
