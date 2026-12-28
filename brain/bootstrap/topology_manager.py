#!/usr/bin/env python3
"""
SDN Sentinel — Idempotent Topology Manager (Phase 6 / v8.1)
Responsibility: Manages Layer 4 (Topology) — Asserts OpenFlow handshake completion, verifying
                switch discovery (of:0000000000000001), available: true status, and MASTER role.
Inputs: BootstrapContext and target DPID configuration.
Outputs: Boolean readiness assertions and structured status dictionaries.
Dependencies: feature (Layer 3) and ovs (Layer 4 helper).
Side effects: Queries ONOS REST API for device topology.
Recovery strategy: Delegates switch mastership assertion and topology reset to RecoveryManager.
"""

import os
import requests
import logging
from typing import Optional, Dict, Any, List, Tuple
from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.retry import RetryPolicy, FatalError, AuthenticationError
from brain.monitoring.logger import structured_logger
from brain.common.constants import (
    MANAGER_TOPOLOGY, MANAGER_FEATURE, MANAGER_OVS, STATE_UNINITIALIZED,
    STATE_VERIFYING, STATE_ENSURING, STATE_READY, STATE_FAILED
)
from brain.bootstrap.base_manager import BaseManager

logger = logging.getLogger(__name__)

class TopologyManager(BaseManager):
    """
    Idempotent manager for SDN Topology verification: OpenFlow switch discovery and mastership assertion.
    """
    def __init__(self, context: Optional[BootstrapContext] = None, ovs_mgr: Optional[Any] = None):
        super().__init__(MANAGER_TOPOLOGY, context)
        self.ovs_mgr = ovs_mgr
        self.base_url = "http://127.0.0.1:8181/onos/v1"
        u = (os.environ.get("ONOS_USERNAME") or "").strip()
        p = (os.environ.get("ONOS_PASSWORD") or "").strip()
        self.auth = (u, p) if (u and p) else None
        self.headers = {"Accept": "application/json"}
        self.retry = RetryPolicy(attempts=15, delay=2.0, max_delay=3.0, exponential=False)

    def _get_auth(self) -> Optional[Tuple[str, str]]:
        if self.auth:
            return self.auth
        u = (os.environ.get("ONOS_USERNAME") or "").strip()
        p = (os.environ.get("ONOS_PASSWORD") or "").strip()
        return (u, p) if (u and p) else None

    def dependencies(self) -> List[str]:
        return [MANAGER_FEATURE]

    def ensure_switch_discovered(self, dpid: str = "of:0000000000000001") -> bool:
        """Asserts that the OpenFlow switch is connected, available, and MASTER in ONOS."""
        auth = self._get_auth()
        if not auth:
            raise AuthenticationError("ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")

        def _check():
            try:
                resp = requests.get(f"{self.base_url}/devices", auth=auth, headers=self.headers, timeout=5)
                if resp.status_code == 200:
                    devices = resp.json().get("devices", [])
                    for dev in devices:
                        if dev.get("id") == dpid:
                            is_avail = dev.get("available", False)
                            role = dev.get("role", "")
                            if is_avail and role == "MASTER":
                                return True
                            logger.debug(f"Switch {dpid} found but state invalid (available: {is_avail}, role: {role})")
                            return False
            except Exception as e:
                logger.debug(f"Device query failed: {e}")
            return False
            
        return self.retry.execute(_check, action_name=f"Ensure Switch Discovered ({dpid})")

    def ensure(self, dpid: str = "of:0000000000000001") -> bool:
        """Executes full topology layer verification idempotently."""
        self.update_lifecycle_state(STATE_ENSURING)
        try:
            if self.ovs_mgr:
                with structured_logger.log_action("Topology", "TopologyManager", "ensure_ovs_connection"):
                    self.ovs_mgr.ensure("s1")
            with structured_logger.log_action("Topology", "TopologyManager", "ensure_switch_discovered"):
                self.ensure_switch_discovered(dpid)
                
            self.context.update_state("Topology", topology_ready=True, last_error=None)
            self.update_lifecycle_state(STATE_READY)
            return True
        except Exception as e:
            self.context.update_state("Topology", last_error=str(e), topology_ready=False)
            self.update_lifecycle_state(STATE_FAILED, error=str(e))
            logger.error(f"❌ [TOPOLOGY-FAIL] Topology verification failed: {e}")
            raise

    def verify(self) -> bool:
        """Non-mutating verification check of switch discovery and mastership."""
        self.update_lifecycle_state(STATE_VERIFYING)
        discovered = False
        auth = self._get_auth()
        if auth:
            try:
                resp = requests.get(f"{self.base_url}/devices", auth=auth, headers=self.headers, timeout=2)
                if resp.status_code == 200:
                    for dev in resp.json().get("devices", []):
                        if dev.get("id") == "of:0000000000000001" and dev.get("available") and dev.get("role") == "MASTER":
                            discovered = True
                            break
            except Exception:
                pass
        self.update_lifecycle_state(STATE_READY if discovered else STATE_FAILED)
        return discovered

    def repair(self) -> bool:
        """Delegates repair execution to centralized RecoveryManager."""
        from brain.recovery.recovery_manager import RecoveryManager
        return RecoveryManager(self.context).repair_target(MANAGER_TOPOLOGY, "all")

    def status(self) -> Dict[str, Any]:
        """Returns structured topology status dictionary."""
        discovered = False
        available = False
        role = "NONE"
        try:
            resp = requests.get(f"{self.base_url}/devices", auth=self.auth, headers=self.headers, timeout=2)
            if resp.status_code == 200:
                for dev in resp.json().get("devices", []):
                    if dev.get("id") == "of:0000000000000001":
                        discovered = True
                        available = dev.get("available", False)
                        role = dev.get("role", "NONE")
                        break
        except Exception:
            pass
        return {
            "name": MANAGER_TOPOLOGY,
            "state": self.context.lifecycle_states.get(MANAGER_TOPOLOGY, STATE_UNINITIALIZED),
            "switch_discovered": discovered,
            "available": available,
            "role": role,
        }

if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    mgr = TopologyManager()
    try:
        success = mgr.ensure()
        sys.exit(0 if success else 40)
    except Exception as e:
        logger.error(f"Fatal error during topology bootstrap: {e}")
        sys.exit(40)
