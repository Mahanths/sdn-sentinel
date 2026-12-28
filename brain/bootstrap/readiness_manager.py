#!/usr/bin/env python3
"""
SDN Sentinel — Authoritative ONOS Readiness Manager (Phase 6 / v8.1)
Responsibility: Manages Layer 5 (Readiness Gate) — Evaluates all 8 mandatory readiness gates:
                1. REST OK  2. SSH/Karaf OK  3. Feature Installed  4. Bundles Active
                5. 6653 Listening  6. OVS Connected  7. Switch Present  8. Device Available.
Inputs: BootstrapContext, injected FeatureManager, and target DPID.
Outputs: Boolean readiness assertions and runtime/onos_ready.json artifact.
Dependencies: topology (Layer 4).
Side effects: Sets ONOS_READY=True environment variable and writes runtime artifact.
Recovery strategy: Delegates readiness recovery and subsystem re-evaluation to RecoveryManager.
"""

import os
import json
import logging
import pwd
import re
import uuid
import requests
from typing import Tuple, Dict, Optional, List, Any
from datetime import datetime, timezone
from brain.bootstrap.context import BootstrapContext
from brain.validation.invariants import (
    check_onos_rest_reachable,
    check_onos_karaf_responsive,
    check_onos_no_failed_bundles,
    check_onos_port_6653_listening,
    check_ovs_controller_connected
)
from brain.monitoring.logger import structured_logger
from brain.common.constants import (
    MANAGER_READINESS, MANAGER_TOPOLOGY, STATE_UNINITIALIZED,
    STATE_VERIFYING, STATE_ENSURING, STATE_READY, STATE_FAILED
)
from brain.bootstrap.base_manager import BaseManager

logger = logging.getLogger(__name__)

class ReadinessManager(BaseManager):
    """
    Authoritative readiness gatekeeper for ONOS control plane.
    Never sets ONOS_READY=True until all 8 independent checks succeed.
    """
    def __init__(self, context: Optional[BootstrapContext] = None, feature_mgr: Optional[Any] = None):
        super().__init__(MANAGER_READINESS, context)
        self.feature_mgr = feature_mgr
        self.base_url = "http://127.0.0.1:8181/onos/v1"
        u = (os.environ.get("ONOS_USERNAME") or "").strip()
        p = (os.environ.get("ONOS_PASSWORD") or "").strip()
        self.auth = (u, p) if (u and p) else None

    def _get_auth(self) -> Optional[Tuple[str, str]]:
        if self.auth:
            return self.auth
        u = (os.environ.get("ONOS_USERNAME") or "").strip()
        p = (os.environ.get("ONOS_PASSWORD") or "").strip()
        return (u, p) if (u and p) else None

    def dependencies(self) -> List[str]:
        return [MANAGER_TOPOLOGY]

    def _check_device_status(self, dpid: str = "of:0000000000000001") -> Tuple[bool, bool]:
        """Returns (switch_present, device_available_and_master)."""
        auth = self._get_auth()
        if not auth:
            logger.error("❌ [READINESS] ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")
            return False, False
        try:
            resp = requests.get(f"{self.base_url}/devices", auth=auth, timeout=3)
            if resp.status_code == 200:
                devices = resp.json().get("devices", [])
                for dev in devices:
                    if dev.get("id") == dpid:
                        is_avail = dev.get("available", False)
                        role = dev.get("role", "")
                        return True, (is_avail and role == "MASTER")
                return False, False
        except Exception:
            pass
        return False, False

    def evaluate_readiness(self, dpid: str = "of:0000000000000001") -> Tuple[bool, Dict[str, bool]]:
        """
        Evaluates the 8 mandatory readiness gates.
        Returns (is_ready, gates_dict).
        """
        gates = {}
        
        gates["rest_ok"] = check_onos_rest_reachable()[0]
        gates["karaf_ok"] = check_onos_karaf_responsive()[0]
        
        try:
            if self.feature_mgr:
                of_state = self.feature_mgr.get_app_state("org.onosproject.openflow")
                gates["feature_installed"] = (of_state in ("HEALTHY", "ACTIVE", "RESOLVED"))
            else:
                resp = requests.get(f"{self.base_url}/applications/org.onosproject.openflow", auth=self.auth, timeout=2)
                gates["feature_installed"] = (resp.status_code == 200 and resp.json().get("state") == "ACTIVE")
        except Exception:
            gates["feature_installed"] = False
            
        gates["bundles_active"] = check_onos_no_failed_bundles()[0]
        gates["port_6653_listening"] = check_onos_port_6653_listening()[0]
        gates["ovs_connected"] = check_ovs_controller_connected()[0]
        
        present, available = self._check_device_status(dpid)
        gates["switch_present"] = present
        gates["device_available"] = available
        
        is_ready = all(gates.values())
        self._persist_readiness(is_ready, gates)
        
        if is_ready:
            logger.info("✅ [READINESS-PASS] All 8 ONOS readiness gates satisfied! ONOS_READY=True.")
        else:
            failed_gates = [k for k, v in gates.items() if not v]
            logger.warning(f"⏳ [READINESS-PENDING] ONOS not ready. Failed gates: {failed_gates}")
            
        return is_ready, gates

    @staticmethod
    def _atomic_write_text(path: str, content: str) -> None:
        """Atomically write text via O_NOFOLLOW exclusive temp file and chown to SENTINEL_APP_USER if root."""
        target_dir = os.path.dirname(os.path.abspath(path))
        os.makedirs(target_dir, exist_ok=True)
        if os.path.islink(path):
            raise OSError(f"Refusing to overwrite symlink at {path}")
        tmp_path = os.path.join(target_dir, f".{os.path.basename(path)}.tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}")
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        payload = content.encode("utf-8")
        fd = -1
        created = False
        try:
            fd = os.open(tmp_path, flags, 0o644)
            created = True
            os.fchmod(fd, 0o644)
            view = memoryview(payload)
            written = 0
            while written < len(payload):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("Short write")
                written += n
            os.fsync(fd)
            os.close(fd)
            fd = -1
            if os.geteuid() == 0:
                app_user = os.environ.get("SENTINEL_APP_USER", "mahanth-s").strip()
                if re.fullmatch(r"[a-z_][a-z0-9_-]*", app_user):
                    try:
                        pw = pwd.getpwnam(app_user)
                        os.chown(tmp_path, pw.pw_uid, pw.pw_gid, follow_symlinks=False)
                    except KeyError:
                        logger.warning(f"SENTINEL_APP_USER '{app_user}' not found; leaving {path} owned by root.")
            if os.path.islink(path):
                raise OSError(f"Destination became symlink: {path}")
            os.replace(tmp_path, path)
            created = False
            dir_fd = os.open(target_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        finally:
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if created and os.path.lexists(tmp_path) and not os.path.islink(tmp_path):
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

    def _persist_readiness(self, is_ready: bool, gates: Dict[str, bool]):
        """Sets environment variable and atomically writes runtime/onos_ready.json."""
        os.environ["ONOS_READY"] = "True" if is_ready else "False"

        runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR", "runtime")
        os.makedirs(runtime_dir, exist_ok=True)
        data = {
            "onos_ready": is_ready,
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "gates": gates
        }
        try:
            self._atomic_write_text(os.path.join(runtime_dir, "onos_ready.json"), json.dumps(data, indent=2) + "\n")
        except Exception as e:
            logger.debug(f"Failed to write onos_ready.json: {e}")

    def assert_ready_or_raise(self):
        """Raises RuntimeError if ONOS is not fully ready."""
        is_ready, gates = self.evaluate_readiness()
        if not is_ready:
            failed = [k for k, v in gates.items() if not v]
            raise RuntimeError(f"ONOS failed readiness assertion. Unmet gates: {failed}")
        return True

    def ensure(self) -> bool:
        """Executes readiness gate assertion idempotently."""
        self.update_lifecycle_state(STATE_ENSURING)
        try:
            with structured_logger.log_action("Readiness", "ReadinessManager", "assert_ready_or_raise"):
                self.assert_ready_or_raise()
            self.context.update_state("Readiness", readiness_ready=True, last_error=None)
            self.update_lifecycle_state(STATE_READY)
            return True
        except Exception as e:
            self.context.update_state("Readiness", last_error=str(e), readiness_ready=False)
            self.update_lifecycle_state(STATE_FAILED, error=str(e))
            logger.error(f"❌ [READINESS-FAIL] Readiness verification failed: {e}")
            raise

    def verify(self) -> bool:
        """Non-mutating verification check of readiness gates."""
        self.update_lifecycle_state(STATE_VERIFYING)
        is_ready, _ = self.evaluate_readiness()
        self.update_lifecycle_state(STATE_READY if is_ready else STATE_FAILED)
        return is_ready

    def repair(self) -> bool:
        """Delegates repair execution to centralized RecoveryManager."""
        from brain.recovery.recovery_manager import RecoveryManager
        return RecoveryManager(self.context).repair_target(MANAGER_READINESS, "all")

    def status(self) -> Dict[str, Any]:
        """Returns structured readiness status dictionary."""
        is_ready, gates = self.evaluate_readiness()
        return {
            "name": MANAGER_READINESS,
            "state": self.context.lifecycle_states.get(MANAGER_READINESS, STATE_UNINITIALIZED),
            "is_ready": is_ready,
            "gates": gates,
        }

if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    mgr = ReadinessManager()
    try:
        success = mgr.ensure()
        sys.exit(0 if success else 50)
    except Exception as e:
        logger.error(f"Fatal error during readiness bootstrap: {e}")
        sys.exit(50)
