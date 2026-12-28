#!/usr/bin/env python3
"""
SDN Sentinel — Idempotent ONOS Feature Manager (Phase 6 / v8.1)
Responsibility: Manages Layer 3 (Providers) — ONOS applications and features using REST-first,
                Karaf-second hierarchy. Distinguishes between Missing, Installed, Resolved,
                Active, and Healthy states. Never assumes features exist before activation.
Inputs: BootstrapContext and REQUIRED_APPS list.
Outputs: Boolean readiness assertions and structured status dictionaries.
Dependencies: controller (Layer 2).
Side effects: Installs and activates ONOS OSGi features/bundles via REST and Karaf CLI.
Recovery strategy: Delegates feature reinstallation and activation to RecoveryManager.
"""

import os
import shlex
import requests
import subprocess
import logging
import time
from typing import Dict, List, Tuple, Optional, Any, Sequence, Union
from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.retry import RetryPolicy, FatalError, AuthenticationError
from brain.bootstrap.controller import locate_karaf_client, execute_karaf_command, validate_karaf_result
from brain.monitoring.logger import structured_logger
from brain.common.constants import (
    MANAGER_FEATURE, MANAGER_CONTROLLER, STATE_UNINITIALIZED,
    STATE_VERIFYING, STATE_ENSURING, STATE_READY, STATE_FAILED
)
from brain.bootstrap.base_manager import BaseManager

logger = logging.getLogger(__name__)

REQUIRED_APPS = [
    "org.onosproject.drivers",
    "org.onosproject.openflow-base",
    "org.onosproject.openflow",
    "org.onosproject.hostprovider",
    "org.onosproject.proxyarp",
    "org.onosproject.lldpprovider"
]

FEATURE_MAP = {
    "org.onosproject.drivers": "onos-drivers-default",
    "org.onosproject.openflow-base": "onos-providers-openflow-base",
    "org.onosproject.openflow": "onos-providers-openflow-app",
    "org.onosproject.hostprovider": "onos-host-provider",
    "org.onosproject.proxyarp": "onos-app-proxyarp",
    "org.onosproject.lldpprovider": "onos-lldp-provider"
}

def run_cmd(
    cmd: Union[str, Sequence[str]],
    timeout: int = 10,
    input_text: Optional[str] = None,
) -> Tuple[str, str, int]:
    """Execute a shell command or argument sequence with optional stdin input."""
    try:
        use_shell = isinstance(cmd, str)
        res = subprocess.run(
            cmd,
            shell=use_shell,
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return res.stdout.strip(), res.stderr.strip(), res.returncode
    except Exception as e:
        return "", str(e), -1

def _resolve_onos_auth() -> Optional[Tuple[str, str]]:
    user = (os.environ.get("ONOS_USERNAME") or "").strip()
    pw = (os.environ.get("ONOS_PASSWORD") or "").strip()
    return (user, pw) if (user and pw) else None


class FeatureManager(BaseManager):
    """
    Idempotent manager for Layer 3 (Providers): ONOS Applications, Features, and OSGi Bundles.
    Implements REST -> Karaf -> OSGi verification hierarchy.
    """
    def __init__(self, context: Optional[BootstrapContext] = None):
        super().__init__(MANAGER_FEATURE, context)
        self.base_url = "http://127.0.0.1:8181/onos/v1"
        self.auth = _resolve_onos_auth()
        self.get_headers = {"Accept": "application/json"}
        self.post_empty_headers = {"Accept": "application/json"}
        self.post_json_headers = {"Accept": "application/json", "Content-Type": "application/json"}
        self.retry = RetryPolicy(attempts=15, delay=2.0, max_delay=3.0, exponential=False)

    def _require_auth(self) -> Tuple[str, str]:
        if not self.auth:
            self.auth = _resolve_onos_auth()
        if not self.auth:
            raise AuthenticationError("ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")
        return self.auth

    def dependencies(self) -> List[str]:
        return [MANAGER_CONTROLLER]

    def get_all_rest_apps(self) -> Dict[str, str]:
        """Queries REST API for all installed applications and their states."""
        auth = self._require_auth()
        try:
            resp = requests.get(f"{self.base_url}/applications", auth=auth, headers=self.get_headers, timeout=5)
            if resp.status_code == 200:
                apps = resp.json().get("applications", [])
                res = {a["name"]: a["state"] for a in apps}
                logger.debug(f"🔍 [REST-APPS-QUERY] Retrieved {len(res)} applications from ONOS REST API.")
                return res
            else:
                logger.warning(f"⚠️ [REST-APPS-QUERY] HTTP {resp.status_code} returned when querying /applications.")
        except Exception as e:
            logger.debug(f"REST /applications query failed: {e}")
        return {}

    def get_karaf_bundle_state(self, app_id: str) -> str:
        """Queries Karaf OSGi bundle state when REST is insufficient."""
        user, pw = self._require_auth()
        short_name = app_id.split(".")[-1]
        client_path = locate_karaf_client("onos", self.context)
        out, err, code = execute_karaf_command(
            f"bundle:list -s | grep -i {shlex.quote(short_name)}",
            user=user,
            pw=pw,
            container="onos",
            context=self.context,
            timeout=10,
            runner=run_cmd,
            client_path=client_path,
        )
        ok, detail = validate_karaf_result(out, err, code, allow_empty=True, secret=pw)
        if not ok:
            logger.warning(f"⚠️ [KARAF-BUNDLE-QUERY] Failed querying bundle state for {app_id}: {detail}")
            return "ERROR"
        if not out.strip():
            return "MISSING"
        if "Active" in out:
            return "ACTIVE"
        if "Resolved" in out:
            return "RESOLVED"
        if "Installed" in out:
            return "INSTALLED"
        return "UNKNOWN"

    def check_karaf_no_errors(self) -> bool:
        """Verifies no OSGi bundles are in Failed or Error state; fails closed on Karaf error."""
        user, pw = self._require_auth()
        client_path = locate_karaf_client("onos", self.context)
        out, err, code = execute_karaf_command(
            'bundle:list -t 0 | grep -E -i "Failure|Error"',
            user=user,
            pw=pw,
            container="onos",
            context=self.context,
            timeout=10,
            runner=run_cmd,
            client_path=client_path,
        )
        ok, detail = validate_karaf_result(out, err, code, allow_empty=True, secret=pw)
        if not ok:
            logger.warning(f"⚠️ [KARAF-BUNDLE-HEALTH] Bundle health check failed: {detail}")
            return False
        if out.strip():
            logger.warning(f"⚠️ [KARAF-BUNDLE-HEALTH] Failed or errored OSGi bundles detected: {out.strip()}")
            return False
        return True

    def get_app_state(self, app_id: str, rest_apps: Optional[Dict[str, str]] = None) -> str:
        """
        Determines the 5-tier state of an ONOS application:
        MISSING -> INSTALLED -> RESOLVED -> ACTIVE -> HEALTHY
        """
        if rest_apps is None:
            rest_apps = self.get_all_rest_apps()
            
        rest_state = rest_apps.get(app_id)
        logger.debug(f"🔍 [GET-APP-STATE] {app_id} -> REST state: '{rest_state}'")
        
        if rest_state == "ACTIVE":
            if self.check_karaf_no_errors():
                return "HEALTHY"
            return "ACTIVE"
        elif rest_state == "INSTALLED":
            k_state = self.get_karaf_bundle_state(app_id)
            if k_state in ("RESOLVED", "ACTIVE"):
                return "RESOLVED"
            return "INSTALLED"
        else:
            k_state = self.get_karaf_bundle_state(app_id)
            if k_state != "MISSING":
                return k_state
            return "MISSING"

    def ensure_app_healthy(self, app_id: str, rest_apps: Optional[Dict[str, str]] = None) -> bool:
        """Idempotent application activation and health verification."""
        def _check():
            current_rest_apps = rest_apps if rest_apps is not None else self.get_all_rest_apps()
            rest_state = current_rest_apps.get(app_id, "MISSING")
            k_state = self.get_karaf_bundle_state(app_id)
            state = self.get_app_state(app_id, rest_apps=current_rest_apps)
            
            if state in ("HEALTHY", "ACTIVE"):
                logger.info(f"\nApplication:\n{app_id}\n\nREST state:\n{rest_state}\n\nKaraf state:\n{k_state}\n\nDecision:\nAlready active\n\nActivation:\nSkipped\n")
                return True
                
            logger.info(f"\nApplication:\n{app_id}\n\nREST state:\n{rest_state}\n\nKaraf state:\n{k_state}\n\nDecision:\nActivation required\n\nActivation:\nAttempting...\n")
            
            if state == "MISSING":
                user, pw = self._require_auth()
                feature_name = FEATURE_MAP.get(app_id, f"onos-{app_id.split('.')[-1]}")
                logger.warning(f"⚠️ App {app_id} missing from REST. Attempting Karaf feature:install {feature_name}...")
                client_path = locate_karaf_client("onos", self.context)
                inst_out, inst_err, inst_code = execute_karaf_command(
                    f"feature:install {feature_name}",
                    user=user,
                    pw=pw,
                    container="onos",
                    context=self.context,
                    timeout=20,
                    runner=run_cmd,
                    client_path=client_path,
                )
                inst_ok, inst_detail = validate_karaf_result(
                    inst_out, inst_err, inst_code, allow_empty=True, secret=pw
                )
                if not inst_ok:
                    logger.warning(f"⚠️ [KARAF-FEATURE-INSTALL] feature:install {feature_name} failed: {inst_detail}")
                time.sleep(2)
                
            resp = requests.post(
                f"{self.base_url}/applications/{app_id}/active",
                auth=self._require_auth(),
                headers=self.post_empty_headers,
                timeout=10
            )
            if resp.status_code not in [200, 201, 204]:
                logger.warning(f"⚠️ REST activation for {app_id} returned HTTP {resp.status_code}. Verifying authoritative REST state...")
                
            time.sleep(1)
            new_rest_apps = self.get_all_rest_apps()
            new_state = self.get_app_state(app_id, rest_apps=new_rest_apps)
            if new_state in ("HEALTHY", "ACTIVE"):
                logger.info(f"\nApplication:\n{app_id}\n\nActivation:\nSuccessful\n\nFinal state:\n{new_state}\n")
                return True
            raise RuntimeError(f"Failed to activate {app_id} (authoritative state: {new_state})")
            
        return self.retry.execute(_check, action_name=f"Ensure App Healthy ({app_id})")

    def ensure(self) -> bool:
        """Executes full provider layer bootstrap idempotently."""
        self.update_lifecycle_state(STATE_ENSURING)
        try:
            rest_apps = self.get_all_rest_apps()
            logger.info(f"🔍 [BOOTSTRAP-PASS-START] Fetched {len(rest_apps)} applications from REST API.")
            for app_id in REQUIRED_APPS:
                with structured_logger.log_action("Providers", "FeatureManager", f"ensure_{app_id.split('.')[-1]}"):
                    self.ensure_app_healthy(app_id, rest_apps=rest_apps)
                    
            self.context.update_state("Providers", features_ready=True, last_error=None)
            self.update_lifecycle_state(STATE_READY)
            return True
        except Exception as e:
            self.context.update_state("Providers", last_error=str(e), features_ready=False)
            self.update_lifecycle_state(STATE_FAILED, error=str(e))
            logger.error(f"❌ [PROVIDERS-FAIL] Layer 3 bootstrap failed: {e}")
            raise

    def verify(self) -> bool:
        """Non-mutating verification check of required ONOS applications."""
        self.update_lifecycle_state(STATE_VERIFYING)
        rest_apps = self.get_all_rest_apps()
        all_ok = True
        for app_id in REQUIRED_APPS:
            st = self.get_app_state(app_id, rest_apps=rest_apps)
            if st not in ("HEALTHY", "ACTIVE"):
                all_ok = False
                break
        self.update_lifecycle_state(STATE_READY if all_ok else STATE_FAILED)
        return all_ok

    def repair(self) -> bool:
        """Delegates repair execution to centralized RecoveryManager."""
        from brain.recovery.recovery_manager import RecoveryManager
        return RecoveryManager(self.context).repair_target(MANAGER_FEATURE, "all")

    def status(self) -> Dict[str, Any]:
        """Returns structured providers status dictionary."""
        rest_apps = self.get_all_rest_apps()
        app_states = {}
        for app_id in REQUIRED_APPS:
            app_states[app_id] = self.get_app_state(app_id, rest_apps=rest_apps)
        return {
            "name": MANAGER_FEATURE,
            "state": self.context.lifecycle_states.get(MANAGER_FEATURE, STATE_UNINITIALIZED),
            "applications": app_states,
        }

if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    mgr = FeatureManager()
    try:
        success = mgr.ensure()
        sys.exit(0 if success else 30)
    except Exception as e:
        logger.error(f"Fatal error during features bootstrap: {e}")
        sys.exit(30)
