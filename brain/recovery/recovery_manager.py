"""
SDN Sentinel — Authoritative Recovery Manager (Phase 6 / v8.1)
Responsibility: Acts as the sole mutating agent in the control plane. Executes the mandatory
                6-step recovery state machine: Verify -> Repair -> Verify -> Restart -> Verify -> Fail.
Inputs: Target subsystem identifier and scope from watchdog, health manager, or bootstrap managers.
Outputs: Boolean recovery assertions and detailed journal logs.
Dependencies: brain.recovery.repair, brain.common.constants.
Side effects: Executes system mutation commands (docker restart, ovs-vsctl, kill/spawn processes).
Recovery strategy: Standardized escalation hierarchy ensuring lightweight repair is attempted
                   before destructive service restarts are performed.
"""

import time
import logging
import subprocess
from typing import Optional, Dict, Any, Callable
from brain.bootstrap.context import BootstrapContext
from brain.common.constants import (
    MANAGER_INFRASTRUCTURE, MANAGER_CONTROLLER, MANAGER_FEATURE,
    MANAGER_OVS, MANAGER_TOPOLOGY, MANAGER_READINESS, MANAGER_APPLICATION
)
from brain.monitoring.logger import structured_logger

logger = logging.getLogger("recovery")

def run_cmd(cmd: str, timeout: int = 20) -> int:
    try:
        res = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=timeout)
        return res.returncode
    except Exception as e:
        logger.error(f"Command '{cmd}' failed: {e}")
        return -1

class RecoveryManager:
    """
    Authoritative recovery engine and sole mutation point for SDN Sentinel.
    Enforces the strict 6-step escalation flow: Verify -> Repair -> Verify -> Restart -> Verify -> Fail.
    """
    def __init__(self, context: Optional[BootstrapContext] = None):
        self.context = context or BootstrapContext()

    def repair_target(self, target_name: str, scope: str = "all") -> bool:
        """
        Executes the 6-step recovery state machine for a targeted subsystem.
        """
        logger.info(f"🛡️ [RECOVERY-START] Initiating recovery flow for target '{target_name}' (Scope: {scope})")
        self.context.update_state(f"Recovery: {target_name}")
        
        # Step 1: VERIFY (Check if repair is actually needed)
        logger.info(f"🔍 [STEP 1: VERIFY] Assessing current health of '{target_name}'...")
        if self._verify_target(target_name):
            logger.info(f"✅ [RECOVERY-UNNECESSARY] Target '{target_name}' is currently verified healthy!")
            return True
            
        # Step 2: REPAIR (Execute lightweight targeted repair plan)
        logger.info(f"🛠️ [STEP 2: REPAIR] Executing targeted declarative repair for '{target_name}'...")
        with structured_logger.log_action("Recovery", "RecoveryManager", f"repair_{target_name}"):
            self._execute_lightweight_repair(target_name, scope)
            
        # Step 3: VERIFY (Check post-repair health)
        logger.info(f"🔍 [STEP 3: VERIFY] Verifying post-repair health of '{target_name}'...")
        time.sleep(2)
        if self._verify_target(target_name):
            logger.info(f"✅ [RECOVERY-SUCCESS] Lightweight repair successfully restored '{target_name}'!")
            self.context.update_state("RUNNING", last_error=None)
            return True
            
        # Step 4: RESTART (Escalate to full service/container restart)
        logger.warning(f"⚠️ [STEP 4: RESTART] Lightweight repair insufficient. Escalating to service restart for '{target_name}'...")
        with structured_logger.log_action("Recovery", "RecoveryManager", f"restart_{target_name}"):
            self._execute_service_restart(target_name)
            
        # Step 5: VERIFY (Check post-restart health)
        logger.info(f"🔍 [STEP 5: VERIFY] Verifying post-restart health of '{target_name}'...")
        time.sleep(5)
        if self._verify_target(target_name):
            logger.info(f"✅ [RECOVERY-SUCCESS] Service restart successfully restored '{target_name}'!")
            self.context.update_state("RUNNING", last_error=None)
            return True
            
        # Step 6: FAIL (Terminal failure declaration)
        err_msg = f"Recovery state machine exhausted all 6 steps for target '{target_name}'. Subsystem remains failed."
        logger.error(f"🛑 [STEP 6: FAIL] {err_msg}")
        self.context.update_state("FAILED", last_error=err_msg)
        return False

    def _verify_target(self, target_name: str) -> bool:
        """Non-mutating health assessment for recovery step verification."""
        try:
            if target_name == MANAGER_INFRASTRUCTURE:
                from brain.bootstrap.infrastructure import InfrastructureManager
                return InfrastructureManager(self.context).verify()
            elif target_name == MANAGER_CONTROLLER:
                from brain.bootstrap.controller import ControllerManager
                return ControllerManager(self.context).verify()
            elif target_name in (MANAGER_FEATURE, "org.onosproject.openflow", "features"):
                from brain.bootstrap.feature_manager import FeatureManager
                return FeatureManager(self.context).verify()
            elif target_name in (MANAGER_OVS, "s1", "ovs"):
                from brain.bootstrap.ovs_manager import OVSManager
                return OVSManager(self.context).verify()
            elif target_name in (MANAGER_TOPOLOGY, "topology"):
                from brain.bootstrap.topology_manager import TopologyManager
                return TopologyManager(self.context).verify()
            elif target_name in (MANAGER_READINESS, "readiness"):
                from brain.bootstrap.readiness_manager import ReadinessManager
                return ReadinessManager(self.context).verify()
            elif target_name in (MANAGER_APPLICATION, "application", "backend", "agent"):
                from brain.bootstrap.application import ApplicationManager
                return ApplicationManager(self.context).verify()
            else:
                # Default fallback verification via invariants
                from brain.validation.invariants import evaluate_invariants
                res = evaluate_invariants()
                return all(r.passed for r in res)
        except Exception as e:
            logger.debug(f"Verification check failed for {target_name}: {e}")
            return False

    def _execute_lightweight_repair(self, target_name: str, scope: str):
        """Executes targeted repair plans from brain.recovery.repair without restarting containers."""
        from brain.recovery.repair import (
            create_ovs_repair_plan, create_feature_repair_plan,
            create_topology_repair_plan, REQUIRED_APPS
        )
        try:
            if target_name in (MANAGER_OVS, "s1", "ovs"):
                create_ovs_repair_plan("s1", self.context).execute(self.context)
            elif target_name in (MANAGER_FEATURE, "features"):
                for app in REQUIRED_APPS:
                    create_feature_repair_plan(app, self.context).execute(self.context)
            elif target_name.startswith("org.onosproject."):
                create_feature_repair_plan(target_name, self.context).execute(self.context)
            elif target_name in (MANAGER_TOPOLOGY, "topology"):
                create_topology_repair_plan("of:0000000000000001", self.context).execute(self.context)
            elif target_name in (MANAGER_APPLICATION, "application"):
                # Lightweight check: try starting missing processes without killing everything
                from brain.bootstrap.application import ApplicationManager
                ApplicationManager(self.context).ensure_all()
        except Exception as e:
            logger.warning(f"Lightweight repair threw exception: {e}")

    def _execute_service_restart(self, target_name: str):
        """Destructive service or process restart escalation."""
        try:
            if target_name == MANAGER_INFRASTRUCTURE:
                run_cmd("sudo -n systemctl restart openvswitch-switch")
                run_cmd("sudo -n systemctl restart docker")
            elif target_name in (MANAGER_CONTROLLER, MANAGER_FEATURE, MANAGER_READINESS):
                logger.warning("🐳 [RESTART] Performing container restart of ONOS...")
                run_cmd("docker restart onos")
                time.sleep(10)
            elif target_name in (MANAGER_OVS, "ovs", MANAGER_TOPOLOGY, "topology"):
                run_cmd("sudo -n ovs-vsctl del-controller s1 2>/dev/null")
                time.sleep(1)
                run_cmd("sudo -n ovs-vsctl set-controller s1 tcp:127.0.0.1:6653")
                run_cmd("sudo -n ovs-vsctl set-fail-mode s1 secure")
            elif target_name in (MANAGER_APPLICATION, "application", "backend"):
                run_cmd("pkill -f 'brain/api_server.py' 2>/dev/null || true")
                run_cmd("pkill -f 'brain/traffic_agent.py' 2>/dev/null || true")
                time.sleep(2)
                from brain.bootstrap.application import ApplicationManager
                ApplicationManager(self.context).ensure_all()
        except Exception as e:
            logger.error(f"Service restart failed: {e}")
