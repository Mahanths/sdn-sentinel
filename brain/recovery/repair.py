#!/usr/bin/env python3
"""
SDN Sentinel — Declarative Repair Plans (Phase 3 / Task 3.1)
Replaces ad-hoc recovery scripts with deterministic, multi-step repair plans.
Each repair step verifies the prerequisite state, executes the targeted repair action,
and asserts post-condition verification before proceeding.
"""

import os
import sys
import time
import subprocess
import logging
import requests
from typing import Callable, List, Optional, Sequence, Tuple, Union
from dataclasses import dataclass
from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.retry import RetryPolicy
from brain.bootstrap.feature_manager import FeatureManager, REQUIRED_APPS
from brain.bootstrap.ovs_manager import OVSManager
from brain.bootstrap.controller import (
    ControllerManager,
    locate_karaf_client,
    build_karaf_batch_command,
    validate_karaf_result,
)
from brain.bootstrap.topology_manager import TopologyManager
from brain.validation.invariants import evaluate_invariants
from brain.monitoring.logger import structured_logger

logger = logging.getLogger(__name__)

def _resolve_onos_auth() -> Tuple[str, str]:
    user = (os.environ.get("ONOS_USERNAME") or "").strip()
    pw = (os.environ.get("ONOS_PASSWORD") or "").strip()
    if not (user and pw):
        raise RuntimeError("ONOS_CREDENTIALS_NOT_CONFIGURED: Set ONOS_USERNAME and ONOS_PASSWORD environment variables.")
    return user, pw


def run_cmd(
    cmd: Union[str, Sequence[str]],
    timeout: int = 15,
    input_text: Optional[str] = None,
) -> Tuple[str, str, int]:
    """Execute a shell command or argument sequence with optional stdin payload."""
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

@dataclass
class RepairStep:
    name: str
    action_fn: Callable[[], bool]
    verify_fn: Callable[[], bool]

class RepairPlan:
    """
    Declarative sequence of repair steps.
    For each step: checks verify_fn(). If False, executes action_fn() and asserts verify_fn().
    """
    def __init__(self, name: str, target: str, steps: List[RepairStep]):
        self.name = name
        self.target = target
        self.steps = steps
        self.retry = RetryPolicy(attempts=3, delay=1.0)

    def execute(self, context: Optional[BootstrapContext] = None) -> bool:
        ctx = context or BootstrapContext()
        ctx.update_state(f"Repair: {self.name}")
        logger.info(f"🛠️ [REPAIR-PLAN-START] Executing repair plan '{self.name}' for target '{self.target}'")
        
        for idx, step in enumerate(self.steps, 1):
            step_name = f"{self.name} Step {idx}: {step.name}"
            # Check if repair is even needed for this step
            try:
                if step.verify_fn():
                    logger.debug(f"⏭️ [REPAIR-SKIP] {step_name} already verified.")
                    continue
            except Exception:
                pass
                
            logger.info(f"⚡ [REPAIR-ACTION] Executing {step_name}...")
            with structured_logger.log_action("Repair", self.name, step.name):
                try:
                    step.action_fn()
                    # Verify post-condition
                    def _verify():
                        if not step.verify_fn():
                            raise RuntimeError(f"Post-condition verification failed for {step.name}")
                        return True
                    self.retry.execute(_verify, action_name=f"Verify {step.name}")
                except Exception as e:
                    logger.error(f"❌ [REPAIR-FAIL] Repair step '{step.name}' failed: {e}")
                    ctx.update_state(last_error=f"Repair failed at {step.name}: {e}")
                    return False
                    
        logger.info(f"✅ [REPAIR-PLAN-SUCCESS] Repair plan '{self.name}' completed successfully.")
        return True

# =========================================================================
# PRE-DEFINED REPAIR PLANS
# =========================================================================

def create_feature_repair_plan(app_id: str, context: Optional[BootstrapContext] = None) -> RepairPlan:
    fm = FeatureManager(context)
    short_name = app_id.split(".")[-1]
    
    def _install_feature():
        user, pw = _resolve_onos_auth()
        client_path = locate_karaf_client("onos", context)
        argv, stdin_payload = build_karaf_batch_command(
            f"feature:install onos-{short_name}",
            user,
            pw,
            client_path,
            container="onos",
        )
        out, err, code = run_cmd(argv, timeout=20, input_text=stdin_payload)
        ok, detail = validate_karaf_result(out, err, code, allow_empty=True, secret=pw)
        if not ok:
            logger.warning(f"⚠️ [REPAIR-FEATURE] Karaf feature:install failed: {detail}")
        return ok

    def _activate_app():
        auth = _resolve_onos_auth()
        resp = requests.post(
            f"http://127.0.0.1:8181/onos/v1/applications/{app_id}/active",
            auth=auth,
            timeout=10,
        )
        return resp.status_code in (200, 201, 204)
        
    def _verify_healthy():
        return fm.get_app_state(app_id) in ("ACTIVE", "HEALTHY")
        
    steps = [
        RepairStep(f"Install Karaf Feature onos-{short_name}", _install_feature, lambda: fm.get_app_state(app_id) != "MISSING"),
        RepairStep(f"Activate REST Application {app_id}", _activate_app, _verify_healthy)
    ]
    return RepairPlan(f"Repair Feature {short_name}", app_id, steps)

def create_ovs_repair_plan(bridge: str = "s1", context: Optional[BootstrapContext] = None) -> RepairPlan:
    ovs = OVSManager(context)
    
    def _reset_controller():
        run_cmd(f"sudo ovs-vsctl del-controller {bridge} 2>/dev/null")
        time.sleep(1)
        run_cmd(f"sudo ovs-vsctl set-controller {bridge} tcp:127.0.0.1:6653")
        run_cmd(f"sudo ovs-vsctl set-fail-mode {bridge} secure")
        return True
        
    def _verify_connected():
        out, _, c = run_cmd("sudo ovs-vsctl show 2>/dev/null")
        return c == 0 and "is_connected: true" in out.lower()
        
    steps = [
        RepairStep(f"Reset OVS Controller Connection for {bridge}", _reset_controller, _verify_connected)
    ]
    return RepairPlan(f"Repair OVS {bridge}", bridge, steps)

def create_controller_repair_plan(context: Optional[BootstrapContext] = None) -> RepairPlan:
    ctrl = ControllerManager(context)
    
    def _restart_container():
        logger.warning("🐳 [REPAIR-CONTROLLER] Performing graceful container restart...")
        run_cmd("docker restart onos", timeout=30)
        time.sleep(5)
        return True
        
    steps = [
        RepairStep("Restart ONOS Container", _restart_container, lambda: ctrl.ensure_rest_api() and ctrl.ensure_openflow_port())
    ]
    return RepairPlan("Repair Controller", "ONOS Container", steps)

def create_topology_repair_plan(dpid: str = "of:0000000000000001", context: Optional[BootstrapContext] = None) -> RepairPlan:
    topo = TopologyManager(context)
    
    def _force_rehandshake():
        run_cmd("sudo ovs-vsctl del-controller s1 2>/dev/null")
        time.sleep(2)
        run_cmd("sudo ovs-vsctl set-controller s1 tcp:127.0.0.1:6653")
        return True
        
    steps = [
        RepairStep(f"Force OpenFlow Re-handshake for {dpid}", _force_rehandshake, lambda: topo.ensure_switch_discovered(dpid))
    ]
    return RepairPlan("Repair Topology", dpid, steps)

def diagnose_and_repair_all(context: Optional[BootstrapContext] = None) -> bool:
    """
    Evaluates invariants and automatically triggers targeted repair plans.
    """
    ctx = context or BootstrapContext()
    logger.info("🔍 [DIAGNOSE] Evaluating system invariants to determine targeted repairs...")
    results = evaluate_invariants()
    
    failed = [r for r in results if not r.passed]
    if not failed:
        logger.info("✅ [DIAGNOSE] All system invariants passed! No repair needed.")
        return True
        
    logger.warning(f"⚠️ [DIAGNOSE] Found {len(failed)} invariant failures. Generating repair strategy...")
    
    # Map failures to targeted repair plans
    for f in failed:
        logger.info(f"👉 Failed Invariant: [{f.category}] {f.name} -> {f.details}")
        if f.category == "OVS":
            plan = create_ovs_repair_plan("s1", ctx)
            if not plan.execute(ctx): return False
        elif f.category == "ONOS":
            if f.name in ("rest_reachable", "port_6653_listening"):
                plan = create_controller_repair_plan(ctx)
                if not plan.execute(ctx): return False
            elif f.name == "no_failed_bundles":
                for app in REQUIRED_APPS:
                    plan = create_feature_repair_plan(app, ctx)
                    if not plan.execute(ctx): return False
                    
    # Re-evaluate topology
    topo_plan = create_topology_repair_plan("of:0000000000000001", ctx)
    return topo_plan.execute(ctx)

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    success = diagnose_and_repair_all()
    sys.exit(0 if success else 1)
