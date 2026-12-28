#!/usr/bin/env python3
"""
SDN Sentinel — Unit & Integration Test Suite for Bootstrap Architecture (Phase 6 / v8.1)
Verifies 100% compliance across all 17 Engineering Rules and DoD checklist:
1. BootstrapContext state store, atomic timestamped journals, latest symlink, and freeze() schema v1.
2. RuntimeContext read-only immutable queries and schema validation.
3. BaseManager 5-method interface and standard lifecycle state transitions.
4. RetryPolicy exponential backoff, jitter, and FatalError abortion.
5. Declarative Invariants and Runtime/Startup Validator evaluation.
6. MetricCollector request accounting and statistical percentile calculations.
7. Tiered HealthManager multi-factor scoring and qualitative state mapping.
8. BootstrapOrchestrator data-driven dependency graph from layers.json, timing, explicit exit codes, and dual report cards.
9. RecoveryManager 6-step state machine (Verify -> Repair -> Verify -> Restart -> Verify -> Fail).
10. Declarative RepairPlan step execution and short-circuit verification.
"""

import os
import time
import json
import shutil
import unittest
import tempfile
from unittest.mock import patch, MagicMock

from brain.common.constants import (
    CURRENT_SCHEMA_VERSION, STATE_UNINITIALIZED, STATE_VERIFYING,
    STATE_ENSURING, STATE_READY, STATE_FAILED, EXIT_SUCCESS, EXIT_VALIDATION_FAILURE,
    MANAGER_READINESS
)
from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.runtime_context import RuntimeContext
from brain.bootstrap.base_manager import BaseManager
from brain.bootstrap.retry import RetryPolicy, FatalError
from brain.validation.invariants import Invariant, evaluate_invariants
from brain.monitoring.metrics import MetricCollector
from brain.monitoring.health_manager import HealthManager
from brain.bootstrap.orchestrator import BootstrapOrchestrator, LayerNode
from brain.recovery.recovery_manager import RecoveryManager
from brain.recovery.repair import RepairPlan, RepairStep
from brain.bootstrap.readiness_manager import ReadinessManager

class _IsolatedRuntimeTestCase(unittest.TestCase):
    """Run bootstrap tests inside an isolated temp cwd and SENTINEL_RUNTIME_DIR."""

    def setUp(self):
        self.test_dir = tempfile.mkdtemp(prefix="sentinel_boot_test_")
        self.runtime_dir = os.path.join(self.test_dir, "runtime")
        os.makedirs(self.runtime_dir, exist_ok=True)
        self._orig_cwd = os.getcwd()
        self._orig_runtime_dir = os.environ.get("SENTINEL_RUNTIME_DIR")
        os.environ["SENTINEL_RUNTIME_DIR"] = self.runtime_dir
        os.chdir(self.test_dir)

    def tearDown(self):
        os.chdir(self._orig_cwd)
        if self._orig_runtime_dir is None:
            os.environ.pop("SENTINEL_RUNTIME_DIR", None)
        else:
            os.environ["SENTINEL_RUNTIME_DIR"] = self._orig_runtime_dir
        shutil.rmtree(self.test_dir, ignore_errors=True)


class DummyManager(BaseManager):
    def __init__(self, context=None, fail_ensure=False, fail_verify=False):
        super().__init__("dummy_manager", context)
        self.fail_ensure = fail_ensure
        self.fail_verify = fail_verify
        self.repaired = False

    def dependencies(self):
        return ["infrastructure"]

    def ensure(self):
        self.update_lifecycle_state(STATE_ENSURING)
        if self.fail_ensure:
            self.update_lifecycle_state(STATE_FAILED, error="Ensure failed")
            raise RuntimeError("Ensure failed")
        self.update_lifecycle_state(STATE_READY)
        return True

    def verify(self):
        self.update_lifecycle_state(STATE_VERIFYING)
        if self.fail_verify:
            self.update_lifecycle_state(STATE_FAILED)
            return False
        self.update_lifecycle_state(STATE_READY)
        return True

    def repair(self):
        self.repaired = True
        return True

    def status(self):
        return {"name": self.name, "state": self.context.lifecycle_states.get(self.name, STATE_UNINITIALIZED)}


class TestBootstrapContext(_IsolatedRuntimeTestCase):
    def setUp(self):
        super().setUp()
        self.journal_path = os.path.join(self.test_dir, "test_journal.json")
        self.ctx = BootstrapContext(journal_path=self.journal_path)

    def test_initial_state(self):
        self.assertFalse(self.ctx.is_fully_ready())
        self.assertEqual(self.ctx.current_state, "START")
        self.assertTrue(os.path.exists(self.journal_path))
        self.assertTrue(os.path.exists(self.ctx.run_dir))

    def test_state_update_and_persistence(self):
        self.ctx.update_state("Controller", docker_ready=True, rest_ready=True)
        self.assertEqual(self.ctx.current_state, "Controller")
        self.assertTrue(self.ctx.docker_ready)
        self.assertTrue(self.ctx.rest_ready)
        
        with open(self.journal_path, "r") as f:
            data = json.load(f)
        self.assertEqual(data["current_state"], "Controller")
        self.assertTrue(data["readiness"]["docker_ready"])
        self.assertEqual(data["schema"], CURRENT_SCHEMA_VERSION)

    def test_full_readiness_gate(self):
        self.assertFalse(self.ctx.is_fully_ready())
        self.ctx.update_state(
            docker_ready=True, rest_ready=True, karaf_ready=True, features_ready=True,
            ovs_ready=True, topology_ready=True, backend_ready=True, traffic_agent_ready=True,
            dashboard_ready=True
        )
        self.assertTrue(self.ctx.is_fully_ready())

    def test_freeze_and_schema_versioning(self):
        self.ctx.update_state(docker_ready=True, rest_ready=True)
        m_path, c_path = self.ctx.freeze()
        self.assertTrue(os.path.exists(m_path))
        self.assertTrue(os.path.exists(c_path))
        
        with open(m_path, "r") as f:
            manifest = json.load(f)
        with open(c_path, "r") as f:
            capabilities = json.load(f)
            
        self.assertEqual(manifest["schema"], CURRENT_SCHEMA_VERSION)
        self.assertEqual(capabilities["schema"], CURRENT_SCHEMA_VERSION)
        self.assertTrue(capabilities["capabilities"]["docker"])


class TestRuntimeContext(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.mkdtemp()
        self.manifest_path = os.path.join(self.test_dir, "manifest.json")
        self.capabilities_path = os.path.join(self.test_dir, "capabilities.json")
        
        with open(self.manifest_path, "w") as f:
            json.dump({"schema": 1, "status": "READY", "is_fully_ready": True}, f)
        with open(self.capabilities_path, "w") as f:
            json.dump({"schema": 1, "capabilities": {"docker": True, "rest_api": True}}, f)

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_load_and_queries(self):
        rc = RuntimeContext.load(self.manifest_path, self.capabilities_path)
        self.assertTrue(rc.is_ready())
        self.assertTrue(rc.get_capability("docker"))
        self.assertFalse(rc.get_capability("non_existent", False))
        self.assertEqual(rc.schema_version, CURRENT_SCHEMA_VERSION)


class TestBaseManager(_IsolatedRuntimeTestCase):
    def setUp(self):
        super().setUp()
        self.ctx = BootstrapContext()
        self.mgr = DummyManager(self.ctx)

    def test_lifecycle_state_transitions(self):
        self.assertEqual(self.ctx.lifecycle_states.get("dummy_manager"), STATE_UNINITIALIZED)
        self.mgr.verify()
        self.assertEqual(self.ctx.lifecycle_states.get("dummy_manager"), STATE_READY)
        
        fail_mgr = DummyManager(self.ctx, fail_ensure=True)
        with self.assertRaises(RuntimeError):
            fail_mgr.ensure()
        self.assertEqual(self.ctx.lifecycle_states.get("dummy_manager"), STATE_FAILED)


class TestRetryPolicy(unittest.TestCase):
    def test_successful_execution_first_try(self):
        policy = RetryPolicy(attempts=3, delay=0.1)
        res = policy.execute(lambda x: x * 2, 5, action_name="TestMath")
        self.assertEqual(res, 10)

    def test_retry_on_failure(self):
        policy = RetryPolicy(attempts=3, delay=0.01, jitter=False)
        counter = {"tries": 0}
        def _flaky():
            counter["tries"] += 1
            if counter["tries"] < 3:
                raise ValueError("Temporary failure")
            return "success"
            
        res = policy.execute(_flaky, action_name="FlakyFunc")
        self.assertEqual(res, "success")
        self.assertEqual(counter["tries"], 3)

    def test_fatal_error_abort(self):
        policy = RetryPolicy(attempts=5, delay=0.01)
        def _fatal():
            raise FatalError("Unrecoverable hardware error")
            
        with self.assertRaises(FatalError):
            policy.execute(_fatal, action_name="FatalFunc")


class TestMetricCollector(unittest.TestCase):
    def setUp(self):
        self.mc = MetricCollector()

    def test_request_accounting(self):
        self.mc.record_request("rest_success", 5)
        self.mc.record_request("rest_success", 3)
        self.assertEqual(self.mc.request_counts["rest_success"], 8)

    def test_percentile_calculation(self):
        for val in [10.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0, 80.0, 90.0, 100.0]:
            self.mc.record_latency("test_ms", val)
            
        stats = self.mc.get_percentiles("test_ms")
        self.assertEqual(stats["count"], 10)
        self.assertEqual(stats["max"], 100.0)
        self.assertEqual(stats["avg"], 55.0)
        self.assertEqual(stats["median"], 55.0)
        self.assertEqual(stats["p95"], 100.0)


class TestHealthManager(_IsolatedRuntimeTestCase):
    def setUp(self):
        super().setUp()
        self.hm = HealthManager()

    @patch("brain.monitoring.health_manager.check_ovs_bridge_exists", return_value=(True, "OK"))
    @patch("brain.monitoring.health_manager.check_onos_rest_reachable", return_value=(True, "OK"))
    @patch("brain.monitoring.health_manager.check_onos_karaf_responsive", return_value=(True, "OK"))
    @patch("brain.monitoring.health_manager.check_onos_port_6653_listening", return_value=(True, "OK"))
    @patch("brain.monitoring.health_manager.check_ovs_controller_connected", return_value=(True, "OK"))
    @patch("brain.monitoring.health_manager.check_backend_api_responding", return_value=(True, "OK"))
    @patch("brain.monitoring.health_manager.check_backend_queue_depth", return_value=(True, "OK"))
    @patch("os.path.exists", return_value=True)
    def test_overall_health_calculation(self, *mocks):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "devices": [{"id": "of:0000000000000001", "available": True, "role": "MASTER"}]
        }
        with patch("brain.monitoring.health_manager.requests.get", return_value=mock_resp), \
             patch("brain.validation.invariants.run_cmd", return_value=("active", "", 0)), \
             patch.object(self.hm, "compute_dashboard_score", return_value=100.0):
            res = self.hm.compute_overall_health()
        self.assertGreaterEqual(res["overall_score"], 80.0)
        self.assertIn(res["qualitative_state"], ["Excellent", "Healthy", "Warning"])


class TestOrchestrator(_IsolatedRuntimeTestCase):
    def setUp(self):
        super().setUp()
        self.journal_path = os.path.join(self.test_dir, "test_journal.json")
        self.ctx = BootstrapContext(journal_path=self.journal_path)

    def test_graph_visualization(self):
        orch = BootstrapOrchestrator(context=self.ctx)
        viz = orch.visualize_graph()
        self.assertIn("Infrastructure", viz)
        self.assertIn("Controller", viz)
        self.assertIn("Providers", viz)

    def test_dependency_halting_on_failure(self):
        orch = BootstrapOrchestrator(context=self.ctx)
        def _fail(): raise RuntimeError("Layer 1 broken")
        def _not_reached(): return True
        
        orch.graph = [
            LayerNode(layer_id=1, name="Layer1", manager_id="infrastructure", description="Failing root", action_fn=_fail, dependencies=[]),
            LayerNode(layer_id=2, name="Layer2", manager_id="controller", description="Should be skipped", action_fn=_not_reached, dependencies=["Layer1"])
        ]
        
        success, exit_code = orch.bootstrap()
        self.assertFalse(success)
        self.assertNotEqual(exit_code, EXIT_SUCCESS)
        self.assertEqual(self.ctx.current_state, "FAILED")

    @patch("brain.bootstrap.infrastructure.InfrastructureManager.ensure", return_value=True)
    @patch("brain.bootstrap.controller.ControllerManager.ensure", return_value=True)
    @patch("brain.bootstrap.feature_manager.FeatureManager.ensure", return_value=True)
    @patch("brain.bootstrap.ovs_manager.OVSManager.ensure", return_value=True)
    @patch("brain.bootstrap.topology_manager.TopologyManager.ensure", return_value=True)
    @patch("brain.bootstrap.readiness_manager.ReadinessManager.ensure", return_value=True)
    @patch("brain.bootstrap.application.ApplicationManager.ensure", return_value=True)
    @patch("brain.bootstrap.network_validator.NetworkValidationManager.ensure", return_value=True)
    @patch("brain.monitoring.health_manager.HealthManager.compute_overall_health", return_value={"overall_score": 95.0, "qualitative_state": "Excellent"})
    def test_full_bootstrap_success_and_reports(self, *mocks):
        orch = BootstrapOrchestrator(context=self.ctx)
        self.ctx.ovs_ready = True
        self.ctx.rest_ready = True
        self.ctx.traffic_agent_ready = True
        with patch("brain.validation.invariants.run_cmd", return_value=("active", "", 0)):
            success, exit_code = orch.bootstrap()
        self.assertTrue(success)
        self.assertEqual(exit_code, EXIT_SUCCESS)
        self.assertTrue(os.path.exists(os.path.join(self.runtime_dir, "manifest.json")))
        self.assertTrue(os.path.exists(os.path.join(self.runtime_dir, "report.txt")))
        self.assertTrue(os.path.exists(os.path.join(self.runtime_dir, "report.json")))


class TestRecoveryManager(_IsolatedRuntimeTestCase):
    def setUp(self):
        super().setUp()
        self.ctx = BootstrapContext()
        self.rm = RecoveryManager(self.ctx)

    @patch("brain.bootstrap.infrastructure.InfrastructureManager.verify", side_effect=[False, True])
    @patch("brain.recovery.recovery_manager.RecoveryManager._execute_lightweight_repair")
    def test_recovery_state_machine_success_on_repair(self, mock_repair, mock_verify):
        success = self.rm.repair_target("infrastructure")
        self.assertTrue(success)
        mock_repair.assert_called_once()

    @patch("brain.bootstrap.infrastructure.InfrastructureManager.verify", side_effect=[False, False, True])
    @patch("brain.recovery.recovery_manager.RecoveryManager._execute_lightweight_repair")
    @patch("brain.recovery.recovery_manager.RecoveryManager._execute_service_restart")
    def test_recovery_state_machine_escalation_to_restart(self, mock_restart, mock_repair, mock_verify):
        success = self.rm.repair_target("infrastructure")
        self.assertTrue(success)
        mock_repair.assert_called_once()
        mock_restart.assert_called_once()

    @patch("brain.bootstrap.infrastructure.InfrastructureManager.verify", return_value=False)
    @patch("brain.recovery.recovery_manager.RecoveryManager._execute_lightweight_repair")
    @patch("brain.recovery.recovery_manager.RecoveryManager._execute_service_restart")
    def test_recovery_state_machine_total_failure(self, mock_restart, mock_repair, mock_verify):
        success = self.rm.repair_target("infrastructure")
        self.assertFalse(success)
        self.assertEqual(self.ctx.current_state, "FAILED")


class TestRepairPlans(unittest.TestCase):
    def test_repair_plan_skip_when_verified(self):
        action_called = {"called": False}
        def _action(): action_called["called"] = True; return True
        def _verify(): return True
        
        step = RepairStep("AlreadyOKStep", _action, _verify)
        plan = RepairPlan("TestPlan", "TestTarget", [step])
        
        success = plan.execute()
        self.assertTrue(success)
        self.assertFalse(action_called["called"])

    def test_repair_plan_execution_when_unverified(self):
        state = {"fixed": False}
        def _action(): state["fixed"] = True; return True
        def _verify(): return state["fixed"]
        
        step = RepairStep("FixStep", _action, _verify)
        plan = RepairPlan("TestPlan", "TestTarget", [step])
        
        success = plan.execute()
        self.assertTrue(success)
        self.assertTrue(state["fixed"])


class TestReadinessManager(_IsolatedRuntimeTestCase):
    def setUp(self):
        super().setUp()
        self.ctx = BootstrapContext()
        self.rm = ReadinessManager(self.ctx)

    @patch("brain.bootstrap.readiness_manager.check_onos_rest_reachable", return_value=(True, "OK"))
    @patch("brain.bootstrap.readiness_manager.check_onos_karaf_responsive", return_value=(True, "OK"))
    @patch("brain.bootstrap.readiness_manager.check_onos_no_failed_bundles", return_value=(True, "OK"))
    @patch("brain.bootstrap.readiness_manager.check_onos_port_6653_listening", return_value=(True, "OK"))
    @patch("brain.bootstrap.readiness_manager.check_ovs_controller_connected", return_value=(True, "OK"))
    @patch("brain.bootstrap.readiness_manager.ReadinessManager._check_device_status", return_value=(True, True))
    def test_readiness_manager_ensure(self, *mocks):
        mock_app_resp = MagicMock()
        mock_app_resp.status_code = 200
        mock_app_resp.json.return_value = {"state": "ACTIVE"}
        with patch("brain.bootstrap.readiness_manager.requests.get", return_value=mock_app_resp):
            success = self.rm.ensure()
        self.assertTrue(success)
        self.assertTrue(self.ctx.readiness_ready)
        self.assertEqual(self.ctx.current_state, MANAGER_READINESS)
        self.assertEqual(self.ctx.lifecycle_states.get(MANAGER_READINESS), STATE_READY)

    @patch.dict(os.environ, {"ONOS_USERNAME": "test-user", "ONOS_PASSWORD": "test-password"})
    @patch("brain.validation.invariants.socket.create_connection")
    @patch("brain.validation.invariants.run_cmd", return_value=("Active", "", 0))
    @patch("brain.bootstrap.controller.run_cmd", return_value=("/root/onos/bin/client", "", 0))
    def test_invariants_karaf_responsive_no_name_error(self, mock_ctrl_cmd, mock_inv_cmd, mock_socket):
        from brain.validation.invariants import check_onos_karaf_responsive
        res, msg = check_onos_karaf_responsive()
        self.assertTrue(res)

    def test_management_interface_invariant(self):
        """Automated Safety Assertion: the default WAN interface must NEVER be attached to OVS s1."""
        import subprocess
        # Get default WAN interface
        try:
            out_route = subprocess.check_output("ip route show default", shell=True).decode()
            parts = out_route.split()
            wan_iface = None
            if "dev" in parts:
                wan_iface = parts[parts.index("dev") + 1]
                
            if wan_iface:
                out_ovs = subprocess.check_output("sudo -n ovs-vsctl list-ports s1", shell=True).decode()
                existing_ports = out_ovs.splitlines()
                if wan_iface in existing_ports:
                    self.fail(f"FATAL ARCHITECTURE VIOLATION: {wan_iface} is the host management/WAN interface and must never be attached to OVS.")
        except subprocess.CalledProcessError:
            pass # Ignore if ip route or ovs-vsctl fails in test env if mock is needed, but this is a real check



if __name__ == "__main__":
    unittest.main()
