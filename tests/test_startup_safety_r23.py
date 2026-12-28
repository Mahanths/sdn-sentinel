#!/usr/bin/env python3
"""
Regression tests for R23 startup safety hardening:
  1. Layer 1-7 startup failure NEVER executes `mn -c` or `stop_project.sh` / destructive OVS cleanup.
  2. Application-layer startup failure performs narrowly scoped app-only pkill cleanup and propagates errors loudly.
  3. Nonzero exit code is preserved by BootstrapOrchestrator.execute() on layer failure.
  4. Physical ingress (enx00e04c3a1890) remains detached by default (unset/0/false) in both modes.
  5. Explicit physical-ingress opt-in (SENTINEL_ATTACH_PHYSICAL_INGRESS=1) attaches via the intended path.
  6. Manual stop_project.sh remains intact and executable with unchanged baseline SHA-256.
  7. Both start_project.sh and scripts/start_sdn.sh default SENTINEL_ATTACH_PHYSICAL_INGRESS to 0.
"""
import hashlib
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

REPO_ROOT = Path("/home/mahanth-s/sdnproject")
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from brain.bootstrap.context import BootstrapContext
from brain.bootstrap.orchestrator import BootstrapOrchestrator
from brain.bootstrap.infrastructure import InfrastructureManager
from brain.deployment_profile import DeploymentProfile, physical_ingress_enabled

EXPECTED_STOP_PROJECT_SHA = "057e77e7fa9019705f910a12e19db71df80f68e9465f05c87e3e1ce120675687"
FORBIDDEN_TOKENS = ("mn -c", "stop_project.sh", "stop_sdn.sh", "del-br", "del-port", "link del", "iptables", "dnsmasq")


class TestStartupSafetyR23(unittest.TestCase):
    def _make_orch(self):
        ctx = BootstrapContext()
        with patch.object(BootstrapOrchestrator, "_load_graph", return_value=[]):
            orch = BootstrapOrchestrator(context=ctx)
        return orch, ctx

    def test_01_layer_1_to_7_failures_never_run_mn_c_or_stop_project(self):
        layers = [
            ("Infrastructure", []),
            ("Controller", ["infrastructure"]),
            ("Providers", ["infrastructure", "controller"]),
            ("Topology", ["infrastructure", "controller", "feature"]),
            ("Readiness Gate", ["infrastructure", "controller", "feature", "topology"]),
            ("Application", ["infrastructure", "controller", "feature", "topology", "readiness"]),
            ("Network Validation", ["infrastructure", "controller", "feature", "topology", "readiness", "application"]),
        ]
        for layer_name, completed in layers:
            orch, ctx = self._make_orch()
            calls = []

            def fake_run(cmd, *args, **kwargs):
                calls.append(cmd)
                m = MagicMock()
                m.returncode = 1
                m.stdout = ""
                m.stderr = ""
                return m

            with patch("brain.bootstrap.orchestrator.subprocess.run", side_effect=fake_run), \
                 patch("brain.bootstrap.orchestrator.structured_logger.log_event"):
                ok = orch._rollback_on_failure(layer_name, completed)

            self.assertTrue(ok, f"layer={layer_name} non-destructive rollback should succeed")
            self.assertFalse(orch.last_rollback_details["destructive_rollback_invoked"])
            self.assertFalse(orch.last_rollback_details["mn_c_invoked"])
            for cmd in calls:
                joined = " ".join(cmd) if isinstance(cmd, (list, tuple)) else str(cmd)
                for tok in FORBIDDEN_TOKENS:
                    self.assertNotIn(tok, joined, f"Forbidden command token '{tok}' seen for {layer_name}: {joined}")
            if "application" in completed or layer_name in ("Application", "Network Validation"):
                self.assertEqual(orch.last_rollback_details["mode"], "APP_ONLY_NON_DESTRUCTIVE")
                self.assertGreater(len(calls), 0)
                self.assertTrue(all(cmd[0] == "pkill" for cmd in calls))
            else:
                self.assertEqual(orch.last_rollback_details["mode"], "NON_DESTRUCTIVE_PRESERVED")
                self.assertEqual(calls, [])

    def test_02_app_cleanup_error_is_propagated_loudly(self):
        orch, ctx = self._make_orch()

        def failing_run(cmd, *args, **kwargs):
            m = MagicMock()
            m.returncode = 2
            m.stdout = ""
            m.stderr = "permission denied"
            return m

        with patch("brain.bootstrap.orchestrator.subprocess.run", side_effect=failing_run), \
             patch("brain.bootstrap.orchestrator.structured_logger.log_event"):
            ok = orch._rollback_on_failure("Application", ["infrastructure", "application"])

        self.assertFalse(ok)
        self.assertFalse(orch.last_rollback_ok)
        self.assertIn("permission denied", orch.last_rollback_details["error"])
        self.assertEqual(ctx.lifecycle_states.get("rollback"), "APP_CLEANUP_FAILED")

    def test_03_execute_returns_nonzero_exit_without_calling_stop_project(self):
        orch, ctx = self._make_orch()
        node = MagicMock()
        node.layer_id = 1
        node.name = "Infrastructure"
        node.manager_id = "infrastructure"
        node.description = "test"
        node.dependencies = []
        node.action_fn.side_effect = RuntimeError("boom")
        orch.graph = [node]

        with patch("brain.bootstrap.orchestrator.subprocess.run") as mock_run, \
             patch.object(orch, "_finalize_run"), \
             patch("brain.bootstrap.orchestrator.structured_logger.log_action"), \
             patch("brain.bootstrap.orchestrator.structured_logger.log_event"):
            success, exit_code = orch.bootstrap()

        self.assertFalse(success)
        self.assertNotEqual(exit_code, 0)
        mock_run.assert_not_called()

    def test_04_physical_ingress_detached_by_default_in_both_modes(self):
        for val in (None, "", "0", "false", "no"):
            env = dict(os.environ)
            if val is None:
                env.pop("SENTINEL_ATTACH_PHYSICAL_INGRESS", None)
            else:
                env["SENTINEL_ATTACH_PHYSICAL_INGRESS"] = val
            with patch.dict(os.environ, env, clear=True):
                self.assertFalse(physical_ingress_enabled(), f"val={val!r}")
                for mode in ("development", "production"):
                    prof = DeploymentProfile(mode, capture_interface="enx00e04c3a1890")
                    self.assertFalse(prof.attach_physical_interface, f"mode={mode} val={val!r}")

    def test_05_ensure_capture_interface_skips_physical_nic_when_disabled(self):
        ctx = BootstrapContext()
        mgr = InfrastructureManager(context=ctx)
        cmds = []

        def fake_run_cmd(cmd, timeout=10):
            cmds.append(cmd)
            if "list-ports s1" in cmd:
                return "ovs-wan\nmirror0\n", "", 0
            return "", "", 0

        env = dict(os.environ)
        env.pop("SENTINEL_ATTACH_PHYSICAL_INGRESS", None)
        with patch.dict(os.environ, env, clear=True), \
             patch("brain.bootstrap.infrastructure.run_cmd", side_effect=fake_run_cmd):
            ok = mgr.ensure_capture_interface()

        self.assertTrue(ok)
        self.assertFalse(any("add-port s1 enx00e04c3a1890" in c for c in cmds), f"Unexpected add-port: {cmds}")
        self.assertTrue(any("mirror_all" in c for c in cmds))
        self.assertEqual(ctx.physical_ingress_interface, "mirror0")

    def test_06_ensure_capture_interface_attaches_physical_nic_when_explicitly_enabled(self):
        ctx = BootstrapContext()
        mgr = InfrastructureManager(context=ctx)
        cmds = []

        def fake_run_cmd(cmd, timeout=10):
            cmds.append(cmd)
            if cmd == "ip route show default":
                return "default via 192.168.29.1 dev ens33", "", 0
            if cmd == "ip link show enx00e04c3a1890":
                return "enx00e04c3a1890: <BROADCAST,MULTICAST,UP> state UP", "", 0
            if "port-to-br enx00e04c3a1890" in cmd:
                return "", "no port", 1
            if "list-ports s1" in cmd:
                return "ovs-wan\nmirror0\n", "", 0
            return "", "", 0

        with patch.dict(os.environ, {"SENTINEL_ATTACH_PHYSICAL_INGRESS": "1"}), \
             patch("brain.bootstrap.infrastructure.run_cmd", side_effect=fake_run_cmd):
            ok = mgr.ensure_capture_interface()

        self.assertTrue(ok)
        self.assertTrue(any("add-port s1 enx00e04c3a1890" in c for c in cmds), f"Expected add-port in {cmds}")

    def test_07_manual_stop_project_preserved_and_launchers_default_detached(self):
        stop_path = REPO_ROOT / "stop_project.sh"
        self.assertTrue(stop_path.is_file())
        self.assertTrue(os.access(stop_path, os.X_OK))
        actual_sha = hashlib.sha256(stop_path.read_bytes()).hexdigest()
        self.assertEqual(actual_sha, EXPECTED_STOP_PROJECT_SHA)
        self.assertIn("mn -c", stop_path.read_text())

        for rel in ("start_project.sh", "scripts/start_sdn.sh"):
            txt = (REPO_ROOT / rel).read_text()
            self.assertIn('export SENTINEL_ATTACH_PHYSICAL_INGRESS="${SENTINEL_ATTACH_PHYSICAL_INGRESS:-0}"', txt, rel)


if __name__ == "__main__":
    unittest.main(verbosity=2)
