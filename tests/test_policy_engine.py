#!/usr/bin/env python3
"""
SDN Sentinel — Policy Engine Unit Tests
Tests trust-to-action mapping, enforcement call delegation,
and enforcement history tracking.
"""

import sys
import os
import unittest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from brain.policy_engine import PolicyEngine


class MockSOCStore:
    """Minimal SOCStore mock for testing."""
    def __init__(self):
        self.devices = {}
        self.lock = MagicMock()
        self.lock.__enter__ = MagicMock(return_value=None)
        self.lock.__exit__ = MagicMock(return_value=False)


class MockONOSClient:
    """Minimal ONOS client mock for testing."""
    def __init__(self):
        self.enabled = True
        self.last_call = None
        self.active_policies = {}

    def enforce_policy(self, state, src_ip, trust_score=0.0, rate_kbps=0):
        self.last_call = (state, src_ip)
        return True


class TestPolicyEngine(unittest.TestCase):
    """Test the policy engine's trust-to-action mapping."""

    def setUp(self):
        self.soc = MockSOCStore()
        self.onos = MockONOSClient()
        self.engine = PolicyEngine(self.soc, self.onos)

    def test_trust_to_action_blocked(self):
        """Trust < 20 should map to 'BLOCK'."""
        action, _, _ = self.engine.determine_enforcement(15.0, 0.95, 6)
        self.assertEqual(action, "BLOCK")

    def test_trust_to_action_isolate(self):
        """Trust 20-39 should map to 'ISOLATE'."""
        action, _, _ = self.engine.determine_enforcement(35.0, 0.90, 4)
        self.assertEqual(action, "ISOLATE")

    def test_trust_to_action_rate_limit(self):
        """Trust 40-79 should map to 'RATE_LIMIT'."""
        action, _, _ = self.engine.determine_enforcement(55.0, 0.85, 2)
        self.assertEqual(action, "RATE_LIMIT")

    def test_trust_to_action_normal(self):
        """Trust >= 80 should map to 'ALLOW'."""
        action, _, _ = self.engine.determine_enforcement(85.0, 0.0, 0)
        self.assertEqual(action, "ALLOW")

    def test_enforce_passes_action_string(self):
        """enforce_policy should receive an action STRING, not a float."""
        self.soc.devices["dev1"] = {"primary_ip": "10.0.0.1"}
        result = self.engine.evaluate_and_enforce(
            "dev1", trust_score=0.0, context={"src_ip": "10.0.0.1", "confidence": 0.95, "current_streak": 6}
        )
        self.assertTrue(result)
        # Verify the ONOS client received a string, not a float
        state_arg, ip_arg = self.onos.last_call
        self.assertIsInstance(state_arg, str)
        self.assertEqual(state_arg, "BLOCK")
        self.assertEqual(ip_arg, "10.0.0.1")

    def test_enforce_rate_limit(self):
        """Trust=55 should trigger rate_limit action."""
        result = self.engine.evaluate_and_enforce(
            "dev2", trust_score=55.0, context={"src_ip": "10.0.0.2", "confidence": 0.85, "current_streak": 2}
        )
        self.assertTrue(result)
        state_arg, _ = self.onos.last_call
        self.assertEqual(state_arg, "RATE_LIMIT")

    def test_enforce_no_ip_returns_false(self):
        """Should return False if no IP can be resolved."""
        result = self.engine.evaluate_and_enforce(
            "unknown_dev", trust_score=15.0
        )
        self.assertFalse(result)

    def test_enforcement_history_recorded(self):
        """Successful enforcement should be recorded in history."""
        self.engine.evaluate_and_enforce(
            "dev3", trust_score=0.0, context={"src_ip": "10.0.0.3", "confidence": 0.95, "current_streak": 6}
        )
        self.assertEqual(len(self.engine.enforcement_history), 1)
        entry = self.engine.enforcement_history[0]
        self.assertEqual(entry["action"], "BLOCK")
        self.assertEqual(entry["ip"], "10.0.0.3")

    def test_enforcement_history_cap(self):
        """History should not exceed 1000 entries."""
        for i in range(1100):
            self.engine._log_enforcement(f"dev_{i}", f"10.0.{i//256}.{i%256}", "block", 10.0)
        self.assertEqual(len(self.engine.enforcement_history), 1000)

    def test_get_enforcement_status_default(self):
        """Unknown device should return default forward status."""
        status = self.engine.get_enforcement_status("nonexistent")
        self.assertEqual(status["action"], "ALLOW")


if __name__ == "__main__":
    unittest.main()
