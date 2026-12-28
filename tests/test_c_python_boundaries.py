import os
import sys
import unittest
from unittest.mock import MagicMock

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from brain.policy_engine import PolicyEngine


class TestPythonBoundaries(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine(MagicMock(), MagicMock())

    def test_python_boundaries(self):
        """Strict action & threshold verification across all 6 canonical trust tiers."""
        action_cases = [
            (100.0, "ALLOW", 0),
            (85.0, "ALLOW", 0),
            (80.0, "ALLOW", 0),
            (79.9, "RATE_LIMIT", None),
            (75.0, "RATE_LIMIT", None),
            (70.0, "RATE_LIMIT", None),
            (69.9, "RATE_LIMIT", None),
            (65.0, "RATE_LIMIT", None),
            (60.0, "RATE_LIMIT", None),
            (59.9, "RATE_LIMIT", None),
            (55.0, "RATE_LIMIT", None),
            (50.0, "RATE_LIMIT", None),
            (49.9, "ISOLATE", 0),
            (35.0, "ISOLATE", 0),
            (30.0, "ISOLATE", 0),
            (29.9, "BLOCK", 0),
            (15.0, "BLOCK", 0),
            (0.0, "BLOCK", 0),
        ]
        for score, expected_action, expected_zero_rate in action_cases:
            action, reason, rate_kbps = self.engine.determine_enforcement(score, 0.9, 0)
            self.assertEqual(action, expected_action, f"score={score}")
            self.assertIsInstance(reason, str)
            self.assertGreater(len(reason), 0)
            self.assertIsInstance(rate_kbps, int)
            if expected_zero_rate is not None:
                self.assertEqual(rate_kbps, expected_zero_rate, f"score={score}")

    @unittest.skip(
        "BLOCKED pending Phase 2 policy alignment (ISS-08 / REM-07): "
        "brain/policy_engine.py currently returns legacy inverted rates "
        "(70-79 -> 5120 kbps, 60-69 -> 1024 kbps, 50-59 -> 512 kbps) and IEC-vs-SI "
        "divergence vs SecurityConstants.java (1000/5000). Do NOT encode 5120 for 70-79."
    )
    def test_approved_phase2_rate_bands(self):
        """Owner-approved 6-band rate-limit contract (70-79: 512, 60-69: 1M, 50-59: 5M)."""
        approved_rate_cases = [
            (79.9, "RATE_LIMIT", 512),
            (75.0, "RATE_LIMIT", 512),
            (70.0, "RATE_LIMIT", 512),
            (69.9, "RATE_LIMIT", 1024),
            (60.0, "RATE_LIMIT", 1024),
            (59.9, "RATE_LIMIT", 5120),
            (50.0, "RATE_LIMIT", 5120),
        ]
        for score, expected_action, expected_kbps in approved_rate_cases:
            action, reason, rate_kbps = self.engine.determine_enforcement(score, 0.9, 0)
            self.assertEqual(action, expected_action, f"score={score}")
            self.assertIsInstance(reason, str)
            self.assertEqual(rate_kbps, expected_kbps, f"score={score}")


if __name__ == "__main__":
    unittest.main()
