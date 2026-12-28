#!/usr/bin/env python3
"""
SDN Sentinel — Trust Engine Unit Tests
Tests the weighted composite trust scoring formula, tier classification,
decay logic, and recovery behavior.
"""

import sys
import os
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class TestTrustScoring(unittest.TestCase):
    """Test the trust scoring formula and tier classification."""

    def setUp(self):
        """Import trust engine components."""
        from zerotrust_framework.trust_scoring.trust_engine import (
            TrustScoringEngine, DeviceTrustState
        )
        self.engine = TrustScoringEngine()
        self.DeviceTrustState = DeviceTrustState

    def test_initial_trust_score(self):
        """New devices should start at 100 (maximum trust)."""
        state = self.DeviceTrustState(device_id="test_device")
        self.assertEqual(state.current_score, 100)

    def test_trust_degradation_on_attack(self):
        """Trust score should decrease when malicious probability is high."""
        state = self.DeviceTrustState(device_id="test_attack")
        initial = state.current_score
        state.update(anomaly_score=0.9, malicious_prob=0.85)
        self.assertLess(state.current_score, initial)

    def test_trust_recovery_on_benign(self):
        """Trust score should increase when benign traffic is seen."""
        state = self.DeviceTrustState(device_id="test_recovery")
        # First degrade
        state.update(anomaly_score=0.9, malicious_prob=0.85)
        degraded = state.current_score
        # Then recover
        state.update(anomaly_score=0.1, malicious_prob=0.1)
        self.assertGreaterEqual(state.current_score, degraded)

    def test_trust_clamped_to_range(self):
        """Trust score should never go below 0 or above 100."""
        state = self.DeviceTrustState(device_id="test_clamp")
        # Extreme degradation
        for _ in range(100):
            state.update(anomaly_score=1.0, malicious_prob=0.99)
        self.assertGreaterEqual(state.current_score, 0.0)
        # Extreme recovery
        for _ in range(10000):
            state.update(anomaly_score=0.0, malicious_prob=0.0)
        self.assertLessEqual(state.current_score, 100.0)

    def test_composite_score_calculation(self):
        """Composite score should produce values within [0, 100]."""
        score = self.engine.compute_composite_score(
            device_id="test_composite",
            anomaly_score=0.5,
            malicious_prob=0.3,
            historical_avg=70.0,
            recovery_rate=0.5,
        )
        self.assertGreaterEqual(score, 0.0)
        self.assertLessEqual(score, 100.0)

    def test_composite_benign_high_score(self):
        """Fully benign inputs should produce high trust."""
        score = self.engine.compute_composite_score(
            device_id="test_benign",
            anomaly_score=0.0,
            malicious_prob=0.0,
            historical_avg=95.0,
            recovery_rate=1.0,
        )
        self.assertGreater(score, 80.0)

    def test_composite_attack_low_score(self):
        """High anomaly/malicious inputs should produce low trust."""
        score = self.engine.compute_composite_score(
            device_id="test_attack",
            anomaly_score=0.95,
            malicious_prob=0.95,
            historical_avg=20.0,
            recovery_rate=0.0,
        )
        self.assertLess(score, 30.0)

    def test_flow_counting(self):
        """Flow counters should increment on each update."""
        state = self.DeviceTrustState(device_id="test_flows")
        state.update(anomaly_score=0.1, malicious_prob=0.1)
        state.update(anomaly_score=0.2, malicious_prob=0.8)
        self.assertEqual(state.total_flows, 2)
        self.assertEqual(state.flagged_flows, 1)  # Only the second was malicious


class TestTrustTiers(unittest.TestCase):
    """Test trust tier classification."""

    def test_tier_high(self):
        from zerotrust_framework.constants import TRUST_TIERS
        low, high = TRUST_TIERS['HIGH']
        self.assertEqual(low, 80)
        self.assertEqual(high, 100)

    def test_tier_very_low(self):
        from zerotrust_framework.constants import TRUST_TIERS
        low, high = TRUST_TIERS['VERY_LOW']
        self.assertEqual(low, 0)
        self.assertEqual(high, 39)

    def test_device_tier_classification(self):
        """DeviceTrustState should return correct tier string."""
        from zerotrust_framework.trust_scoring.trust_engine import DeviceTrustState
        state = DeviceTrustState(device_id="tier_test")
        state.current_score = 95
        self.assertEqual(state.get_trust_tier(), "HIGH")
        state.current_score = 65
        self.assertEqual(state.get_trust_tier(), "MEDIUM")
        state.current_score = 45
        self.assertEqual(state.get_trust_tier(), "LOW")
        state.current_score = 10
        self.assertEqual(state.get_trust_tier(), "VERY_LOW")


if __name__ == "__main__":
    unittest.main()
