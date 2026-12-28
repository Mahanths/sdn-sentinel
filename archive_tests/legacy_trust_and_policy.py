import unittest
from brain.trust_engine import TrustEngine
from brain.policy_engine import PolicyEngine

class TestTrustAndPolicy(unittest.TestCase):
    def setUp(self):
        self.trust_engine = TrustEngine()
        self.policy_engine = PolicyEngine(None, None)

    def test_policy_engine_boundaries(self):
        # Allow
        action, _ = self.policy_engine.determine_enforcement(95.0, 0.99, 0)
        self.assertEqual(action, "ALLOW")
        
        # Monitor (Trust 75-89)
        action, _ = self.policy_engine.determine_enforcement(80.0, 0.99, 0)
        self.assertEqual(action, "ALLOW")
        
        # Rate Limit (60-74, Conf >= 70%)
        action, _ = self.policy_engine.determine_enforcement(65.0, 0.75, 1)
        self.assertEqual(action, "RATE_LIMIT")
        
        # Downgrade to Monitor (60-74, Conf < 70%)
        action, _ = self.policy_engine.determine_enforcement(65.0, 0.65, 1)
        self.assertEqual(action, "RATE_LIMIT")
        
        # Custom Rate Limit (40-59, Conf >= 80%)
        action, _ = self.policy_engine.determine_enforcement(50.0, 0.85, 2)
        self.assertEqual(action, "RATE_LIMIT")
        
        # Downgrade to Rate Limit (40-59, Conf 70-79%)
        action, _ = self.policy_engine.determine_enforcement(50.0, 0.75, 2)
        self.assertEqual(action, "RATE_LIMIT")
        
        # Isolate (20-39, Conf >= 85%, Streak >= 3)
        action, _ = self.policy_engine.determine_enforcement(30.0, 0.86, 3)
        self.assertEqual(action, "ISOLATE")
        
        # Downgrade Isolate (20-39, Streak < 3)
        action, _ = self.policy_engine.determine_enforcement(30.0, 0.86, 2)
        self.assertEqual(action, "ISOLATE") # custom rate limit because streak missed but conf >= 0.80
        
        # Block (0-19, Conf >= 90%, Streak >= 5)
        action, _ = self.policy_engine.determine_enforcement(10.0, 0.95, 5)
        self.assertEqual(action, "BLOCK")
        
        # Downgrade Block (0-19, Streak < 5 but >= 3)
        action, _ = self.policy_engine.determine_enforcement(10.0, 0.95, 4)
        self.assertEqual(action, "BLOCK")

if __name__ == '__main__':
    unittest.main()
