import unittest
import json
import os
import tempfile
import sys
from unittest.mock import patch, MagicMock

# Ensure brain can be imported
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from brain.onos_client import ONOSController

class TestEnforcementSafetyGate(unittest.TestCase):
    def setUp(self):
        self.client = ONOSController(enabled=True)
        self.test_ip = "10.10.10.99"
        self.test_mac = "00:11:22:33:44:55"

    @patch("brain.onos_client.ONOSController.request")
    def test_autonomous_blocking_false_blocked(self, mock_request):
        # A. autonomous_blocking=false, proposed state = blocked
        with patch("builtins.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": false}')):
            result = self.client.enforce_policy(state="blocked", src_ip=self.test_ip, mac=self.test_mac)
            self.assertEqual(result, "OBSERVATION_ONLY")
            mock_request.assert_not_called()

    @patch("brain.onos_client.ONOSController.request")
    def test_autonomous_blocking_false_isolate(self, mock_request):
        # B. autonomous_blocking=false, proposed state = isolate
        with patch("builtins.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": false}')):
            result = self.client.enforce_policy(state="isolate", src_ip=self.test_ip, mac=self.test_mac)
            self.assertEqual(result, "OBSERVATION_ONLY")
            mock_request.assert_not_called()

    @patch("brain.onos_client.ONOSController.request")
    def test_autonomous_blocking_false_rate_limit(self, mock_request):
        # C. autonomous_blocking=false, proposed state = rate_limit
        with patch("builtins.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": false}')):
            result = self.client.enforce_policy(state="rate_limit", src_ip=self.test_ip, mac=self.test_mac)
            self.assertEqual(result, "OBSERVATION_ONLY")
            mock_request.assert_not_called()

    @patch("brain.onos_client.ONOSController.request")
    def test_autonomous_blocking_true(self, mock_request):
        # D. autonomous_blocking=true, proposed state = blocked
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_request.return_value = mock_response
        
        with patch("builtins.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": true}')):
            result = self.client.enforce_policy(state="blocked", src_ip=self.test_ip, mac=self.test_mac)
            # Should NOT be OBSERVATION_ONLY. Should return True/False based on ONOS request success
            self.assertTrue(result)
            mock_request.assert_called()

    @patch("brain.onos_client.ONOSController.request")
    def test_enable_onos_true_autonomous_blocking_false(self, mock_request):
        # E. enable_onos=true + autonomous_blocking=false
        self.assertTrue(self.client.enabled) # Prove ONOS is enabled
        with patch("builtins.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": false, "enable_onos": true}')):
            result = self.client.enforce_policy(state="blocked", src_ip=self.test_ip, mac=self.test_mac)
            self.assertEqual(result, "OBSERVATION_ONLY")
            mock_request.assert_not_called()

if __name__ == '__main__':
    unittest.main()
