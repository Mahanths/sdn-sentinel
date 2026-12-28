import sys
import os
import unittest
from unittest.mock import patch, MagicMock
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__))))
from brain.onos_client import ONOSController

class TestDebug2(unittest.TestCase):
    def setUp(self):
        self.client = ONOSController(enabled=True)
        self.test_ip = "10.10.10.99"
        self.test_mac = "00:11:22:33:44:55"

    @patch("brain.onos_client.ONOSController.request")
    def test_autonomous_blocking_true(self, mock_request):
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_request.return_value = mock_response
        
        print("MOCK_REQUEST ID:", id(mock_request))
        print("SELF.CLIENT.REQUEST ID:", id(self.client.request))
        
        with patch("builtins.open", unittest.mock.mock_open(read_data='{"autonomous_blocking": true}')):
            result = self.client.enforce_policy(state="blocked", src_ip=self.test_ip, mac=self.test_mac)
            print("RESULT:", result)

if __name__ == '__main__':
    unittest.main()
