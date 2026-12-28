import unittest
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient
import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from brain.api_server import app, get_soc_store

class TestDeviceProjection(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.soc_store = get_soc_store()

    @patch('requests.get')
    def test_device_projection_contract(self, mock_get):
        """
        T1 - Device Discovery Projection Pipeline
        Verify the /hosts endpoint correctly proxies authoritative ONOS state
        """
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {
            "hosts": [
                {
                    "mac": "02:00:00:11:11:11",
                    "ip": "10.10.10.111",
                    "manufacturer": "TestVendor",
                    "currentState": "TRUSTED"
                }
            ]
        }
        mock_get.return_value = mock_response

        resp = self.client.get("/hosts")
        self.assertEqual(resp.status_code, 200)
        hosts = resp.json()
        
        projected_host = next((h for h in hosts if h["mac"] == "02:00:00:11:11:11"), None)
        self.assertIsNotNone(projected_host)
        self.assertEqual(projected_host["ip"], "10.10.10.111")
        self.assertEqual(projected_host["manufacturer"], "TestVendor")
        
    @patch('requests.get')
    def test_onos_unavailable_behavior(self, mock_get):
        """
        Verify ONOS-unavailable behavior returns 502/503.
        """
        mock_get.side_effect = Exception("Connection refused")
        
        resp = self.client.get("/hosts")
        self.assertEqual(resp.status_code, 503)
        self.assertEqual(resp.json()["error"], "ONOS authoritative state unavailable")

    @patch('requests.get')
    def test_read_only_projection(self, mock_get):
        """
        T4 - Read-Only Projection Invariant
        """
        mock_response = MagicMock()
        mock_response.status_code = 200
        mock_response.json.return_value = {"hosts": []}
        mock_get.return_value = mock_response
        
        initial_queue_size = self.soc_store.policy_queue.qsize() if hasattr(self.soc_store, "policy_queue") else 0
        
        resp = self.client.get("/hosts")
        self.assertEqual(resp.status_code, 200)
        
        final_queue_size = self.soc_store.policy_queue.qsize() if hasattr(self.soc_store, "policy_queue") else 0
        
        self.assertEqual(initial_queue_size, final_queue_size, "GET /hosts must not enqueue events")

if __name__ == "__main__":
    unittest.main()
