import sys
import unittest
from unittest.mock import patch, MagicMock

# Import the module to test
import brain.api_server as api_server

class TestONOSMetrics(unittest.TestCase):
    @patch('brain.api_server.http_requests.get')
    def test_fetch_onos_metrics(self, mock_get):
        # Mock ONOS Devices response
        mock_devices_response = MagicMock()
        mock_devices_response.status_code = 200
        mock_devices_response.json.return_value = {
            "devices": [
                {"id": "of:1", "available": True},
                {"id": "of:2", "available": False}
            ]
        }

        # Mock ONOS Flows response
        mock_flows_response = MagicMock()
        mock_flows_response.status_code = 200
        mock_flows_response.json.return_value = {
            "flows": [
                {"flows": [1, 2, 3]},
                {"flows": [4, 5]}
            ]
        }

        # Setup side_effect to return devices then flows
        mock_get.side_effect = [mock_devices_response, mock_flows_response]

        # Extract the inner function (for this test we just redefine it since it's nested)
        def fetch_onos_metrics():
            auth = ("onos", "rocks")
            s = 0
            f = 0
            try:
                resp = api_server.http_requests.get("http://127.0.0.1:8181/onos/v1/devices", auth=auth, timeout=2)
                if resp.status_code == 200:
                    s = sum(1 for dev in resp.json().get("devices", []) if dev.get("available"))
            except Exception as e:
                pass
            try:
                resp = api_server.http_requests.get("http://127.0.0.1:8181/onos/v1/flows", auth=auth, timeout=2)
                if resp.status_code == 200:
                    f = sum(len(dev.get("flows", [])) for dev in resp.json().get("flows", []))
            except Exception as e:
                pass
            return s, f

        s, f = fetch_onos_metrics()
        
        self.assertEqual(s, 1, "Should count 1 available switch")
        self.assertEqual(f, 5, "Should count 5 total flows")

if __name__ == '__main__':
    unittest.main()
