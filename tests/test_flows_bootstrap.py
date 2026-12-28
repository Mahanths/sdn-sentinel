import unittest
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient
import collections

import brain.api_server as api_server


class MockTelemetry:
    def __init__(self):
        self.prediction_events = collections.deque(maxlen=1000)
        self.has_bootstrapped_dpi = False

    def increment(self, *args, **kwargs):
        pass


client = TestClient(api_server.app)


class TestFlowsBootstrap(unittest.TestCase):
    def setUp(self):
        self._mock_telemetry = MockTelemetry()
        patcher = patch.object(api_server, "RUNTIME_TELEMETRY", self._mock_telemetry)
        patcher.start()
        self.addCleanup(patcher.stop)

    @patch('requests.get')
    def test_valid_onos_history_parsing(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {
            "history": [
                {
                    "prediction": {
                        "predictionId": "pred-1",
                        "flowId": "10.0.0.1:1000-10.0.0.2:443-6",
                        "sourceIp": "10.0.0.1",
                        "destIp": "10.0.0.2",
                        "destPort": 443,
                        "protocol": 6,
                        "prediction": "ATTACK",
                        "confidence": 0.99,
                        "anomalyScore": 1.2
                    }
                }
            ]
        }
        mock_get.return_value = mock_resp

        response = client.get("/flows")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertIn("flows", data)
        self.assertEqual(len(data["flows"]), 1)
        
        flow = data["flows"][0]
        self.assertEqual(flow["prediction_id"], "pred-1")
        self.assertEqual(flow["prediction"], "ATTACK")
        self.assertEqual(flow["source_ip"], "10.0.0.1")
        self.assertEqual(flow["destination_ip"], "10.0.0.2")

    @patch('requests.get')
    def test_empty_onos_history(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"history": []}
        mock_get.return_value = mock_resp

        response = client.get("/flows")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertEqual(len(data["flows"]), 0)

    @patch('requests.get')
    def test_malformed_onos_history(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"something_else": True} # Missing "history"
        mock_get.return_value = mock_resp

        response = client.get("/flows")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertEqual(len(data["flows"]), 0)

    @patch('requests.get')
    def test_onos_http_failure(self, mock_get):
        mock_resp = MagicMock()
        mock_resp.status_code = 500
        mock_get.return_value = mock_resp

        response = client.get("/flows")
        self.assertEqual(response.status_code, 200)
        
        data = response.json()
        self.assertEqual(len(data["flows"]), 0)

if __name__ == "__main__":
    unittest.main()
