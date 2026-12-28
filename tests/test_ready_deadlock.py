import unittest
from unittest.mock import patch, MagicMock
from fastapi.testclient import TestClient

# Mock components before importing app
import sys
# sys.modules['brain.onos_client'] = MagicMock()
# sys.modules['brain.onos_telemetry'] = MagicMock()

from brain.api_server import app, model_manager

class TestReadyEndpoint(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        
    def test_ready_zero_hosts(self):
        # healthy backend, zero hosts
        model_manager.models_loaded = True
        model_manager.soc_store.state = "BOOTING" # Network state hasn't advanced to READY
        model_manager.soc_store.devices.clear()
        
        response = self.client.get("/ready")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], "READY")
        self.assertEqual(response.json()["network_state"], "BOOTING")
        
    def test_ready_dependency_failure(self):
        # Models not loaded (dependency failure)
        model_manager.models_loaded = False
        model_manager.soc_store.state = "BOOTING"
        
        response = self.client.get("/ready")
        self.assertEqual(response.status_code, 503)
        self.assertIn("System not ready", response.json()["detail"])

if __name__ == '__main__':
    unittest.main()
