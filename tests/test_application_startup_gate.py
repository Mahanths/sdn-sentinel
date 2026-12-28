import unittest
from unittest.mock import patch, MagicMock
from brain.bootstrap.application import ApplicationManager
from brain.bootstrap.retry import FatalError

class TestApplicationManagerStartupGate(unittest.TestCase):

    def setUp(self):
        self.mgr = ApplicationManager()
        # Mock run_cmd to prevent actual processes from launching/killing during tests
        self.patcher_run_cmd = patch("brain.bootstrap.application.run_cmd", return_value=("", "", 0))
        self.patcher_run_cmd.start()
        # Mock os.makedirs and time.sleep to avoid actual delays and filesystem changes
        self.patcher_os = patch("brain.bootstrap.application.os.makedirs")
        self.patcher_os.start()
        self.patcher_sleep = patch("brain.bootstrap.application.time.sleep")
        self.patcher_sleep.start()

    def tearDown(self):
        self.patcher_run_cmd.stop()
        self.patcher_os.stop()
        self.patcher_sleep.stop()

    @patch("brain.bootstrap.application.requests.get")
    def test_startup_gate_http_200_syncing(self, mock_get):
        """HTTP 200 + SYNCING should continue waiting (return False eventually for our test setup if it never transitions)."""
        # Return HTTP 200 but network_state="SYNCING" every time
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"network_state": "SYNCING"}
        mock_get.return_value = mock_resp
        
        # ensure_backend_api will loop and retry, eventually raising RuntimeError
        with self.assertRaises(RuntimeError):
            self.mgr.ensure_backend_api()
        # Should have called requests.get 1 (initial) + 30 (loop) = 31 times per check loop,
        # but the retry policy retries the ENTIRE check() block 20 times.
        # Wait, if it retries 20 times, it will call it 20 * 31 times!
        # Actually, let's just assert it raises RuntimeError and was called >= 31 times.
        self.assertGreaterEqual(mock_get.call_count, 31)

    @patch("brain.bootstrap.application.requests.get")
    def test_startup_gate_http_200_ready(self, mock_get):
        """HTTP 200 + READY should succeed immediately."""
        # Return HTTP 200 and network_state="READY"
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        mock_resp.json.return_value = {"network_state": "READY"}
        mock_get.return_value = mock_resp
        
        # Because the initial pre-check succeeds, it should return True immediately
        result = self.mgr.ensure_backend_api()
        self.assertTrue(result)
        # Called exactly once in the pre-check
        self.assertEqual(mock_get.call_count, 1)

    @patch("brain.bootstrap.application.requests.get")
    def test_startup_gate_http_503(self, mock_get):
        """HTTP 503 should continue retrying."""
        mock_resp = MagicMock()
        mock_resp.status_code = 503
        mock_get.return_value = mock_resp
        
        with self.assertRaises(RuntimeError):
            self.mgr.ensure_backend_api()
        self.assertGreaterEqual(mock_get.call_count, 31)

    @patch("brain.bootstrap.application.requests.get")
    def test_startup_gate_invalid_json(self, mock_get):
        """Invalid/non-JSON response should safely catch the exception and continue retrying."""
        mock_resp = MagicMock()
        mock_resp.status_code = 200
        # Raise ValueError to simulate json decode error
        mock_resp.json.side_effect = ValueError("Invalid JSON")
        mock_get.return_value = mock_resp
        
        with self.assertRaises(RuntimeError):
            self.mgr.ensure_backend_api()
        self.assertGreaterEqual(mock_get.call_count, 31)

    @patch("brain.bootstrap.application.requests.get")
    def test_startup_gate_transition(self, mock_get):
        """Should transition from SYNCING to READY and succeed within retry budget."""
        syncing_resp = MagicMock()
        syncing_resp.status_code = 200
        syncing_resp.json.return_value = {"network_state": "SYNCING"}
        
        ready_resp = MagicMock()
        ready_resp.status_code = 200
        ready_resp.json.return_value = {"network_state": "READY"}
        
        # Initial check (1), loop checks (5) = 6 total calls
        # 1 initial SYNCING, 4 loop SYNCING, 1 loop READY
        mock_get.side_effect = [syncing_resp] * 5 + [ready_resp]
        
        result = self.mgr.ensure_backend_api()
        self.assertTrue(result)
        self.assertEqual(mock_get.call_count, 6)

if __name__ == "__main__":
    unittest.main()
