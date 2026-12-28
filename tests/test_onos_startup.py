import unittest
from unittest.mock import patch, MagicMock
import threading
from brain.onos_telemetry import ONOSTelemetryCollector

class TestONOSStartup(unittest.TestCase):
    
    def test_immediate_discovery_poll(self):
        # Create collector
        collector = ONOSTelemetryCollector()
        
        # Mock the session to intercept the GET request and signal the test
        poll_event = threading.Event()
        mock_get = MagicMock()
        
        def side_effect_get(*args, **kwargs):
            if "devices" in args[0]:
                poll_event.set()
                # Return a mock response so it doesn't crash
                mock_resp = MagicMock()
                mock_resp.status_code = 200
                mock_resp.json.return_value = {"devices": [{"id": "of:0000000000000001", "available": True}]}
                return mock_resp
            return MagicMock()
            
        mock_get.side_effect = side_effect_get
        collector.session.get = mock_get
        
        # Mock shutdown_event to capture wait calls
        original_wait = collector.shutdown_event.wait
        wait_calls = []
        def mocked_wait(timeout=None):
            wait_calls.append(timeout)
            return original_wait(timeout)
        collector.shutdown_event.wait = mocked_wait
        
        # Start the collector thread
        collector.start()
        
        try:
            # Wait for the device poll to occur. 
            # If the 10s artificial delay were present, this would time out.
            # With the fix, this should be nearly instantaneous.
            poll_occurred = poll_event.wait(timeout=2.0)
            
            # Assertions
            self.assertTrue(poll_occurred, "First discovery poll did not occur within 2 seconds. Startup is delayed.")
            
            # Ensure the 10-second wait was never called
            self.assertNotIn(10, wait_calls, "The artificial 10-second startup delay was called!")
            
            # Verify that devices were populated successfully
            self.assertIn("of:0000000000000001", collector.onos_switches)
            
        finally:
            # Clean up
            collector.stop()

if __name__ == "__main__":
    unittest.main()
