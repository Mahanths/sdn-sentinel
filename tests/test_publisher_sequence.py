import sys
import os
import queue
import time
import json
import unittest
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from brain.telemetry_agent import PublisherThread, TelemetryConfig, TelemetryMetrics

class TestPublisherSequence(unittest.TestCase):
    @patch('brain.telemetry_agent.requests.post')
    def test_publisher_sequence_monotonicity_and_retry(self, mock_post):
        mock_response_fail = MagicMock()
        mock_response_fail.status_code = 500
        mock_response_succ = MagicMock()
        mock_response_succ.status_code = 200
        
        mock_post.side_effect = [mock_response_fail, mock_response_succ, mock_response_succ]
        
        config = MagicMock()
        config.onos_url = "http://localhost:8181"
        config.onos_user = "onos"
        config.onos_password = "rocks"
        config.shadow_mode = False
        config.csv_out = None
        config.failed_log_path = "/tmp/failed.jsonl"
        metrics = TelemetryMetrics()
        q = queue.Queue()
        
        pub = PublisherThread(config, metrics, q)
        pub.running = False
        
        q.put({
            'flow_id': 'f1', 'if_score': 0.1, 'decision': 'BENIGN', 'prob': 0.1,
            'meta': {'src_ip': '1.1.1.1', 'dst_ip': '2.2.2.2', 'src_port': 1, 'dst_port': 2, 'initiator_ip': '1.1.1.1', 'initiator_port': 1},
            'initiator_mac': 'aa:bb'
        })
        q.put({
            'flow_id': 'f2', 'if_score': 0.9, 'decision': 'ATTACK', 'prob': 0.9,
            'meta': {'src_ip': '3.3.3.3', 'dst_ip': '4.4.4.4', 'src_port': 3, 'dst_port': 4, 'initiator_ip': '3.3.3.3', 'initiator_port': 3},
            'initiator_mac': 'cc:dd'
        })
        
        pub.run()
        
        self.assertEqual(mock_post.call_count, 3)
        
        call_args = mock_post.call_args_list
        payload1_attempt1 = call_args[0][1]['json']
        payload1_attempt2 = call_args[1][1]['json']
        payload2 = call_args[2][1]['json']
        
        self.assertEqual(payload1_attempt1['sequenceNumber'], 1)
        self.assertEqual(payload1_attempt2['sequenceNumber'], 1)
        self.assertEqual(payload2['sequenceNumber'], 2)
        
        print("\nTest passed: Sequence numbers behaved exactly as required (monotonic increment per prediction, stable across retries).")

if __name__ == '__main__':
    unittest.main()
