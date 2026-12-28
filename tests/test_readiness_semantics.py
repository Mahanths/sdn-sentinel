import unittest
from unittest.mock import patch, MagicMock
import time

# We must import SOCStore after mocking if there are top-level side effects,
# but api_server is generally safe to import.
import brain.api_server as api_server
from brain.api_server import SOCStore

class TestReadinessSemantics(unittest.TestCase):
    def setUp(self):
        self.store = SOCStore(journal_path="test_journal.json")
        # Reset to SYNCING for most tests
        self.store.state = "SYNCING"
        self.store.sdn_ready_candidate_counter = 0
        self.store.sdn_unhealthy_counter = 0

    def setup_mocks(self, mock_subprocess, mock_onos_client, mock_onos_collector, 
                    onos=True, ovs=True, switches=1, hosts=0, tel_age=100):
        
        if onos:
            mock_client = MagicMock()
            mock_client.test_connection.return_value = True
            api_server.onos_client = mock_client
        else:
            mock_client = MagicMock()
            mock_client.test_connection.return_value = False
            api_server.onos_client = mock_client
            
        if switches >= 0:
            mock_coll = MagicMock()
            mock_coll.onos_switches = {f"sw{i}": {} for i in range(switches)}
            api_server.onos_collector = mock_coll
        else:
            api_server.onos_collector = None
            
        # Mock OVS
        mock_proc = MagicMock()
        mock_proc.returncode = 0 if ovs else 1
        mock_proc.stderr = ""
        mock_subprocess.return_value = mock_proc
        
        # Setup hosts
        self.store.devices = {f"h{i}": {"entity_type": "endpoint"} for i in range(hosts)}
        
        # Setup telemetry age
        self.store.last_telemetry_time = time.time() - tel_age

    @patch('brain.api_server.subprocess.run')
    def test_1_control_plane_ready_without_hosts(self, mock_run):
        # Test 1 & 2: Control plane ready without hosts
        self.setup_mocks(mock_run, None, None, onos=True, ovs=True, switches=1, hosts=0)
        
        self.store.compute_sdn_ready()
        
        # Should increment candidate counter
        self.assertEqual(self.store.sdn_ready_candidate_counter, 1)
        # Required cycles is 1 from SYNCING
        self.assertEqual(self.store.state, "READY")

    @patch('brain.api_server.subprocess.run')
    def test_3_telemetry_age_not_prerequisite(self, mock_run):
        # Test 3: Telemetry age >= 60 does not prevent control-plane readiness
        self.setup_mocks(mock_run, None, None, onos=True, ovs=True, switches=1, tel_age=120)
        
        self.store.compute_sdn_ready()
        self.assertEqual(self.store.state, "READY")

    @patch('brain.api_server.subprocess.run')
    def test_4_no_switch_means_not_ready(self, mock_run):
        # Test 4: No switch -> not ready
        self.setup_mocks(mock_run, None, None, onos=True, ovs=True, switches=0)
        
        self.store.compute_sdn_ready()
        
        # Should increment unhealthy counter, not candidate
        self.assertEqual(self.store.sdn_ready_candidate_counter, 0)
        self.assertEqual(self.store.sdn_unhealthy_counter, 1)
        self.assertEqual(self.store.state, "DISCONNECTED")

    @patch('brain.api_server.subprocess.run')
    def test_5_onos_failure(self, mock_run):
        # Test 5: ONOS=False -> not ready
        self.setup_mocks(mock_run, None, None, onos=False, ovs=True, switches=1)
        
        self.store.compute_sdn_ready()
        self.assertEqual(self.store.sdn_unhealthy_counter, 1)
        self.assertEqual(self.store.state, "DISCONNECTED")

    @patch('brain.api_server.subprocess.run')
    def test_6_ovs_failure(self, mock_run):
        # Test 6: OVS=False -> not ready
        self.setup_mocks(mock_run, None, None, onos=True, ovs=False, switches=1)
        
        self.store.compute_sdn_ready()
        self.assertEqual(self.store.sdn_unhealthy_counter, 1)
        self.assertEqual(self.store.state, "DISCONNECTED")

    @patch('brain.api_server.subprocess.run')
    def test_7_recovery(self, mock_run):
        # Test 7: SYNCING -> DISCONNECTED -> SYNCING/READY
        # 1. Be in SYNCING, fail to go to DISCONNECTED
        self.setup_mocks(mock_run, None, None, onos=False, ovs=False, switches=0)
        self.store.compute_sdn_ready()
        self.assertEqual(self.store.state, "DISCONNECTED")
        
        # 2. Control plane recovers
        self.setup_mocks(mock_run, None, None, onos=True, ovs=True, switches=1)
        
        # Poll 1 (State: DISCONNECTED, Counter: 0->1, Req: 2) -> No transition
        self.store.compute_sdn_ready()
        self.assertEqual(self.store.state, "DISCONNECTED")
        
        # Poll 2 (State: DISCONNECTED, Counter: 1->2, Req: 2) -> DISCOVERING
        self.store.compute_sdn_ready()
        self.assertEqual(self.store.state, "DISCOVERING")
        
        # Poll 3 (State: DISCOVERING, Counter: 2->3, Req: 2) -> SYNCING
        self.store.compute_sdn_ready()
        self.assertEqual(self.store.state, "SYNCING")
        
        # Poll 4 (State: SYNCING, Counter: 3->4, Req: 1) -> READY
        self.store.compute_sdn_ready()
        self.assertEqual(self.store.state, "READY")
        

if __name__ == '__main__':
    unittest.main()
