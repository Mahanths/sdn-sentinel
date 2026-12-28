import sys
from brain.api_server import SOCStore
import time

# Create an instance with no devices/switches
store = SOCStore()
store.state = "SYNCING"  # Valid state for checking readiness
store.sdn_ready_candidate_counter = 0

store.compute_sdn_ready()

print(f"Topology 1 (Empty): state={store.state}, is_healthy expected False")
assert store.state != "READY", "System transitioned to READY with empty topology!"

# Add some fake devices to satisfy health check
store.devices["d1"] = {"entity_type": "switch"}
store.devices["d2"] = {"entity_type": "endpoint"}
store.devices["d3"] = {"entity_type": "endpoint"}
# We also need ONOS connected, but let's mock it
from unittest.mock import patch

with patch("brain.api_server.onos_client") as mock_onos, patch("subprocess.run") as mock_sub:
    mock_onos.test_connection.return_value = True
    # mock subprocess for ovs_flow_dump_success
    import subprocess
    res = subprocess.CompletedProcess(args=[], returncode=0, stdout="", stderr="")
    mock_sub.return_value = res
    store.compute_sdn_ready()

print(f"Topology 2 (Healthy): state={store.state}, is_healthy expected True")
assert store.state == "READY", "System failed to transition to READY with healthy topology!"

print("F-015 Readiness test passed.")
