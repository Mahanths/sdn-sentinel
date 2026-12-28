#!/bin/bash
# run_topology_verifications.sh
# Master runner for Phase 4 Topology Root Cause Verification Suite.
# Run this BEFORE attempting any production patch.
echo "================================================================================"
echo "  SDN SENTINEL — Phase 4 Topology Root Cause Verification Suite"
echo "================================================================================"

echo -e "\n\n[1/6] OPENFLOW LISTENER CHECK"
echo "  Is ONOS actually listening on TCP 6653?"
python3 verification/topology/verify_openflow_listener.py

echo -e "\n\n[2/6] OPENFLOW HANDSHAKE TEST"
echo "  Can we establish a TCP session and exchange HELLO with ONOS?"
python3 verification/topology/verify_openflow_handshake.py

echo -e "\n\n[3/6] OVS CONTROLLER STATE"
echo "  What does OVS say about the controller connection?"
python3 verification/topology/verify_ovs_controller_state.py

echo -e "\n\n[4/6] DEVICE DISCOVERY STATUS"
echo "  Does ONOS know about of:0000000000000001?"
python3 verification/topology/verify_device_discovery.py

echo -e "\n\n[5/6] BOOTSTRAP PREDICATE CHECK"
echo "  What exactly returns False in ensure_connected()?"
python3 verification/topology/verify_bootstrap_assumption.py

echo -e "\n\n[6/6] LOG CORRELATION"
echo "  What do OVS and ONOS logs say about the failure?"
python3 verification/topology/verify_connection_failure_reason.py

echo -e "\n\n================================================================================"
echo "  Topology verification complete. Paste full output for root cause diagnosis."
echo "================================================================================"
