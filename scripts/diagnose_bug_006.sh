#!/bin/bash
# SDN Sentinel — BUG-006 7-Gate Diagnostic Script
# Analyzes OVS Bridge s1 <-> ONOS Controller connection failures

echo "=== BUG-006 7-Gate Diagnostic Trace ==="

echo -e "\n--- Gate 1: Controller Target Configuration ---"
sudo ovs-vsctl get-controller s1 || echo "[FAIL] Unable to get controller for s1"

echo -e "\n--- Gate 2: Connection Status ---"
sudo ovs-vsctl show | grep -A2 -i "Controller" || echo "[FAIL] No Controller section found in ovs-vsctl show"

echo -e "\n--- Gate 3: ONOS OpenFlow Service Health ---"
docker logs onos --tail 30 2>&1 | grep -i openflow | tail -n 10 || echo "[INFO] No recent OpenFlow log entries in ONOS container"

echo -e "\n--- Gate 4: Controller Port Reachability (Port 6653) ---"
sudo netstat -tlnp 2>/dev/null | grep 6653 || ss -lnt 2>/dev/null | grep 6653 || echo "[FAIL] Nothing listening on TCP port 6653"

echo -e "\n--- Gate 5: Bridge Fail-Mode Configuration ---"
sudo ovs-vsctl get-fail-mode s1 || echo "[INFO] No fail-mode set"

echo -e "\n--- Gate 6: OpenFlow Protocol Version ---"
sudo ovs-vsctl get bridge s1 protocols || echo "[FAIL] Unable to get bridge protocols"

echo -e "\n--- Gate 7: ONOS Datapath Registration ---"
curl -s -u onos:rocks http://localhost:8181/onos/v1/devices | python3 -m json.tool || echo "[FAIL] Unable to query ONOS devices REST API"

echo -e "\n=== End of Diagnostic Trace ==="
