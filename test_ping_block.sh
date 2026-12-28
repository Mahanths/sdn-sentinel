#!/bin/bash
echo "Starting ping from h1 to h2..."
sudo mnexec -a $(ps ax | grep 'mininet:h1$' | grep -v grep | awk '{print $1}') ping -c 10 10.0.0.2 > ping_output.txt &
PING_PID=$!
sleep 2

echo "Triggering Block..."
curl -s -X POST -H "Content-Type: application/json" -d '{"ip": "10.0.0.1", "mac": "00:00:00:00:00:01", "action": "block"}' http://localhost:5000/api/action > block_response.json &

sleep 3
echo "OVS Flows:"
sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | grep "00:00:00:00:00:01" > ovs_flows.txt

echo "ONOS Flows:"
curl -s -u onos:rocks http://localhost:8181/onos/v1/flows/of:0000000000000001 > onos_flows.json

wait $PING_PID
echo "Ping output:"
cat ping_output.txt
