#!/bin/bash
MAC="EA:56:04:C1:31:3B"
IP="10.10.10.103"

test_action() {
  ACTION=$1
  echo "========== ACTION: $ACTION =========="
  RES=$(curl -s -X POST http://127.0.0.1:5000/api/action -H "Content-Type: application/json" -d "{\"mac\":\"$MAC\", \"ip\":\"$IP\", \"action\":\"$ACTION\"}")
  echo "HTTP Result: $RES"
  sleep 3

  echo "ONOS API Flows:"
  curl -s -u onos:rocks http://127.0.0.1:8181/onos/v1/flows | jq '.flows[] | select(.selector.criteria[]? | .mac == "EA:56:04:C1:31:3B" or .mac == "ea:56:04:c1:31:3b") | {id, priority, treatment}'
  
  echo "OVS Flows:"
  sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | grep -i "ea:56:04:c1:31:3b"
  echo "-----------------------------------"
}

test_action "block"
test_action "restore"
test_action "isolate"
test_action "restore"
test_action "throttle"
