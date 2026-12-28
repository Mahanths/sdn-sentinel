#!/bin/bash
MAC="ea:56:04:c1:31:3b"

echo "Triggering Rate Limit on $MAC..."
curl -s -X POST -H "Content-Type: application/json" -d '{"mac": "'"$MAC"'", "action": "rate_limit"}' http://localhost:5000/actions > rate_limit_response.json

sleep 2

echo "ONOS Flows:"
curl -s -u onos:rocks http://localhost:8181/onos/v1/flows/of:0000000000000001 | jq '.flows[] | select(.selector.criteria[]? | .mac? | ascii_downcase == "'"$MAC"'")' > onos_flows_rate_limit.json

echo "OVS Flows:"
sudo ovs-ofctl -O OpenFlow13 dump-flows s1 | grep -i "$MAC" > ovs_flows_rate_limit.txt

echo "OVS Meters:"
sudo ovs-ofctl -O OpenFlow13 dump-meters s1 > ovs_meters_rate_limit.txt
sudo ovs-ofctl -O OpenFlow13 meter-stats s1 > ovs_meter_stats_rate_limit.txt
