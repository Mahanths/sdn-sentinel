#!/bin/bash
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo)"
  exit 1
fi

H1_PID=$(ps aux | grep 'mininet:h1' | grep -v grep | awk '{print $2}')
H3_PID=$(ps aux | grep 'mininet:h3' | grep -v grep | awk '{print $2}')

if [ -z "$H1_PID" ] || [ -z "$H3_PID" ]; then
    echo "Mininet hosts not found!"
    exit 1
fi

echo "============================================================"
echo "GETTING PORT NUMBERS"
echo "============================================================"
H1_PORT=$(ovs-ofctl show s1 -O OpenFlow13 | grep "s1-eth1" | grep -o '^[ 0-9]*' | tr -d ' ')
H3_PORT=$(ovs-ofctl show s1 -O OpenFlow13 | grep "s1-eth3" | grep -o '^[ 0-9]*' | tr -d ' ')
if [ -z "$H1_PORT" ]; then H1_PORT=1; fi
if [ -z "$H3_PORT" ]; then H3_PORT=3; fi

echo "============================================================"
echo "TEST 1 — VERIFY TEMPORARY FLOW PERSISTS"
echo "============================================================"
ovs-ofctl -O OpenFlow13 add-flow s1 "cookie=0xABCD1234,table=0,priority=60000,in_port=$H1_PORT,actions=output:$H3_PORT"
ovs-ofctl -O OpenFlow13 add-flow s1 "cookie=0xABCD1234,table=0,priority=60000,in_port=$H3_PORT,actions=output:$H1_PORT"

echo "Immediately after install:"
ovs-ofctl -O OpenFlow13 dump-flows s1 | grep "0xABCD1234"

echo "Waiting 5 seconds..."
sleep 5
echo "After 5 seconds:"
ovs-ofctl -O OpenFlow13 dump-flows s1 | grep "0xABCD1234"
if [ $? -ne 0 ]; then
    echo "WARNING: FLOW WAS DELETED BY ONOS RECONCILIATION!"
fi

echo "============================================================"
echo "TEST 2 & 5 — MONITOR THE FLOW LIVE & FAST CAPTURE"
echo "============================================================"
H1_IFACE=$(mnexec -a $H1_PID ip -br addr | grep UP | grep -v lo | awk '{print $1}' | cut -d@ -f1)
H3_IFACE=$(mnexec -a $H3_PID ip -br addr | grep UP | grep -v lo | awk '{print $1}' | cut -d@ -f1)

mnexec -a $H3_PID pkill -9 -f http.server
mnexec -a $H3_PID python3 -m http.server 80 --bind 10.0.0.3 >/dev/null 2>&1 &
sleep 1

# Re-install flow in case it was deleted
ovs-ofctl -O OpenFlow13 add-flow s1 "cookie=0xABCD1234,table=0,priority=60000,in_port=$H1_PORT,actions=output:$H3_PORT"
ovs-ofctl -O OpenFlow13 add-flow s1 "cookie=0xABCD1234,table=0,priority=60000,in_port=$H3_PORT,actions=output:$H1_PORT"

echo "Before NC:"
ovs-ofctl -O OpenFlow13 dump-flows s1 | grep "0xABCD1234"

timeout 3 tcpdump -eni s1-eth1 'tcp port 80' > /tmp/s1_eth1_tcp.txt 2>&1 &
timeout 3 tcpdump -eni s1-eth3 'tcp port 80' > /tmp/s1_eth3_tcp.txt 2>&1 &
mnexec -a $H3_PID timeout 3 tcpdump -eni $H3_IFACE 'tcp port 80' > /tmp/h3_tcp_test.txt 2>&1 &
sleep 0.5

echo "Sending ONE NC TCP SYN from h1..."
mnexec -a $H1_PID nc -vz -w 1 10.0.0.3 80 || true

echo "Immediately after NC:"
ovs-ofctl -O OpenFlow13 dump-flows s1 | grep "0xABCD1234"
sleep 2

echo "s1-eth1 tcpdump:"
cat /tmp/s1_eth1_tcp.txt
echo "s1-eth3 tcpdump:"
cat /tmp/s1_eth3_tcp.txt
echo "h3-eth0 tcpdump:"
cat /tmp/h3_tcp_test.txt

echo "============================================================"
echo "TEST 3 — TRACE THE EXACT REAL PACKET"
echo "============================================================"
ovs-appctl ofproto/trace s1 "in_port=$H1_PORT,tcp,dl_src=00:00:00:00:00:01,dl_dst=00:00:00:00:00:03,nw_src=10.0.0.1,nw_dst=10.0.0.3,tp_src=40000,tp_dst=80"

echo "============================================================"
echo "TEST 4 — CHECK WHETHER ONOS REMOVES THE FLOW (REST API)"
echo "============================================================"
curl -s -u onos:rocks http://localhost:8181/onos/v1/flows/of:0000000000000001 | jq '.flows[] | {id, priority, state, selector, treatment}' > /tmp/onos_flows.json
cat /tmp/onos_flows.json

echo "============================================================"
echo "TEST 6 — CHECK ALL TABLES"
echo "============================================================"
ovs-ofctl -O OpenFlow13 dump-tables s1 | grep -E 'table_id|active'
ovs-ofctl -O OpenFlow13 dump-groups s1
ovs-ofctl -O OpenFlow13 dump-meters s1

echo "============================================================"
echo "TEST 7 — CHECK PORT 3 DIRECTLY"
echo "============================================================"
ovs-ofctl -O OpenFlow13 show s1 | grep -E 's1-eth1|s1-eth3'
echo "s1-eth3 ofport:"
ovs-vsctl get interface s1-eth3 ofport
echo "s1-eth3 link_state:"
ovs-vsctl get interface s1-eth3 link_state
echo "s1-eth3 admin_state:"
ovs-vsctl get interface s1-eth3 admin_state

echo "============================================================"
echo "AFTER TESTING - TEMPORARY FLOW CLEANUP"
echo "============================================================"
ovs-ofctl del-flows s1 "cookie=0xABCD1234/-1" -O OpenFlow13
echo "Temporary flows deleted."
ovs-ofctl dump-flows s1 -O OpenFlow13 | grep "0xABCD1234"

echo "============================================================"
echo "MANAGEMENT INTERFACE SAFETY CHECK"
echo "============================================================"
ip -br addr show dev ens33
ip route
ovs-vsctl list-ports s1
