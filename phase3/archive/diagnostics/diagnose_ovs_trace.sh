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

echo "=================================================="
echo "GETTING PORT NUMBERS"
echo "=================================================="
H1_PORT=$(ovs-ofctl show s1 -O OpenFlow13 | grep "s1-eth1" | grep -o '^[ 0-9]*' | tr -d ' ')
H3_PORT=$(ovs-ofctl show s1 -O OpenFlow13 | grep "s1-eth3" | grep -o '^[ 0-9]*' | tr -d ' ')
if [ -z "$H1_PORT" ]; then H1_PORT=1; fi
if [ -z "$H3_PORT" ]; then H3_PORT=3; fi

echo "=================================================="
echo "4. USE ovs-appctl TRACE (BASELINE)"
echo "=================================================="
echo "Tracing SYN from h1 to h3 WITHOUT temporary flows:"
ovs-appctl ofproto/trace s1 "in_port=$H1_PORT,tcp,dl_src=00:00:00:00:00:01,dl_dst=00:00:00:00:00:03,nw_src=10.0.0.1,nw_dst=10.0.0.3,tp_src=33900,tp_dst=80"

echo "Tracing SYN/ACK from h3 to h1 WITHOUT temporary flows:"
ovs-appctl ofproto/trace s1 "in_port=$H3_PORT,tcp,dl_src=00:00:00:00:00:03,dl_dst=00:00:00:00:00:01,nw_src=10.0.0.3,nw_dst=10.0.0.1,tp_src=80,tp_dst=33900"

echo "=================================================="
echo "1. INSTALL ONLY TEMPORARY TCP DIAGNOSTIC FLOWS"
echo "=================================================="
ovs-ofctl add-flow s1 "cookie=0x9999,priority=55000,in_port=$H1_PORT,actions=output:$H3_PORT" -O OpenFlow13
ovs-ofctl add-flow s1 "cookie=0x9999,priority=55000,in_port=$H3_PORT,actions=output:$H1_PORT" -O OpenFlow13

echo "=================================================="
echo "4. USE ovs-appctl TRACE (WITH TEMPORARY FLOWS)"
echo "=================================================="
echo "Tracing SYN from h1 to h3 WITH temporary flows:"
ovs-appctl ofproto/trace s1 "in_port=$H1_PORT,tcp,dl_src=00:00:00:00:00:01,dl_dst=00:00:00:00:00:03,nw_src=10.0.0.1,nw_dst=10.0.0.3,tp_src=33900,tp_dst=80"

echo "=================================================="
echo "3. CHECK OVS COUNTERS BEFORE TCP TEST"
echo "=================================================="
ovs-ofctl dump-flows s1 -O OpenFlow13 | grep "cookie=0x9999"

echo "=================================================="
echo "2. VERIFY TCP WITH THE TEMPORARY FLOWS"
echo "=================================================="
H1_IFACE=$(mnexec -a $H1_PID ip -br addr | grep UP | grep -v lo | awk '{print $1}' | cut -d@ -f1)
H3_IFACE=$(mnexec -a $H3_PID ip -br addr | grep UP | grep -v lo | awk '{print $1}' | cut -d@ -f1)

mnexec -a $H3_PID pkill -9 -f http.server
mnexec -a $H3_PID python3 -m http.server 80 --bind 10.0.0.3 >/dev/null 2>&1 &
sleep 2

mnexec -a $H1_PID timeout 5 tcpdump -ni $H1_IFACE 'tcp port 80' > /tmp/h1_tcp_test.txt 2>&1 &
mnexec -a $H3_PID timeout 5 tcpdump -ni $H3_IFACE 'tcp port 80' > /tmp/h3_tcp_test.txt 2>&1 &
sleep 1

echo "Sending NC from h1..."
mnexec -a $H1_PID nc -vz -w 3 10.0.0.3 80
sleep 2

echo "h1 tcpdump:"
cat /tmp/h1_tcp_test.txt
echo "h3 tcpdump:"
cat /tmp/h3_tcp_test.txt

echo "=================================================="
echo "3. CHECK OVS COUNTERS AFTER TCP TEST"
echo "=================================================="
ovs-ofctl dump-flows s1 -O OpenFlow13 | grep "cookie=0x9999"

echo "=================================================="
echo "6. CHECK THE TEMPORARY FLOW EXPERIMENT AGAIN (ICMP)"
echo "=================================================="
mnexec -a $H1_PID ping -c 3 10.0.0.3

echo "=================================================="
echo "7. CHECK FOR MAC LEARNING / VLAN / MATCH CONDITIONS"
echo "=================================================="
echo "FDB show:"
ovs-appctl fdb/show s1
echo "VSCTL list bridge s1:"
ovs-vsctl list bridge s1 | grep -E 'name|fail_mode|datapath_type'

echo "=================================================="
echo "5. CHECK ONOS FORWARDING STATE"
echo "=================================================="
curl -s -u onos:rocks http://localhost:8181/onos/v1/flows/of:0000000000000001 | jq '.flows[] | {id, priority, state, selector, treatment}' > /tmp/onos_flows.json
cat /tmp/onos_flows.json

echo "=================================================="
echo "8. TEMPORARY FLOW CLEANUP"
echo "=================================================="
ovs-ofctl del-flows s1 "cookie=0x9999/-1" -O OpenFlow13
echo "Temporary flows deleted."

echo "=================================================="
echo "9. MANAGEMENT INTERFACE INVARIANT"
echo "=================================================="
ip -br addr show dev ens33
ip route
ovs-vsctl list-ports s1
