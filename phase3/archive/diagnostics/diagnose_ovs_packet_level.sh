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
echo "1. INSTALL ONLY TEMPORARY TCP DIAGNOSTIC FLOWS"
echo "=================================================="
ovs-ofctl add-flow s1 "cookie=0x9999,priority=55000,in_port=$H1_PORT,actions=output:$H3_PORT" -O OpenFlow13
ovs-ofctl add-flow s1 "cookie=0x9999,priority=55000,in_port=$H3_PORT,actions=output:$H1_PORT" -O OpenFlow13

echo "=================================================="
echo "3. CHECK OVS COUNTERS BEFORE TCP TEST"
echo "=================================================="
ovs-ofctl dump-flows s1 -O OpenFlow13 | grep "cookie=0x9999"

echo "=================================================="
echo "2 & 4. VERIFY TCP WITH THE TEMPORARY FLOWS + TCPDUMP ON OVS"
echo "=================================================="
H1_IFACE=$(mnexec -a $H1_PID ip -br addr | grep UP | grep -v lo | awk '{print $1}' | cut -d@ -f1)
H3_IFACE=$(mnexec -a $H3_PID ip -br addr | grep UP | grep -v lo | awk '{print $1}' | cut -d@ -f1)

mnexec -a $H3_PID pkill -9 -f http.server
mnexec -a $H3_PID python3 -m http.server 80 --bind 10.0.0.3 >/dev/null 2>&1 &
sleep 2

# We need to trace on OVS physical ports AND h1 for the exact ethernet frame (-e)
timeout 5 tcpdump -eni s1-eth1 'tcp port 80' > /tmp/s1_eth1_tcp.txt 2>&1 &
timeout 5 tcpdump -eni s1-eth3 'tcp port 80' > /tmp/s1_eth3_tcp.txt 2>&1 &
mnexec -a $H1_PID timeout 5 tcpdump -eni $H1_IFACE 'tcp port 80' > /tmp/h1_tcp_test.txt 2>&1 &
mnexec -a $H3_PID timeout 5 tcpdump -eni $H3_IFACE 'tcp port 80' > /tmp/h3_tcp_test.txt 2>&1 &
sleep 1

echo "Sending ONE NC TCP SYN from h1..."
mnexec -a $H1_PID nc -vz -w 3 10.0.0.3 80
sleep 2

echo "h1-eth0 (inside namespace) tcpdump:"
cat /tmp/h1_tcp_test.txt
echo "s1-eth1 (OVS ingress) tcpdump:"
cat /tmp/s1_eth1_tcp.txt
echo "s1-eth3 (OVS egress) tcpdump:"
cat /tmp/s1_eth3_tcp.txt
echo "h3-eth0 (inside namespace) tcpdump:"
cat /tmp/h3_tcp_test.txt

echo "=================================================="
echo "3. CHECK OVS COUNTERS AFTER TCP TEST"
echo "=================================================="
ovs-ofctl dump-flows s1 -O OpenFlow13 | grep "cookie=0x9999"

echo "=================================================="
echo "5. CHECK OVS PORT LINK STATE"
echo "=================================================="
ovs-ofctl show s1 -O OpenFlow13 | grep -E 's1-eth1|s1-eth3'
echo "s1-eth1 link_state:"
ovs-vsctl get interface s1-eth1 link_state
echo "s1-eth3 link_state:"
ovs-vsctl get interface s1-eth3 link_state

echo "=================================================="
echo "6. CHECK NAMESPACE VETH PAIRS"
echo "=================================================="
ip link | grep -E 's1-eth1|s1-eth3'
ovs-vsctl --columns=name,ofport,external_ids list interface | grep -E 's1-eth'

echo "=================================================="
echo "7. CHECK MAC ADDRESSES"
echo "=================================================="
echo "s1-eth1 mac_in_use:"
ovs-vsctl get interface s1-eth1 mac_in_use
echo "s1-eth3 mac_in_use:"
ovs-vsctl get interface s1-eth3 mac_in_use

echo "h1 MAC in namespace:"
mnexec -a $H1_PID cat /sys/class/net/$H1_IFACE/address
echo "h3 MAC in namespace:"
mnexec -a $H3_PID cat /sys/class/net/$H3_IFACE/address

echo "=================================================="
echo "8. TEMPORARY FLOW CLEANUP"
echo "=================================================="
ovs-ofctl del-flows s1 "cookie=0x9999/-1" -O OpenFlow13
echo "Temporary flows deleted."
ovs-ofctl dump-flows s1 -O OpenFlow13

echo "=================================================="
echo "9. MANAGEMENT INTERFACE INVARIANT"
echo "=================================================="
ip -br addr show dev ens33
ip route
ovs-vsctl list-ports s1
