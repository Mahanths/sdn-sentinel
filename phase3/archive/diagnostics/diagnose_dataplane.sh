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
echo "1. FIRST IDENTIFY OVS PORT NUMBERS"
echo "=================================================="
ovs-ofctl show s1 -O OpenFlow13

echo "=================================================="
echo "2. CHECK ONOS FLOW PROGRAMMING"
echo "=================================================="
ovs-ofctl dump-flows s1 -O OpenFlow13

echo "=================================================="
echo "3. VERIFY ARP AT BOTH HOSTS"
echo "=================================================="
echo "h1 ip neigh:"
mnexec -a $H1_PID ip neigh
echo "h1 arp -n:"
mnexec -a $H1_PID arp -n

echo "h3 ip neigh:"
mnexec -a $H3_PID ip neigh
echo "h3 arp -n:"
mnexec -a $H3_PID arp -n

echo "h1 pinging h3:"
mnexec -a $H1_PID ping -c 3 10.0.0.3 || true
echo "h3 pinging h1:"
mnexec -a $H3_PID ping -c 3 10.0.0.1 || true

echo "=================================================="
echo "4. TRACE PACKETS AT OVS"
echo "=================================================="
H1_IFACE=$(mnexec -a $H1_PID ip -br addr | grep UP | grep -v lo | awk '{print $1}')
H3_IFACE=$(mnexec -a $H3_PID ip -br addr | grep UP | grep -v lo | awk '{print $1}')
echo "h1 interface: $H1_IFACE"
echo "h3 interface: $H3_IFACE"

echo "Starting tcpdump..."
mnexec -a $H1_PID tcpdump -ni $H1_IFACE -c 5 arp or icmp > /tmp/h1_dump.txt 2>&1 &
mnexec -a $H3_PID tcpdump -ni $H3_IFACE -c 5 arp or icmp > /tmp/h3_dump.txt 2>&1 &
sleep 1

echo "Pinging..."
mnexec -a $H1_PID ping -c 3 10.0.0.3

sleep 1
pkill -9 -f "tcpdump -ni $H1_IFACE" || true
pkill -9 -f "tcpdump -ni $H3_IFACE" || true

echo "h1 tcpdump output:"
cat /tmp/h1_dump.txt
echo "h3 tcpdump output:"
cat /tmp/h3_dump.txt

echo "=================================================="
echo "5. CHECK ONOS CONNECTION"
echo "=================================================="
ovs-vsctl show

echo "=================================================="
echo "6. TEMPORARY DATAPLANE TEST ONLY"
echo "=================================================="
H1_PORT=$(ovs-ofctl show s1 -O OpenFlow13 | grep "s1-eth1" | grep -o '^[ 0-9]*' | tr -d ' ')
H3_PORT=$(ovs-ofctl show s1 -O OpenFlow13 | grep "s1-eth3" | grep -o '^[ 0-9]*' | tr -d ' ')

if [ -z "$H1_PORT" ]; then H1_PORT=1; fi
if [ -z "$H3_PORT" ]; then H3_PORT=3; fi

echo "Installing temporary diagnostic flows: h1(port $H1_PORT) <-> h3(port $H3_PORT)"
ovs-ofctl add-flow s1 "priority=50000,ip,nw_src=10.0.0.1,nw_dst=10.0.0.3,actions=output:$H3_PORT" -O OpenFlow13
ovs-ofctl add-flow s1 "priority=50000,ip,nw_src=10.0.0.3,nw_dst=10.0.0.1,actions=output:$H1_PORT" -O OpenFlow13
ovs-ofctl add-flow s1 "priority=50000,arp,actions=NORMAL" -O OpenFlow13

echo "=================================================="
echo "7. VERIFY ICMP FIRST"
echo "=================================================="
echo "h1 pinging h3:"
mnexec -a $H1_PID ping -c 3 10.0.0.3
echo "h3 pinging h1:"
mnexec -a $H3_PID ping -c 3 10.0.0.1

echo "=================================================="
echo "8. THEN VERIFY TCP"
echo "=================================================="
mnexec -a $H3_PID pkill -9 -f http.server
mnexec -a $H3_PID python3 -m http.server 80 --bind 10.0.0.3 >/dev/null 2>&1 &
sleep 2
mnexec -a $H3_PID ss -lntp | grep ':80'
mnexec -a $H1_PID nc -vz -w 3 10.0.0.3 80 || mnexec -a $H1_PID python3 -c "import socket; s=socket.create_connection(('10.0.0.3',80),3); print('TCP CONNECTED'); s.close()"

echo "=================================================="
echo "9. THEN VERIFY HTTP"
echo "=================================================="
mnexec -a $H1_PID curl -v --connect-timeout 3 --max-time 5 http://10.0.0.3/

echo "=================================================="
echo "10. THEN VERIFY THE EXACT PYTHON CLIENT"
echo "=================================================="
cat << 'EOF' > /tmp/test_single_req.py
import urllib.request
import urllib.error

try:
    req = urllib.request.Request("http://10.0.0.3/", headers={'User-Agent': 'Mozilla/5.0'})
    with urllib.request.urlopen(req, timeout=3) as response:
        print(f"requests_completed=1")
except Exception as e:
    print(f"requests_failed=1 (Error: {e})")
EOF
mnexec -a $H1_PID python3 /tmp/test_single_req.py

echo "=================================================="
echo "12. MANAGEMENT INTERFACE HARD INVARIANT"
echo "=================================================="
ip -br addr show dev ens33
ip route
ovs-vsctl list-ports s1

echo "=================================================="
echo "CLEANUP TEMPORARY FLOWS"
echo "=================================================="
# We leave them for Step 11 (calibration validation) as instructed, but document they are temporary.
# (If the user wants them removed immediately, they can run ovs-ofctl del-flows).
echo "Temporary forwarding flows remain active strictly for Step 11 calibration validation."
