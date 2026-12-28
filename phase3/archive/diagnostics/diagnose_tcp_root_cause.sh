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
echo "1. VERIFY H3 TCP LISTENER"
echo "=================================================="
mnexec -a $H3_PID ss -lntp | grep ':80'
mnexec -a $H3_PID python3 --version

echo "=================================================="
echo "2 & 3. TCP SYN CAPTURE"
echo "=================================================="
H1_IFACE=$(mnexec -a $H1_PID ip -br addr | grep UP | grep -v lo | awk '{print $1}' | cut -d@ -f1)
H3_IFACE=$(mnexec -a $H3_PID ip -br addr | grep UP | grep -v lo | awk '{print $1}' | cut -d@ -f1)

echo "Starting tcpdump on h1 ($H1_IFACE) and h3 ($H3_IFACE)..."
mnexec -a $H1_PID timeout 5 tcpdump -ni $H1_IFACE 'tcp port 80' > /tmp/h1_tcp.txt 2>&1 &
mnexec -a $H3_PID timeout 5 tcpdump -ni $H3_IFACE 'tcp port 80' > /tmp/h3_tcp.txt 2>&1 &
sleep 1

echo "Testing TCP from h1 -> h3:80"
mnexec -a $H1_PID nc -vz -w 3 10.0.0.3 80 || true

sleep 2
echo "h1 TCP capture:"
cat /tmp/h1_tcp.txt
echo "h3 TCP capture:"
cat /tmp/h3_tcp.txt

echo "=================================================="
echo "4. CHECK OVS TCP FLOW COUNTERS"
echo "=================================================="
ovs-ofctl dump-flows s1 -O OpenFlow13 | grep -E 'nw_src=10.0.0.1|nw_dst=10.0.0.1'

echo "=================================================="
echo "5. CHECK FOR HIGH-PRIORITY DROP RULES"
echo "=================================================="
ovs-ofctl dump-flows s1 -O OpenFlow13 | grep -Ei 'drop|priority=4[0-9]{4}'

echo "=================================================="
echo "6. CHECK H3 FIREWALL"
echo "=================================================="
mnexec -a $H3_PID iptables -L -n -v

echo "=================================================="
echo "7. CHECK H1 FIREWALL"
echo "=================================================="
mnexec -a $H1_PID iptables -L -n -v

echo "=================================================="
echo "8. CHECK TCP SERVER BINDING"
echo "=================================================="
mnexec -a $H3_PID ss -lntp | grep ':80'

echo "=================================================="
echo "9. TEST A DIFFERENT TCP PORT (8080)"
echo "=================================================="
mnexec -a $H3_PID pkill -9 -f "http.server 8080" || true
mnexec -a $H3_PID python3 -m http.server 8080 --bind 10.0.0.3 >/dev/null 2>&1 &
sleep 2
echo "Testing TCP 8080 from h1:"
mnexec -a $H1_PID nc -vz -w 3 10.0.0.3 8080 || true
mnexec -a $H3_PID pkill -9 -f "http.server 8080" || true

echo "=================================================="
echo "11. TEMPORARY FLOW CLEANUP"
echo "=================================================="
ovs-ofctl del-flows s1 "ip,nw_src=10.0.0.1,nw_dst=10.0.0.3" -O OpenFlow13
ovs-ofctl del-flows s1 "ip,nw_src=10.0.0.3,nw_dst=10.0.0.1" -O OpenFlow13
ovs-ofctl del-flows s1 "arp" -O OpenFlow13
echo "Removed temporary IP and ARP overrides."

echo "=================================================="
echo "12. MANAGEMENT INTERFACE SAFETY GATE"
echo "=================================================="
ip -br addr show dev ens33
ip route
ovs-vsctl list-ports s1
