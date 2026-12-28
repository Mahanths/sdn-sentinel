#!/bin/bash
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo)"
  exit
fi

echo "=================================================="
echo "1. IDENTIFY H1/H3 PROCESSES"
H1_PID=$(ps aux | grep 'mininet:h1' | grep -v grep | awk '{print $2}')
H3_PID=$(ps aux | grep 'mininet:h3' | grep -v grep | awk '{print $2}')
echo "h1 PID: $H1_PID"
echo "h3 PID: $H3_PID"

if [ -z "$H1_PID" ] || [ -z "$H3_PID" ]; then
    echo "Mininet hosts not found!"
    exit 1
fi

echo ""
echo "=================================================="
echo "2. VERIFY H3 INTERFACE/IP"
mnexec -a $H3_PID ip -br addr
mnexec -a $H3_PID ip route

echo ""
echo "=================================================="
echo "3. VERIFY H1 INTERFACE/IP"
mnexec -a $H1_PID ip -br addr
mnexec -a $H1_PID ip route

echo ""
echo "=================================================="
echo "4. BASIC ICMP CONNECTIVITY"
mnexec -a $H1_PID ping -c 3 10.0.0.3

echo ""
echo "=================================================="
echo "5. VERIFY TCP PORT 80 on h3"
mnexec -a $H3_PID ss -lntp

echo ""
echo "=================================================="
echo "6. START HTTP SERVER ON H3 (if not running)"
mnexec -a $H3_PID pkill -9 -f http.server
mnexec -a $H3_PID python3 -m http.server 80 >/dev/null 2>&1 &
sleep 2
echo "Checking if HTTP server bound successfully..."
mnexec -a $H3_PID ss -lntp | grep 80

echo ""
echo "=================================================="
echo "7. TEST TCP WITHOUT HTTP"
mnexec -a $H1_PID nc -vz -w 3 10.0.0.3 80

echo ""
echo "=================================================="
echo "8. TEST HTTP FROM H1 MANUALLY"
mnexec -a $H1_PID curl -v --connect-timeout 3 --max-time 5 http://10.0.0.3/

echo ""
echo "=================================================="
echo "9. VERIFY THE ACTUAL MININET PATH"
ovs-vsctl show

echo ""
echo "=================================================="
echo "10. CHECK OVS FLOWS (s1)"
ovs-ofctl dump-flows s1 -O OpenFlow13

echo "=================================================="
echo "DIAGNOSTIC COMPLETE"
