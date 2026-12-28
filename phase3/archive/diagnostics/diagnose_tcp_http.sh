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
echo "1. VERIFY H3 ADDRESS"
mnexec -a $H3_PID ip -br addr
mnexec -a $H3_PID ip route

echo "=================================================="
echo "2. VERIFY H1 ADDRESS"
mnexec -a $H1_PID ip -br addr
mnexec -a $H1_PID ip route

echo "=================================================="
echo "3. VERIFY ICMP"
mnexec -a $H1_PID ping -c 3 10.0.0.3

echo "=================================================="
echo "4. VERIFY TCP PORT 80"
mnexec -a $H3_PID ss -lntp | grep ':80' || echo "Nothing listening on 80!"

echo "=================================================="
echo "5. START HTTP SERVER EXPLICITLY"
# kill existing
mnexec -a $H3_PID pkill -9 -f http.server
# start explicit bind
mnexec -a $H3_PID python3 -m http.server 80 --bind 10.0.0.3 >/dev/null 2>&1 &
sleep 2
mnexec -a $H3_PID ss -lntp | grep ':80'

echo "=================================================="
echo "6. TEST TCP FROM H1"
mnexec -a $H1_PID nc -vz -w 3 10.0.0.3 80 || mnexec -a $H1_PID python3 -c "import socket; s=socket.create_connection(('10.0.0.3',80),3); print('TCP CONNECTED'); s.close()"

echo "=================================================="
echo "7. TEST RAW HTTP FROM H1"
mnexec -a $H1_PID curl -v --connect-timeout 3 --max-time 5 http://10.0.0.3/

echo "=================================================="
echo "8 & 9. TEST EXACT PYTHON CLIENT (1 request)"
cat << 'EOF' > /tmp/test_single_req.py
import urllib.request
import urllib.error
import time

try:
    req = urllib.request.Request("http://10.0.0.3/", headers={'User-Agent': 'Mozilla/5.0'})
    print("Sending request...")
    with urllib.request.urlopen(req, timeout=3) as response:
        print(f"Status: {response.status}")
except urllib.error.HTTPError as e:
    print(f"HTTPError: {e.code} - {e.reason}")
except urllib.error.URLError as e:
    print(f"URLError: {e.reason}")
except Exception as e:
    print(f"Exception: {type(e).__name__}: {e}")
EOF
mnexec -a $H1_PID python3 /tmp/test_single_req.py

echo "=================================================="
echo "10. VERIFY NAMESPACE/PROCESS ASSUMPTIONS"
echo "HTTP Server PID running in h3 namespace (should match h3 PID):"
HTTP_PID=$(pgrep -f "http.server 80 --bind")
echo "HTTP PID: $HTTP_PID"
if [ ! -z "$HTTP_PID" ]; then
    ls -l /proc/$HTTP_PID/ns/net | awk '{print $11}'
    ls -l /proc/$H3_PID/ns/net | awk '{print $11}'
fi

echo "=================================================="
echo "11. VERIFY OVS WITHOUT MODIFYING MANAGEMENT NETWORK"
ovs-vsctl show
ovs-ofctl dump-flows s1 -O OpenFlow13

echo "=================================================="
echo "DIAGNOSTIC COMPLETE"
