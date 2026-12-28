#!/bin/bash
if [ "$EUID" -ne 0 ]; then
  echo "Please run as root (sudo)"
  exit
fi

H1_PID=$(ps aux | grep 'mininet:h1' | grep -v grep | awk '{print $2}')
H3_PID=$(ps aux | grep 'mininet:h3' | grep -v grep | awk '{print $2}')

if [ -z "$H1_PID" ] || [ -z "$H3_PID" ]; then
    echo "Mininet hosts not found!"
    exit 1
fi

echo "=================================================="
echo "APPLYING STATIC FORWARDING OVERRIDE"
echo "Bypassing broken ONOS reactive forwarding..."

# 1. Bypass ONOS proxyarp failures
mnexec -a $H1_PID arp -s 10.0.0.3 00:00:00:00:00:03
mnexec -a $H3_PID arp -s 10.0.0.1 00:00:00:00:00:01

# 2. Bypass ONOS fwd failures (install high-priority static flows)
ovs-ofctl add-flow s1 "priority=50000,ip,nw_src=10.0.0.1,nw_dst=10.0.0.3,actions=output:3" -O OpenFlow13
ovs-ofctl add-flow s1 "priority=50000,ip,nw_src=10.0.0.3,nw_dst=10.0.0.1,actions=output:1" -O OpenFlow13
ovs-ofctl add-flow s1 "priority=50000,arp,actions=NORMAL" -O OpenFlow13

echo "=================================================="
echo "TESTING PING PATH"
mnexec -a $H1_PID ping -c 3 10.0.0.3
echo "=================================================="
echo "If ping succeeds, the path is clear for L4 HTTP calibration!"
