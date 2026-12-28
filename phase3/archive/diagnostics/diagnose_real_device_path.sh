#!/bin/bash
USB_IFACE="enx00e04c3a1890"

echo "=================================================="
echo "2. INSPECT USB INTERFACE AND ROUTING"
echo "=================================================="
ip addr show $USB_IFACE || echo "Interface not found"
ip route
ip rule
sysctl net.ipv4.ip_forward

echo "=================================================="
echo "3. INSPECT IPTABLES AND NAT"
echo "=================================================="
sudo iptables -t nat -S
sudo iptables -S
sudo nft list ruleset 2>/dev/null || echo "No nftables ruleset found"

echo "=================================================="
echo "4. INSPECT OVS"
echo "=================================================="
sudo ovs-vsctl show
sudo ovs-vsctl list-ports s1
sudo ovs-vsctl list mirror
sudo ovs-ofctl -O OpenFlow13 dump-flows s1

echo "=================================================="
echo "7. CHECK DHCP (dnsmasq, isc-dhcp-server, etc.)"
echo "=================================================="
ps aux | grep -Ei 'dnsmasq|dhcp' | grep -v grep

echo "=================================================="
echo "10. READ-ONLY PACKET OBSERVATION"
echo "=================================================="
echo "Checking mirror0 (ML pipeline input)..."
timeout 5 sudo tcpdump -ni mirror0 -c 10 2>&1 || echo "mirror0 capture failed/no packets"

echo "Checking $USB_IFACE..."
timeout 5 sudo tcpdump -ni $USB_IFACE -c 10 2>&1 || echo "$USB_IFACE capture failed/no packets"

echo "=================================================="
echo "DONE"
