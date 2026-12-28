#!/bin/bash
echo "=================================================="
echo "1. IDENTIFY PHYSICAL INTERFACES"
echo "=================================================="
ip -br link
ip -br addr
ip route
echo "ethtool ens33:"
sudo ethtool ens33 || true
echo "ethtool enx00e04c3a1890:"
sudo ethtool enx00e04c3a1890 || true

echo "=================================================="
echo "3. VERIFY USB ETHERNET IDENTITY"
echo "=================================================="
USB_IFACE=$(ip -br link | grep -E '^enx' | awk '{print $1}')
if [ -z "$USB_IFACE" ]; then USB_IFACE="enx00e04c3a1890"; fi
echo "USB Interface candidate: $USB_IFACE"
ip -br addr show dev $USB_IFACE || true
sudo ethtool $USB_IFACE || true
sudo ethtool -i $USB_IFACE || true

echo "=================================================="
echo "4, 5, 6. INSPECT CURRENT OVS TOPOLOGY"
echo "=================================================="
sudo ovs-vsctl show
sudo ovs-vsctl list-ports s1
sudo ovs-vsctl --columns=name,type,ofport,mac_in_use,external_ids list interface
sudo ovs-vsctl list mirror

echo "=================================================="
echo "7. DETERMINE LINUX FORWARDING ARCHITECTURE"
echo "=================================================="
sysctl net.ipv4.ip_forward
ip rule
ip route
ip route show table all

echo "=================================================="
echo "11 & 12. READ-ONLY PACKET OBSERVATION"
echo "=================================================="
if ip link show $USB_IFACE >/dev/null 2>&1; then
    echo "Running read-only packet observation on $USB_IFACE for 5 seconds..."
    sudo timeout 5 tcpdump -ni $USB_IFACE -c 20 > /tmp/usb_tcpdump.txt 2>&1
    cat /tmp/usb_tcpdump.txt
else
    echo "USB interface $USB_IFACE not found!"
fi

echo "=================================================="
echo "DONE"
