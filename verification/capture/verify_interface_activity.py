import time
import scapy.all as scapy
from scapy.interfaces import get_if_list
from collections import defaultdict
import threading

print("========================================================================")
print("  SDN SENTINEL — Interface Activity Verification")
print("========================================================================")

interfaces = get_if_list()
if 'any' not in interfaces:
    interfaces.append('any')

print(f"[INFO] Discovered {len(interfaces)} interfaces:")
for i, iface in enumerate(interfaces):
    print(f"  {i+1}. {iface}")

print("\n[INFO] Sniffing each interface for 2 seconds to count packets...")

results = {}

for iface in interfaces:
    print(f"  -> Testing interface: {iface:<15}", end="", flush=True)
    try:
        # Sniff without BPF filter to capture all raw packets
        # store=1 so we can count them
        # Map 'any' to None as required by Scapy
        sniff_iface = None if iface == 'any' else iface
        pkts = scapy.sniff(iface=sniff_iface, timeout=2, count=0)
        count = len(pkts)
        results[iface] = count
        if count > 0:
            print(f" [✓] {count} packets")
        else:
            print(f" [ ] 0 packets")
    except Exception as e:
        err = str(e).split('\n')[0]
        results[iface] = -1
        print(f" [✗] FAILED: {err}")

print("\n========================================================================")
print("  Activity Summary")
print("========================================================================")
active = {k: v for k, v in results.items() if v > 0}
inactive = {k: v for k, v in results.items() if v == 0}
failed = {k: v for k, v in results.items() if v < 0}

print(f"Active Interfaces ({len(active)}):")
for k, v in sorted(active.items(), key=lambda item: item[1], reverse=True):
    print(f"  - {k:<15} : {v} packets")

if not active:
    print("  🔴 CRITICAL: NO PACKETS DETECTED ON ANY INTERFACE.")
    print("     This implies the network is completely dead or Scapy lacks raw socket permissions (requires root/sudo).")

print("\n========================================================================")
