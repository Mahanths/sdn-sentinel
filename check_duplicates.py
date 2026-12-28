#!/usr/bin/env python3
"""Analyze hosts for duplicates and issues."""
import json, requests

resp = requests.get("http://localhost:5000/hosts", timeout=5)
data = resp.json()

print(f"Total hosts: {data['count']}")
print("="*100)

# Check for duplicates by IP
ip_map = {}
mac_map = {}

for h in data['hosts']:
    did = h['device_id']
    name = h['device_name']
    mac = h['mac'] or ''
    ips_str = h['associated_ips']
    trust = h['trust_score']
    status = h['status']
    
    print(f"  {did:30s} | {name:35s} | mac={mac:20s} | trust={trust:5.1f} | {status:12s} | ips={ips_str}")
    
    # Track by IP
    if h.get('ips'):
        for ip in h['ips']:
            if ip in ip_map:
                ip_map[ip].append(did)
            else:
                ip_map[ip] = [did]
    
    # Track by MAC
    if mac:
        if mac in mac_map:
            mac_map[mac].append(did)
        else:
            mac_map[mac] = [did]

print("\n" + "="*100)
print("DUPLICATE ANALYSIS:")

print("\n--- Duplicate IPs (same IP, different device_id) ---")
for ip, dids in ip_map.items():
    if len(dids) > 1:
        print(f"  IP {ip} -> device_ids: {dids}")

print("\n--- Duplicate MACs (same MAC, different device_id) ---")
for mac, dids in mac_map.items():
    if len(dids) > 1:
        print(f"  MAC {mac} -> device_ids: {dids}")

print("\n--- IP-based entries that should have been merged ---")
for h in data['hosts']:
    if h['device_id'].startswith('IP-'):
        ip = h['device_id'][3:]
        # Check if any MAC-based device owns this IP
        for other in data['hosts']:
            if other['device_id'] != h['device_id'] and ip in (other.get('ips') or []):
                print(f"  DUPLICATE: {h['device_id']} should merge into {other['device_id']}")
                break
        else:
            print(f"  UNMERGED: {h['device_id']} (no MAC device found for this IP)")
