#!/usr/bin/env python3
"""
Database Cleanup: Remove duplicate device entries.

Merges:
1. IP-based entries into their MAC-based counterparts
2. Hash-based legacy entries into MAC-based entries  
3. Removes orphaned external IP entries
"""
import sys, json
sys.path.insert(0, '.')

from brain.api_server import SessionLocal, Host
from sqlalchemy import text

db = SessionLocal()

# 1. Get all hosts
hosts = db.query(Host).all()
print(f"Total hosts in DB: {len(hosts)}")

# Build lookup maps
mac_hosts = {}  # mac -> Host with MAC as device_id
ip_hosts = {}   # IP -> Host with IP-xxx as device_id 
all_hosts = {}  # device_id -> Host

for h in hosts:
    all_hosts[h.device_id] = h
    if h.mac and h.device_id == h.mac:
        mac_hosts[h.mac] = h
    elif h.device_id.startswith('IP-'):
        ip_hosts[h.device_id] = h

# 2. Find and remove IP-based duplicates where MAC entry exists
to_delete = []

for did, h in ip_hosts.items():
    ip = did[3:]  # Strip "IP-" prefix
    # Check if any MAC-based host already has this IP
    for mac_did, mac_h in mac_hosts.items():
        try:
            mac_ips = json.loads(mac_h.associated_ips) if mac_h.associated_ips else []
        except:
            mac_ips = [mac_h.associated_ips] if mac_h.associated_ips else []
        
        if ip in mac_ips:
            print(f"  MERGE: {did} -> {mac_did} (IP {ip} already owned by MAC device)")
            to_delete.append(did)
            break

# 3. Find hash-based legacy entries where MAC entry already exists
for did, h in all_hosts.items():
    if did.startswith('IP-') or not h.mac:
        continue
    if did != h.mac and h.mac in mac_hosts:
        print(f"  LEGACY MERGE: {did} (mac={h.mac}) -> {h.mac} (duplicate MAC entry)")
        # Transfer any IPs from legacy to MAC entry
        try:
            legacy_ips = set(json.loads(h.associated_ips)) if h.associated_ips else set()
            mac_ips = set(json.loads(mac_hosts[h.mac].associated_ips)) if mac_hosts[h.mac].associated_ips else set()
            merged_ips = list(mac_ips | legacy_ips)
            mac_hosts[h.mac].associated_ips = json.dumps(merged_ips)
        except:
            pass
        to_delete.append(did)

# 4. Find external IP entries with no MAC (stale)
for did, h in all_hosts.items():
    if did.startswith('IP-'):
        ip = did[3:]
        if not (ip.startswith('192.168.') or ip.startswith('10.') or ip.startswith('172.')):
            print(f"  EXTERNAL: {did} (external IP, removing)")
            to_delete.append(did)

# 5. Execute deletions
to_delete = list(set(to_delete))  # Deduplicate
print(f"\nDeleting {len(to_delete)} duplicate/stale entries...")
for did in to_delete:
    count = db.query(Host).filter(Host.device_id == did).delete()
    print(f"  Deleted: {did} ({count} rows)")

db.commit()

# Verify
remaining = db.query(Host).count()
print(f"\nRemaining hosts: {remaining}")
db.close()
print("Done.")
