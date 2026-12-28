#!/usr/bin/env python3
"""Query ONOS REST for Sentinel enforcement flows."""
import requests, json

resp = requests.get(
    "http://localhost:8181/onos/v1/flows/of:0000000000000001",
    auth=("onos", "rocks"), timeout=5
)
flows = resp.json().get("flows", [])
sentinel = [f for f in flows if f.get("priority", 0) >= 20000]
print(f"{len(sentinel)} sentinel-priority flows on of:0000000000000001")
for f in sentinel[:5]:
    sel = {c["type"]: c for c in f.get("selector", {}).get("criteria", [])}
    inst = f.get("treatment", {}).get("instructions", [])
    print(f"  id={f.get('id')} prio={f.get('priority')} cookie={hex(f.get('cookie',0))} state={f.get('state')} life={f.get('life')}s pkts={f.get('packets')} bytes={f.get('bytes')}")
    print(f"    src_ip={sel.get('IPV4_SRC',{}).get('ip')} src_mac={sel.get('ETH_SRC',{}).get('mac')} actions={inst}")
