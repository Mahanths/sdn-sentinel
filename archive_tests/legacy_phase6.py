#!/usr/bin/env python3
import requests
import time
import json

BASE_URL = "http://localhost:5000"

def test_anti_spoofing():
    print("--- Testing Anti-Spoofing Detection ---")
    
    # 1. Register a legitimate device by sending a normal flow
    print("[1] Sending legitimate flow...")
    legit_flow = {
        "src_ip": "192.168.29.50",
        "mac": "AA:BB:CC:DD:EE:50",
        "features": {
            "TTL": 64,
            "Source Port": 443,
            "Tot Fwd Pkts": 10,
            "Tot Bwd Pkts": 10,
            "Flow Duration": 1.0
        }
    }
    
    print(f"[TEST DEBUG] Payload valid: {bool(legit_flow.get('src_ip') and legit_flow.get('mac'))}")
    print(f"[TEST DEBUG] Feature count: {len(legit_flow['features'])}")

    resp = requests.post(f"{BASE_URL}/predict", json=legit_flow)
    print(f"Legit Flow Response: {resp.status_code}")
    if resp.status_code != 200:
        print(f"Error Detail: {resp.text}")
    else:
        data = resp.json()
        print(f"Prediction Label: {data.get('prediction_label')}")
    
    # Wait a bit for processing
    time.sleep(1)
    
    # 2. Send a spoofed flow (Same IP, Different MAC)
    print("[2] Sending spoofed flow (MAC Spoofing)...")
    spoofed_flow = {
        "src_ip": "192.168.29.50",
        "mac": "FF:FF:FF:FF:FF:FF", # SPOOFED
        "features": {
            "TTL": 64,
            "Source Port": 443,
            "Tot Fwd Pkts": 10,
            "Tot Bwd Pkts": 10,
            "Flow Duration": 1.0
        }
    }
    resp = requests.post(f"{BASE_URL}/predict", json=spoofed_flow)
    print(f"Spoofed Flow Response: {resp.status_code}")
    if resp.status_code == 200:
        data = resp.json()
        print(f"[DEBUG] Full Response: {json.dumps(data, indent=2)}")
        print(f"Spoof detected: {data.get('spoofing_detected', False)}")
        print(f"Prediction Label: {data.get('prediction_label')}")
        print(f"Threat Level: {data.get('threat_level')}")
    else:
        print(f"Error Detail: {resp.text}")
    
    # 3. Check alerts
    print("\n[3] Fetching spoofing alerts...")
    resp = requests.get(f"{BASE_URL}/security/spoofing_alerts")
    if resp.status_code == 200:
        alerts = resp.json().get("alerts", [])
        print(f"Found {len(alerts)} alerts.")
        for a in alerts:
            print(f"  - {a['spoofing_type']}: {a['details']}")
    
    # 4. Check Discovery Inventory
    print("\n[4] Fetching discovery inventory...")
    resp = requests.get(f"{BASE_URL}/discovery/inventory")
    if resp.status_code == 200:
        inventory = resp.json()
        print(f"Inventory Summary: {inventory.get('total', 0)} devices discovered.")
        for d in inventory.get("devices", []):
            print(f"  - Device: {d['mac']} | IPs: {d['ip_addresses']} | Status: {d['status']}")
    else:
        print(f"Discovery Error: {resp.status_code}")

if __name__ == "__main__":
    test_anti_spoofing()
