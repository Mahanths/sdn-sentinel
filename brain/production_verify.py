import requests
import json
import time
import os
import sqlite3
from datetime import datetime

BASE_URL = "http://localhost:5000"
LOG_FILE = "/home/mahanth-s/sdnproject/brain/api_server.log"
DB_FILE = "/home/mahanth-s/sdnproject/sdnsentinel.db"

def test_step(name, func):
    print(f"\n[TEST] {name}...", end=" ", flush=True)
    try:
        func()
        print("PASS ✅")
    except Exception as e:
        print(f"FAIL ❌\nReason: {e}")

def check_health():
    resp = requests.get(f"{BASE_URL}/health")
    resp.raise_for_status()
    assert resp.json()["status"] == "operational"

def check_persistence_continuity():
    # Flow 1 (Benign)
    flow = {
        "mac": "00:1A:2B:3C:4D:5E",
        "vendor": "TestCorp",
        "device_id": "192.168.1.50",
        "features": {
            "Duration": 100, 
            "Packets_Fwd": 2, 
            "Bytes_Fwd": 80, 
            "Flow_IAT_Mean": 10
        }
    }
    requests.post(f"{BASE_URL}/predict", json=flow).raise_for_status()
    
    # Flow 2 (Same device, new IP, also Benign)
    flow2 = {
        "mac": "00:1A:2B:3C:4D:5E",
        "vendor": "TestCorp",
        "device_id": "192.168.99.100", # IP changed!
        "features": {
            "Duration": 100,
            "Packets_Fwd": 2,
            "Bytes_Fwd": 80
        }
    }
    requests.post(f"{BASE_URL}/predict", json=flow2).raise_for_status()
    
    resp = requests.get(f"{BASE_URL}/hosts")
    hosts = resp.json()["hosts"]
    found = any(h for h in hosts if "192.168.50" in (h["associated_ips"] or "") or "192.168.99.100" in (h["associated_ips"] or ""))
    assert found, "Device not found in persistent store"
    
    # Extract the device
    device = next(h for h in hosts if "192.168.99.100" in (h["associated_ips"] or ""))
    assert "192.168.1.50" in device["associated_ips"], "Previous IP was not mapped"
    assert "192.168.99.100" in device["associated_ips"], "New IP was not mapped"
    assert device["trust_score"] == 74.0, f"Expected 74.0 (70+2+2), got {device['trust_score']}"

def check_persistence_attack():
    # Flow 3 (Same device, ATTACK)
    flow3 = {
        "mac": "00:1A:2B:3C:4D:5E",
        "vendor": "TestCorp",
        "device_id": "192.168.99.100",
        "features": {
            "Duration": 5000, 
            "Packets_Fwd": 100, 
            "Bytes_Fwd": 100000, 
            "Flow_IAT_Mean": 1
        }
    }
    requests.post(f"{BASE_URL}/predict", json=flow3).raise_for_status()
    
    resp = requests.get(f"{BASE_URL}/hosts")
    hosts = resp.json()["hosts"]
    device = next(h for h in hosts if "192.168.99.100" in (h["associated_ips"] or ""))
    assert device["trust_score"] == 64.0, f"Expected 64.0 (74-10), got {device['trust_score']}"
    assert device["status"] in ("BLOCK", "Blocked"), f"Expected Blocked status, got {device['status']}"

def check_external_ip():
    flow = {
        "device_id": "8.8.8.8",
        "features": {
            "Duration": 500, 
            "Packets_Fwd": 10, 
            "Bytes_Fwd": 1500, 
            "Flow_IAT_Mean": 5
        }
    }
    resp = requests.post(f"{BASE_URL}/predict", json=flow)
    assert resp.status_code == 200
    
    # Should not be in hosts DB
    conn = sqlite3.connect(DB_FILE)
    cur = conn.cursor()
    cur.execute("SELECT * FROM endpoints WHERE associated_ips LIKE '%8.8.8.8%'")
    row = cur.fetchone()
    conn.close()
    assert row is None, "External IP was recorded in the database!"

if __name__ == "__main__":
    print("="*60)
    print("SDN ZERO-TRUST IDS - IDENTITY & CONTINUITY BUG VERIFICATION")
    print("="*60)
    
    test_step("API Health", check_health)
    test_step("Trust Continuity & IP Migration", check_persistence_continuity)
    test_step("Attack Degradation Mapping", check_persistence_attack)
    test_step("External IP Ignorance", check_external_ip)
    
    print("\n" + "="*60)
    print("TESTING COMPLETE")
    print("="*60)
