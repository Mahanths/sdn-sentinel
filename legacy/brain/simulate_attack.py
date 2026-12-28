import requests
import time
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

# Configuration
API_URL = "http://localhost:5000/predict"
TARGET_IP = "192.168.29.11"  # IP of h1 in Mininet
TARGET_MAC = "00:00:00:00:00:01" # MAC of h1 in Mininet

def send_attack_flow(ip, mac, pattern_name):
    """Worker function to send a single malicious flow"""
    patterns = {
        "DDoS": {
            "Flow Duration": 500,
            "Tot Fwd Pkts": 20000,
            "Tot Bwd Pkts": 0,
            "TotLen Fwd Pkts": 15000000,
            "Fwd Pkt Len Max": 1460,
            "Flow Byts/s": 30000000,
            "Flow Pkts/s": 40000,
            "Protocol": 17 # UDP
        },
        "SYN_Flood": {
            "Flow Duration": 0.0001,
            "Tot Fwd Pkts": 1000,
            "Tot Bwd Pkts": 0,
            "TotLen Fwd Pkts": 0,
            "Fwd Pkt Len Max": 0,
            "Flow Byts/s": 0,
            "Flow Pkts/s": 1000000,
            "Protocol": 6, # TCP
            "SYN Flag Count": 1,
            "Fwd PSH Flags": 0
        }
    }
    
    flow_data = {
        "src_ip": ip,
        "mac": mac,
        "dst_ip": "192.168.29.12",
        "features": patterns.get(pattern_name, patterns["DDoS"])
    }
    
    try:
        requests.post(API_URL, json=flow_data, timeout=1)
    except:
        pass

def simulate_hardened_attack(ip, mac):
    """
    Sends massive bursts of flows in parallel to trigger rate limits.
    """
    print(f"\n🔥 Starting Hardened Attack Simulation for {ip} ({mac})...")
    print(f"   -> Parallel Threads: 10 | Total Flows: 200 | Patterns: DDoS, SYN_Flood")
    
    start_time = time.time()
    
    with ThreadPoolExecutor(max_workers=10) as executor:
        for i in range(100):
            executor.submit(send_attack_flow, ip, mac, "DDoS")
            executor.submit(send_attack_flow, ip, mac, "SYN_Flood")
    
    end_time = time.time()
    duration = end_time - start_time
    
    print(f"\n✅ Burst Finished in {duration:.2f}s")
    print(f"📊 Effective Rate: {200/duration:.1f} flows/sec")
    
    # Check final status
    print(f"\n⏳ Waiting 2s for server to settle...")
    time.sleep(2.0)
    
    try:
        # Send a single benign flow to check current trust score
        check_flow = {
            "src_ip": ip,
            "mac": mac,
            "features": {"Flow Duration": 1.0, "Protocol": 6}
        }
        response = requests.post(API_URL, json=check_flow)
        
        if response.status_code == 200:
            res = response.json()
            print(f"\n🛡️ FINAL SYSTEM STATE for {ip}:")
            print(f"   -> Trust Score: {res.get('trust_score', 'N/A')}")
            print(f"   -> Trust Tier:  {res.get('trust_tier', 'N/A')}")
            print(f"   -> Action:      {res.get('action', 'N/A')}")
            print(f"   -> Label:       {res.get('prediction_label', 'N/A')}")
            
            if res.get('action') == "BLOCK" or res.get('trust_score', 100) < 40:
                print("\n✅ SUCCESS: Zero-Trust Enforcement Hardened. Attack Detected & Blocked.")
            else:
                print("\n⚠️ FAILED: Attack not fully mitigated. Check anomaly thresholds.")
        else:
            print(f"\n❌ Error checking status: API returned {response.status_code}")
            print(f"   Response: {response.text}")
            
    except Exception as e:
        print(f"❌ Error checking status: {e}")

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else TARGET_IP
    simulate_hardened_attack(target, TARGET_MAC)
