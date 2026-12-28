import requests
import json

payload = {
    "flows": [
        {
            "src_ip": "192.168.29.11",
            "dst_ip": "192.168.29.12",
            "device_id": "192.168.29.11",
            "mac": "00:11:22:33:44:55",
            "features": {
                "Flow Duration": 10000.0,
                "Tot Fwd Pkts": 2.0,
                "Tot Bwd Pkts": 2.0,
                "TotLen Fwd Pkts": 100.0,
                "TotLen Bwd Pkts": 100.0,
                "Fwd Pkt Len Max": 50.0,
                "Fwd Pkt Len Min": 50.0,
                "Fwd Pkt Len Mean": 50.0,
                "Fwd Pkt Len Std": 0.0,
                "Bwd Pkt Len Max": 50.0,
                "Bwd Pkt Len Min": 50.0,
                "Bwd Pkt Len Mean": 50.0,
                "Bwd Pkt Len Std": 0.0,
                "Flow Byts/s": 1000.0,
                "Flow Pkts/s": 400.0,
                "Flow IAT Mean": 2500.0,
                "Flow IAT Std": 0.0,
                "Flow IAT Max": 2500.0,
                "Flow IAT Min": 2500.0,
                "Fwd IAT Tot": 10000.0,
                "Fwd IAT Mean": 5000.0,
                "Fwd IAT Std": 0.0,
                "Fwd IAT Max": 5000.0,
                "Fwd IAT Min": 5000.0,
                "Bwd IAT Tot": 10000.0,
                "Bwd IAT Mean": 5000.0,
                "Bwd IAT Std": 0.0,
                "Bwd IAT Max": 5000.0,
                "Bwd IAT Min": 5000.0,
                "Fwd Header Len": 40.0,
                "Bwd Header Len": 40.0,
                "Fwd Pkts/s": 200.0,
                "Bwd Pkts/s": 200.0,
                "Pkt Len Min": 50.0,
                "Pkt Len Max": 50.0,
                "Pkt Len Mean": 50.0,
                "Pkt Len Std": 0.0,
                "Pkt Len Var": 0.0,
                "FIN Flag Cnt": 0.0,
                "SYN Flag Cnt": 0.0
            }
        }
    ]
}

try:
    print("Testing /batch_predict...")
    resp = requests.post("http://localhost:5000/batch_predict", json=payload, timeout=5)
    print(f"Batch predict response: {resp.status_code}")
    print(resp.json())
    
    print("\nTesting /flows...")
    resp = requests.get("http://localhost:5000/flows", timeout=5)
    print(f"Flows response: {resp.status_code}")
    print(json.dumps(resp.json(), indent=2))
except Exception as e:
    print(f"Error: {e}")
