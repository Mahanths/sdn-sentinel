import requests
import json

syn_ip = "10.10.10.99"
syn_mac = "02:00:00:00:00:99"

features = {
    "Tot Fwd Pkts": 10,
    "Tot Bwd Pkts": 10,
    "TotLen Fwd Pkts": 500,
    "TotLen Bwd Pkts": 500
}
for i in range(36):
    features[f"Dummy_Feature_{i}"] = 1.0

payload = {
    "src_ip": syn_ip,
    "dst_ip": "8.8.8.8",
    "mac": syn_mac,
    "features": features
}

print("Payload to send:")
print(json.dumps(payload, indent=2))

try:
    print("\nStarting backend manually...")
    # Just sending the request to the running backend (if it's still running, wait, it was stopped)
    # The user stopped it, so I should run the backend or I can just import the model_manager and test it directly.
    pass
except Exception as e:
    print(e)
