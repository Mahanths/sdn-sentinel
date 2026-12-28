import requests
import time
import subprocess

# 1. Start Benign Recording
config = {
    "recording_enabled": True,
    "session_type": "BENIGN_SESSION",
    "traffic_label": "BENIGN",
    "attack_type": "NONE"
}
try:
    r = requests.post("http://127.0.0.1:5000/api/v1/dataset/config", json=config)
    print("Set Dataset Config:", r.status_code, r.text)
except Exception as e:
    print("API not ready:", e)
    exit(1)

# 2. Record Start Time
print("Collection A: Benign Traffic Started")

# 3. Generate Benign Traffic
print("Generating traffic...")
# Ping Cloudflare DNS from host through OVS
# The host gateway is 10.10.10.1. Traffic to 1.1.1.1 will route through OVS.
subprocess.run(["ping", "-c", "20", "1.1.1.1"])

# Fetch a webpage
subprocess.run(["curl", "-s", "-o", "/dev/null", "http://example.com"])
subprocess.run(["curl", "-s", "-o", "/dev/null", "https://cloudflare.com"])

time.sleep(5) # wait for telemetry-service to flush features

# 4. Stop Recording
config["recording_enabled"] = False
r = requests.post("http://127.0.0.1:5000/api/v1/dataset/config", json=config)
print("Stopped Recording:", r.status_code, r.text)
