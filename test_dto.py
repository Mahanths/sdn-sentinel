import requests
import time
import json
from requests.auth import HTTPBasicAuth

payload = {
    "predictionId": f"pred-{int(time.time()*1000)}-test",
    "timestamp": int(time.time()*1000),
    "flowId": "10.0.0.1:1234-10.0.0.2:80-6",
    "host": "10.0.0.1",
    "mac": "00:00:00:00:00:01",
    "modelName": "Phase4-Hybrid-Volumetric",
    "modelVersion": "1.0",
    "featureSchema": "Phase4-Canonical-40",
    "predictionSchema": "Phase4-Canonical-1",
    "collectorId": "test-script",
    "sequenceNumber": 9999,
    "prediction": "NORMAL",
    "predictedClass": 0,
    "confidence": 0.95,
    "anomalyScore": 1.0,
    "isOutlier": False,
    "sourceIp": "10.0.0.1",
    "sourcePort": 1234,
    "destIp": "10.0.0.2",
    "destPort": 80,
    "protocol": 6
}
print(f"Sending payload: {json.dumps(payload, indent=2)}")
res = requests.post("http://localhost:8181/onos/sdnsentinel/prediction/ingest", json=payload, auth=HTTPBasicAuth('onos', 'rocks'))
print(f"Status: {res.status_code}")
print(f"Response: {res.text}")

res_hist = requests.get("http://localhost:8181/onos/sdnsentinel/prediction/history", auth=HTTPBasicAuth('onos', 'rocks'))
history = res_hist.json().get('history', [])
for h in history:
    if h.get('prediction', {}).get('collectorId') == 'test-script':
        print(f"Found in history: {h.get('prediction', {})}")
