import requests, time

ts = int(time.time()*1000)
payload = {
    "predictionId": f"pred-{ts}-test",
    "timestamp": ts,
    "flowId": "test-flow-4",
    "host": "10.10.10.103",
    "mac": "EA:56:04:C1:31:3B",
    "modelName": "Phase4-Hybrid-Volumetric",
    "modelVersion": "1.0",
    "featureSchema": "Phase4-Canonical-40",
    "predictionSchema": "Phase4-Canonical-1",
    "collectorId": "python-telemetry-agent",
    "sequenceNumber": ts,
    "prediction": "DOS",
    "predictedClass": 2,
    "confidence": 0.99,
    "anomalyScore": -0.15,
    "isOutlier": True,
    "isFinal": True,
    "sourceIp": "57.144.52.192",
    "sourcePort": 1234,
    "destIp": "10.10.10.103",
    "destPort": 80,
    "protocol": 17,
    "classProbabilities": {"DOS": 0.99, "BENIGN": 0.01},
    "features": []
}

resp = requests.post("http://localhost:8181/onos/sdnsentinel/prediction/ingest", json=payload, auth=('onos', 'rocks'))
print("ONOS response:", resp.status_code, resp.text)
