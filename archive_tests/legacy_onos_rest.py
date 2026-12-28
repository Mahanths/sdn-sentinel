import requests

payload = {
    "commandId": "CMD-1234",
    "idempotencyKey": "IDEMP-1234",
    "operator": "admin",
    "ticket": "AUTO-123",
    "operatorRole": "SECURITY_ADMIN",
    "reason": "Testing Rate Limit",
    "hostMac": "EA:56:04:C1:31:3B",
    "policyId": "POLICY-TEST",
    "actionProfile": "RATE_LIMIT_MEDIUM",
    "meterProfile": "MEDIUM"
}

resp = requests.post(
    "http://localhost:8181/onos/sdnsentinel/command/manual",
    json=payload,
    auth=("onos", "rocks")
)
print(f"Status: {resp.status_code}")
print(f"Text: {resp.text}")
