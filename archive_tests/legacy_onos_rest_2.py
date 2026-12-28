import requests

def java_string_hash(s: str) -> int:
    h = 0
    for char in s:
        h = (31 * h + ord(char)) & 0xFFFFFFFF
    return h - 0x100000000 if h > 0x7FFFFFFF else h

def compute_checksum(cmd_id: str, idempotency_key: str, operator: str, reason: str) -> str:
    h = 1
    for s in [cmd_id, idempotency_key, operator, reason]:
        h = 31 * h + (java_string_hash(s) if s else 0)
        h = h & 0xFFFFFFFF
        h = h - 0x100000000 if h > 0x7FFFFFFF else h
    return hex(h & 0xFFFFFFFF)[2:]

cmd_id = "CMD-1234"
idemp = "IDEMP-1234"
op = "admin"
reason = "Testing Rate Limit"

payload = {
    "commandId": cmd_id,
    "idempotencyKey": idemp,
    "operator": op,
    "ticket": "AUTO-123",
    "operatorRole": "SECURITY_ADMIN",
    "reason": reason,
    "hostMac": "EA:56:04:C1:31:3B",
    "policyId": "POLICY-TEST",
    "actionProfile": "RATE_LIMIT_MEDIUM",
    "meterProfile": "MEDIUM",
    "commandChecksum": compute_checksum(cmd_id, idemp, op, reason)
}

resp = requests.post(
    "http://localhost:8181/onos/sdnsentinel/command/manual",
    json=payload,
    auth=("onos", "rocks")
)
print(f"Status: {resp.status_code}")
print(f"Text: {resp.text}")
