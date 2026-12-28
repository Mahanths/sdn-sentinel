# SDN Sentinel — Error Code Registry (`ERROR_CODE_REGISTRY.md`)

> [!IMPORTANT]
> **API Error Contract (`[ARCHITECTURE]`)**
> All REST controllers (`EnforcementWebResource`) and command dispatch handlers must return standardized JSON error envelopes:
> ```json
> {
>   "errorCode": "ERR_CMD_003",
>   "message": "Idempotency checksum mismatch: replayed payload collides with existing transaction.",
>   "timestamp": "2026-07-13T17:15:00Z"
> }
> ```
> Arbitrary error strings or unhandled `500 Internal Server Error` stack traces are strictly forbidden.

---

## Canonical Error Code Catalog

| Error Code | HTTP Status | Domain / Layer | Description & Trigger Condition | Recommended Operator Remediation |
| :--- | :--- | :--- | :--- | :--- |
| **`ERR_AUTH_001`** | `401 Unauthorized` | Authorization (`AuthorizationValidator`) | Missing, malformed, or expired operator authorization ticket (`CommandContext.getOperatorTicket()`). | Re-authenticate via SSO/REST token endpoint to obtain a valid bearer ticket. |
| **`ERR_AUTH_002`** | `403 Forbidden` | Authorization (`AuthorizationValidator`) | Operator role (`OperatorRole`) insufficient for requested command (`e.g. OPERATOR attempting MAC_SPOOF hard block`). | Escalate request to an operator possessing `SECURITY_ADMIN` or `NETWORK_ENGINEER` privileges. |
| **`ERR_CMD_001`** | `400 Bad Request` | Validation (`CommandValidator`) | Target device or MAC address fails syntax format (`XX:XX:XX:XX:XX:XX`) or switch `DeviceId` URI validation. | Verify endpoint MAC address string and OpenFlow switch URI (`of:0000000000000001`). |
| **`ERR_CMD_002`** | `400 Bad Request` | Validation (`CommandValidator`) | Requested `ActionProfile` (`ALLOW_NORMAL`, `QUARANTINE`, `HARD_BLOCK`, `RATE_LIMIT`) is incompatible with target entity. | Check supported enforcement profiles for the target switch hardware capabilities. |
| **`ERR_CMD_003`** | `409 Conflict` | Command Bus (`EnforcementCommandBus`) | Idempotency key exists in `CommandCache`, but `SHA256(payload)` `CommandChecksum` collides with stored payload. | Generate a unique `idempotencyKey` for distinct operations, or exact-match the payload for safe replay. |
| **`ERR_VER_001`** | `504 Gateway Timeout` | Verification (`VerificationCoordinator`) | Data-plane flow/meter read-back verification failed to confirm rule attachment within `EnforcementTimeoutConfig` SLA. | Check switch TCAM table load or inspect OpenFlow barrier response latencies. |
| **`ERR_VER_002`** | `502 Bad Gateway` | Verification (`DeviceVerifier`) | Target OpenFlow switch is unreachable (`VerificationConfidence.UNREACHABLE=20`), triggering immediate short-circuit hard failure. | Verify physical link state, controller TCP session (`port 6653`), and OVS bridge availability. |
