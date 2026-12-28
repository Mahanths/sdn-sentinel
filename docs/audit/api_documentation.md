# SDN Sentinel — API Documentation Reference

* **Document Title**: API Documentation Reference
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [backend_audit.md](backend_audit.md), [README.md](README.md)

---

## 1. Authentication
`✅ Verified from Source Code`

All API endpoints are currently exposed without authentication requirements in the development environment. In production deployments, access to `/admin` and configuration endpoints must be restricted using HTTP Basic or API keys, and port 5000 should be accessible only from the localhost interface or the traffic agent's IP.

---

## 2. REST Endpoints Catalog
`✅ Verified from Source Code`

### 1. `/predict` (Evaluate Single Flow)
- **Method**: `POST`
- **Request Body**: A JSON dictionary containing the 40 raw flow features.
  ```json
  {
    "Destination Port": 80,
    "Flow Duration": 1500,
    "Total Fwd Packets": 4,
    "Total Backward Packets": 3,
    "Total Length of Fwd Packets": 240,
    "Total Length of Bwd Packets": 450,
    "...": 0
  }
  ```
- **Response Body** (200 OK):
  ```json
  {
    "prediction": "Benign",
    "prediction_label": "Benign",
    "confidence": 0.985,
    "isolation_forest_score": 0.125,
    "xgboost_prob": 0.985,
    "ensemble_confidence": 0.985,
    "anomaly_score": 0.125,
    "is_anomaly": false,
    "threat_level": 12
  }
  ```
- **Error Responses**:
  - `400 Bad Request`: If the input vector has less than 20 columns or contains all zeros:
    ```json
    {"detail": "insufficient_features"}
    ```

---

### 2. `/batch_predict` (Evaluate Flow Batches)
- **Method**: `POST`
- **Request Body**: A JSON array of dictionaries, where each item is a flow dictionary.
  ```json
  [
    {
      "Destination Port": 22,
      "Flow Duration": 500,
      "Total Fwd Packets": 2,
      "Total Backward Packets": 2,
      "Total Length of Fwd Packets": 80,
      "Total Length of Bwd Packets": 120
    }
  ]
  ```
- **Response Body** (200 OK):
  ```json
  [
    {
      "prediction": "DoS",
      "prediction_label": "DoS",
      "confidence": 0.892,
      "isolation_forest_score": -0.245,
      "xgboost_prob": 0.892,
      "ensemble_confidence": 0.892,
      "anomaly_score": -0.245,
      "is_anomaly": true,
      "threat_level": 89
    }
  ]
  ```

---

### 3. `/hosts` (Retrieve Cached Host Inventory)
- **Method**: `GET`
- **Request Body**: None
- **Response Body** (200 OK):
  ```json
  {
    "hosts": [
      {
        "device_id": "EA:56:04:C1:31:3B",
        "mac": "EA:56:04:C1:31:3B",
        "primary_ip": "10.10.10.102",
        "vendor": "Unknown",
        "status": "normal",
        "trust_score": 75.5,
        "lifecycle_state": "normal",
        "enforcement_state": "normal",
        "last_seen": 1782389255
      }
    ]
  }
  ```

---

### 4. `/admin/retrain` (Trigger Model Retraining)
- **Method**: `POST`
- **Request Body**: None
- **Response Body** (202 Accepted):
  ```json
  {
    "status": "training_started",
    "details": "Model retraining running in the background."
  }
  ```
- **Error Responses**:
  - `500 Internal Server Error`: If a retraining process is already running.

---

## 3. WebSocket Real-Time Interface
`✅ Verified from Source Code`

The dashboard establishes a WebSocket connection to stream real-time updates:
- **URL**: `ws://<server_ip>:5000/ws`

### Outbound Message Schemas (Server to Client):

#### 1. Device Updated Event (`DEVICE_UPDATED`)
Sent when a host's trust score, IP mapping, or enforcement state changes:
```json
{
  "event": "DEVICE_UPDATED",
  "data": {
    "device_id": "EA:56:04:C1:31:3B",
    "mac": "EA:56:04:C1:31:3B",
    "primary_ip": "10.10.10.102",
    "trust_score": 42.0,
    "lifecycle_state": "isolate",
    "enforcement_state": "isolate",
    "last_seen": 1782389275
  }
}
```

#### 2. Alert Generated Event (`ALERT_GENERATED`)
Sent when a flow is classified as malicious or a spoofing attempt is detected:
```json
{
  "event": "ALERT_GENERATED",
  "data": {
    "id": "alert_1782389280_10.10.10.102",
    "mac": "EA:56:04:C1:31:3B",
    "alert_type": "IP_SPOOFING",
    "severity": "Critical",
    "message": "IP 10.10.10.102 is registered to EA:56:04:C1:31:3B, but flow uses 50:D4:F7:72:BE:CD",
    "timestamp": 1782389280
  }
}
```

---

## 4. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Database Documentation](database_documentation.md)
- Proceed to [Configuration Audit Report](configuration_audit.md)
