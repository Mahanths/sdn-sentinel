# SDN Sentinel Runtime Dataset

This directory contains the passive runtime dataset collected directly from the live ML inference pipeline.

## Structure
- `benign_session.csv`: Clean, normal traffic.
- `mixed_session.csv`: Normal traffic mixed with attacks (for validation).
- `attack_session.csv`: Pure attack traffic (for testing).

## Format
Each CSV file contains the following columns:
1. `Timestamp` (Epoch time)
2. `HumanTimestamp` (Human-readable time)
3. `SessionUUID` (Unique ID for each row)
4. `CaptureSession` (BENIGN_SESSION, MIXED_SESSION, ATTACK_SESSION)
5. `TrafficLabel` (BENIGN, ATTACK)
6. `AttackType` (e.g. NONE, SYN_FLOOD)
7. `SrcIP`
8. `DstIP`
9. `SrcPort`
10. `DstPort`
11. `Protocol`
12. `FlowID`
13. `Prediction` (Runtime prediction)
14. `Confidence` (Runtime confidence score)
15. `TrustScore` (Trust score of the device)
16-55. `Feature01` through `Feature40` (The exact feature vector sent to the ML models)

## Export Management Endpoints
To control the dataset collection dynamically without restarting the stack, use the following endpoints:

**Configure the entire session manually (legacy):**
```bash
curl -X POST -H "Content-Type: application/json" -d '{
    "session": "MIXED_SESSION",
    "traffic_label": "ATTACK",
    "attack_type": "SYN_FLOOD",
    "recording_enabled": true
}' http://127.0.0.1:5000/dataset/config
```

**Change the capture session:**
```bash
curl -X POST -H "Content-Type: application/json" -d '{
    "session": "MIXED_SESSION"
}' http://127.0.0.1:5000/dataset/session
```

**Start recording an attack (sets ATTACK label automatically):**
```bash
curl -X POST -H "Content-Type: application/json" -d '{
    "attack_type": "SYN_FLOOD"
}' http://127.0.0.1:5000/dataset/attack/start
```

**Stop an attack (restores BENIGN label if in MIXED_SESSION):**
```bash
curl -X POST http://127.0.0.1:5000/dataset/attack/stop
```

**Check recording status:**
```bash
curl -s http://127.0.0.1:5000/dataset/status
```
