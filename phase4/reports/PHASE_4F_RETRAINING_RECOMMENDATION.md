# Phase 4F Retraining Recommendation

## 1. Datasets with High ≥2-Packet Flow Density (Approved for V3 Retraining)
- **OS_Scan** (65,581 flows)
- **Mirai** (13,979 flows)
- **SSDP_Flood** (33,691 flows)

## 2. Datasets Predominantly 1-Packet Flows (Do NOT use for V3 Retraining)
- **SYN_DoS** (Only 727 flows)
- **ARP_MitM**, **Active_Wiretap**, **Video_Injection**, **Fuzzing**, **SSL_Renegotiation** (All <500 flows each)

## 3. Recommended Train/Validation/Test Composition
- **Training Set:** `OS_Scan` + `Mirai` + `SSDP_Flood` + Existing CICIDS Benign Data.
- **Class Balancing:** YES. Benign traffic must be aggressively down-sampled or attack traffic up-weighted via XGBoost `scale_pos_weight` to prevent the model from ignoring the new minority attack families.
- **Test Set:** `attack_traffic.pcap` (Strictly held-out, completely isolated).

## 4. Architectural Conclusion
> [!IMPORTANT]
> **Retraining does NOT solve the DDoS problem.**
> 
> - **V3 ML** will be retrained to detect multi-packet behavioral attacks (scanning, C2 handshakes, application-layer attacks).
> - **Level-2 Aggregator** MUST be implemented to detect per-packet/short-flow volumetric attacks (SYN floods, UDP floods).
