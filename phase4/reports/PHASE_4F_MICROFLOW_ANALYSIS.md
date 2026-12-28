# Phase 4F Micro-Flow Analysis

## The 1-Packet Flow Crisis
The forensic extraction of the Kitsune datasets has mathematically proven the structural limitation of the current V3 5-tuple pipeline. Across millions of packets of DoS/DDoS traffic, the pipeline rejects >99% of packets because they never form a flow of ≥2 packets.

### SYN_DoS Case Study
- **Total Packets:** 2,771,276
- **Eligible ML Flows (≥2 packets):** 727
- **1-Packet Micro-flows:** ~2,770,000+ (Rejected by FeatureExtractor math)

### Root Cause
Real-world spoofed attacks consist of entirely isolated, unidirectional packets. Because the V3 FeatureExtractor calculates standard deviation and variance using `n-1`, it strictly enforces an `n >= 2` rule to avoid Division By Zero. This forces all 1-packet flows to be discarded or represented as zero-variance noise.
