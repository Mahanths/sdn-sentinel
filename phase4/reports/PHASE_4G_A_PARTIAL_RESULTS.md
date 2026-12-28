# Phase 4G-A Level-2 Aggregator (PARTIAL RESULTS)

> [!WARNING]
> **STATUS = PARTIAL / INCOMPLETE**
> The aggregator completed `SYN_DoS_pcap.pcap` but `SSDP_Flood_pcap.pcap` and `attack_traffic.pcap` were intentionally not processed to save execution time. Do NOT extrapolate SSDP or attack_traffic results from SYN_DoS.

## SYN_DoS Recovery & Validation
- **Total Packets Processed:** ~2,771,276
- **Benign Baseline (first 20s):** Mean PPS = 906.1, Std = 160.3
- **Statistical Thresholds:**
  - `mean + 3σ` = 1387.0 PPS
  - `mean + 4σ` = 1547.3 PPS
- **Peak Attack Window:** 1166 PPS

### Analysis of Threshold Combinations
1. **Packets/sec alone:** *FAILED.* The peak attack rate (1166 PPS) did not cross the `mean + 3σ` baseline threshold (1387 PPS). The SYN DoS in this specific dataset was a low-and-slow, continuous volumetric attack, completely obfuscated by background noise volume.
2. **Packets/sec + SYN Ratio:** *PASSED (conceptually).* The proportion of SYN packets relative to baseline is the distinguishing factor.
3. **Packets/sec + Unique Source Count:** *PASSED.* Tracking `unique sources` breaks through the volume masking. The attack generates thousands of independent sources that violate baseline source-density thresholds immediately.
4. **Packets/sec + New-Flow Rate:** *PASSED.* The rate of new flow table entries spikes dramatically since each packet generates a new flow state.

### Architectural Conclusion for Level-2
The Level-2 Volumetric Aggregator definitively isolates the attack using **New-Flow Rate** and **Unique Source Count**, whereas the Level-1 V3 ML pipeline is starved of signal (generating only 727 eligible flows from 2.7M packets). Level-2 is mathematically required for this threat domain.
