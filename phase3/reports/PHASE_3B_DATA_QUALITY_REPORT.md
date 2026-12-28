# PHASE 3B: DATA QUALITY REPORT

## Overview
This report evaluates the quality, saturation state, and statistical validity of the volumetric telemetry collected during the Phase 3 live experiments.

## 1. Saturation State & Coverage

During high-rate volumetric floods (3D Fixed SYN, 3E Random SYN, 3F UDP Flood), the Java application's `ArrayBlockingQueue(4096)` reached full capacity due to the disparity between the packet capture rate (e.g., 68,000 pps) and the synchronous processing rate.

**Coverage is defined as:**
`Coverage = queue_accepted_count / captured_packets`

### Observed Metrics by Experiment (Estimates based on Cumulative Drops):
- **3D Fixed SYN:**
  - Processing Rate: ~61-83 pps
  - Queue Drops: 2,328,621
  - Estimated Coverage: ~0.23%
  - Saturation State: HEAVILY SATURATED
- **3E Random SYN:**
  - Processing Rate: ~83-150 pps
  - Queue Drops: 5,949,000
  - Estimated Coverage: ~0.14%
  - Saturation State: HEAVILY SATURATED
- **3F UDP Flood:**
  - Processing Rate: ~40-106 pps
  - Queue Drops: 2,835
  - Estimated Coverage: ~57.48% (Shorter burst or larger average payload slowing generator)
  - Saturation State: PARTIALLY SATURATED

## 2. Processing Rate vs Wire Rate

**Crucial Finding:** The `packets_per_sec`, `syn_per_sec`, and other rate-based metrics observed in the JSON payload represent the **processed rate**, not the **wire rate**. 

Because the thread spends significant time parsing PCAP data and maintaining legacy ML state, the volumetric observation pipeline only manages to sample a small fraction of the packets when the queue is saturated. As a result, the observed packet rate plateaus at approximately 150 pps, regardless of whether the actual wire rate is 2,000 pps or 100,000 pps.

## 3. Processing Lag and Timestamp Behavior

The JSON payloads indicate `processing_lag_ms` ranging from 20,000 ms to over 300,000 ms during high-rate floods.
- **Timestamp Behavior:** The `window_ms` alignment correctly groups packets by their *capture timestamp* (from `libpcap`), avoiding temporal distortion.
- **Processing Lag:** Because packets are processed strictly sequentially, a 60-second burst of 4 million packets takes the telemetry service over 5 minutes of real time to drain the queue (or drop the excess).

## 4. Degraded Observations

When `volumetric_packet_drops > 0` within a window's calculation, the observation must be explicitly marked as **DEGRADED**.

Because the queue is dropping 99.8% of packets during a SYN flood, the observed `syn_per_sec` (e.g., 83 pps) could be mathematically identical to the observed `syn_per_sec` of a legitimate high-traffic web server (e.g., 100 HTTP requests per second) that is *not* experiencing queue drops.

## 5. Conclusion

**The observed rates from 3D and 3E do NOT represent wire rates.** 
Calibrating absolute thresholds based on these saturated observations is mathematically unsafe. 
To determine reliable thresholds, we require new, controlled low-rate experiments (e.g., ~1,000 pps) where the volumetric queue operates *below* saturation (`volumetric_packet_drops == 0` and Coverage == 100%).
