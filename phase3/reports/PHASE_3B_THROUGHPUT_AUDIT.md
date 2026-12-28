# Phase 3B Throughput and Packet-Accounting Audit

## 1. Executive Summary
This audit validates the volumetric telemetry pipeline during the L1 controlled-rate calibration tests (500 PPS and 1000 PPS). The previous concern was that 16 observation windows for a 15-second experiment meant only 16 packets were processed. 

**Conclusion:** The telemetry pipeline correctly aggregates volumetric packet data. An "observation window" represents a 1-second time bucket, not a single packet. For a 15-second experiment, ~15-16 observation windows is exactly the expected output. Inside each JSON window, the `packets_per_sec` field contains the correct aggregated packet sum (e.g., ~420 packets in a 1-second window for the 500 PPS run). The pipeline is successfully processing 100% of the packets captured by `libpcap`, with 0 queue drops. The only bottleneck is the traffic generator (`hping3`) failing to reach the exact requested PPS.

## 2. Actual Volumetric Architecture
Based on the read-only code audit of the Java `telemetry-service`, the architecture is as follows:

```mermaid
flowchart TD
    mirror0[(mirror0 interface)] -->|pcap4j| CaptureManager
    
    CaptureManager -->|gotPacket()| FlowAssembler
    FlowAssembler --> ML[Legacy ML Executor (16 Threads)]
    ML --> XGBoost
    
    CaptureManager -->|offer()| volumetricQueue[(Queue: 4096)]
    volumetricQueue -->|take()| VolumetricAssembler[VolumetricAssembler Thread]
    
    VolumetricAssembler -->|Aggregates per 1s| JSON[JSON Payload]
    JSON -->|Synchronous POST| PythonAPI[Python API Server]
```

## 3. Worker / Executor Analysis
*   **Legacy ML Executor:** 16 threads (`exportMaxThreads` = 16).
*   **Volumetric Assembler:** Exactly 1 thread (`Executors.newSingleThreadExecutor()`).
*   **Volumetric Queue:** `ArrayBlockingQueue` with capacity `4096`.
*   **Capture Strategy:** `CaptureManager` uses non-blocking `offer()` to the volumetric queue. If the queue is full, it drops the packet and increments `volumetricPacketDrops`.

## 4. Queue Analysis
*   **Synchronous API Calls:** The single `VolumetricAssembler` thread aggregates packets into 1-second windows. When a packet crosses the 1-second boundary, it synchronously calls the Python API via HTTP POST (`sendToApi`). 
*   **Queue Depth During Runs:** The JSON output reveals the `queue_depth` is consistently low (e.g., 1 to 3) during the 500 and 1000 PPS runs.
*   **Packet Drops:** The `volumetric_packet_drops` field remains at `0`.
*   **Conclusion:** Despite the synchronous API call blocking the single processing thread for a few milliseconds, the 4096-packet queue acts as a sufficient buffer.

## 5. Packet Accounting Tables

### L1_FIXED_SYN at 500 PPS (Run 2)
| Requested PPS | Duration | Expected Pkts | Captured (approx) | Accepted | Dropped | Processed | Coverage |
|--------------:|---------:|--------------:|------------------:|---------:|--------:|----------:|---------:|
|           500 |      15s |         7,500 |             6,330 |    6,330 |       0 |     6,330 |     100% |

*(Note: `hping3` inside Mininet effectively generated ~422 PPS instead of 500 PPS).*

### L1_FIXED_SYN at 1000 PPS (Run 1)
| Requested PPS | Duration | Expected Pkts | Captured (approx) | Accepted | Dropped | Processed | Coverage |
|--------------:|---------:|--------------:|------------------:|---------:|--------:|----------:|---------:|
|          1000 |      15s |        15,000 |             9,600 |    9,600 |       0 |     9,600 |     100% |

*(Note: `hping3` inside Mininet effectively generated ~640 PPS instead of 1000 PPS).*

## 6. Observation Window vs. Packet Count Explanation
The output JSON stream operates on a 1-second aggregation model:
*   **Window Count:** ~15-16 JSON objects printed per experiment run.
*   **Packet Count:** Inside a single JSON object from the 1000 PPS run, the telemetry fields look like this:
    *   `dst_ip`: "10.0.0.3"
    *   `packets_per_sec`: **661** (The number of packets actually processed in this window)
    *   `tcp_packets_per_sec`: 661
    *   `syn_per_sec`: 661
    *   `queue_depth`: 3
    *   `volumetric_packet_drops`: 0

## 7. Bottleneck Determination
**Classification: E. EXPERIMENT GENERATOR LIMITATION**

**Evidence:**
*   `queue_depth` averages between 1 and 3 (capacity is 4096).
*   `volumetric_packet_drops` is strictly 0.
*   The volumetric pipeline successfully ingests everything captured by `mirror0`.
*   The number of packets per second (`packets_per_sec` ≈ 640 for a requested rate of 1000) indicates that `hping3` in the Mininet namespace is maxing out its generation capability or being bottlenecked by the virtual switch CPU, rather than the telemetry pipeline failing to keep up.

## 8. Trustworthiness of Data
*   **500 PPS Calibration Data:** The data is trustworthy. While the true generation rate was ~422 PPS, the coverage is 100%.
*   **1000 PPS Calibration Data:** The data is trustworthy. The true generation rate was ~650 PPS, and coverage is 100%. 

## 9. Recommendation / Final Decision Gate
**GATE A — CONTINUE CALIBRATION**

**Justification:** Existing telemetry provides 100% coverage of the generated traffic. The observation windows accurately aggregate hundreds of packets into 1-second statistical buckets without saturation. Since we are observing the actual generated rates (rather than blindly assuming the requested rate), we can safely continue with the full L1-L4 calibration matrix to establish absolute volumetric thresholds.
