# Phase 3B Calibration Results

## CALIBRATION EVIDENCE AUDIT — SECOND PASS

### 1. Observation-Window Interpretation
The volumetric pipeline aggregates raw packet metrics into 1-second time buckets. Generating approximately 15–18 observation windows for a 15-second experiment is the expected and correct behavior. The pipeline does not limit processing to 16 packets; rather, it outputs 16 aggregated JSON windows that represent all ingested traffic.

### 2. Volumetric Packet Accounting & Actual Generation Rates
We examined the actual number of packets recorded inside the JSON observation windows versus the requested PPS. 

| Experiment (Rate) | Requested PPS | Expected Pkts (15s) | Processed Pkts (Median) | Coverage of Generated |
|-------------------|--------------:|--------------------:|-----------------------:|----------------------:|
| L1_FIXED_SYN (500)  | 500         | 7,500               | ~414 PPS               | 100%                  |
| L1_FIXED_SYN (1000) | 1000        | 15,000              | ~683 PPS               | 100%                  |
| L1_FIXED_SYN (2000) | 2000        | 30,000              | ~1171 PPS              | 100%                  |
| L2_RANDOM_SYN (500) | 500         | 7,500               | ~403 PPS               | 100%                  |
| L3_UDP (1000)       | 1000        | 15,000              | ~718 PPS               | 100%                  |

**Conclusion:** The traffic generator (`hping3` in Mininet) maxes out around 1100–1200 PPS regardless of the requested rate. However, within the available telemetry accounting, the volumetric pipeline reported zero packet drops and normal observations for the traffic actually generated. The 500 PPS and 1000 PPS tests are **VALID** calibration points for ~400 PPS and ~700 PPS bounds, respectively.

### 3. Queue/Drop Analysis
Inside the raw telemetry, `volumetric_packet_drops` is strictly `0` across all L1, L2, and L3 experiments. The `queue_depth` remained between `0` and `3` (out of a 4096 capacity). All observations were tagged as `OBSERVATION_NORMAL`. The volumetric pipeline handles the generated traffic cleanly without degradation.

### 4. ML-vs-Volumetric Executor Separation
The terminal logs indicate massive task rejections: `pipeline.executor.tasks.rejected: 86992`.
*   **ML Pipeline (FlowAssembler):** Uses a `ThreadPoolExecutor` with 16 threads and a queue size of 2048. When flooded with attack traffic, this queue saturates and triggers an `AbortPolicy`, resulting in the `tasks.rejected` metric.
*   **Volumetric Pipeline (CaptureManager):** Uses a completely separate `SingleThreadExecutor` with a dedicated `ArrayBlockingQueue(4096)`. It processes raw packets independently of the ML flow logic and does not block on ML feature extraction or XGBoost inference.
*   **Conclusion:** The ML executor saturation does **NOT** impact the volumetric telemetry pipeline. They are architecturally isolated.

### 5. L4 HTTP Generator Defect
The L4 baseline experiment is **INVALID**. 
*   The terminal output explicitly stated: `Sent HTTP reqs: 15` for the 10, 25, and 50 PPS runs.
*   The `h1_http_script.py` uses `urllib.request.urlopen` with `timeout=1`. Because the Python HTTP server on `h3` was either unreachable, overwhelmed, or timing out, each request took exactly 1.0 seconds to fail.
*   As a result, the script effectively sent exactly 1 HTTP request per second, regardless of the requested PPS. 
*   This defect means we do not have valid evidence of how legitimate 25 or 50 PPS HTTP traffic appears in the volumetric metrics.

### 6. Distribution Overlap Analysis & Confidence
Because the legitimate HTTP baseline is flawed (effectively capped at 1 request per second due to the timeout bug), we cannot confidently evaluate the overlap or separation margins between a real 50 PPS legitimate traffic spike and a 400 PPS attack.
*   **Attack Profiles (L1–L3):** High confidence. We have accurate, degraded-free envelopes for 400–1200 PPS volumetric attacks.
*   **Legitimate Profile (L4):** Zero confidence for rates > 1 PPS.

### 7. Corrected Security Gate
**GATE B — MORE DATA REQUIRED**

While the attack telemetry is clean and proves the volumetric pipeline is robust, we cannot validate separability thresholds until we generate genuine high-rate legitimate traffic (e.g., actual 50-100 PPS application behavior) and compare the distributions.

### 8. Exact Next Experiment Required
We must fix the L4 baseline generator before proceeding:
1.  Replace the slow, single-threaded `python3 -m http.server` and synchronous `urlopen` loop with a robust HTTP load tester (e.g., `wrk`, `ab`, or asynchronous Python `aiohttp`).
2.  Validate that the load tester can successfully complete 25 and 50 HTTP requests per second between `h1` and `h3` in Mininet.
3.  Re-run the L4 HTTP calibration to establish the true legitimate traffic envelope.
