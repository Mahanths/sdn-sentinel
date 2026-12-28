# Phase 5: Dataset Similarity Investigation

## Objective
Determine whether the runtime Mininet attack traffic lies inside, outside, or between known clusters in the `Hybrid_Combined_Scored_v3.parquet` dataset by computing similarity and distance metrics across all classes.

## Analysis

We evaluated the Mininet feature vector against a 250,000-row representative sample of the V3 training dataset. We computed **Cosine Similarity** (directional alignment) and **Mahalanobis Distance** (multidimensional standard deviations from the cluster mean, accounting for covariance).

### 1. Distance Metrics

| Class | Cosine Similarity (1.0 = Match) | Mahalanobis Distance (Lower = Closer) |
|---|---|---|
| **BENIGN** | 0.7987 | **162.37** |
| **INFILTRATION** | 0.8005 | 1,534.87 |
| **BRUTE_FORCE** | 0.7602 | 21,018.30 |
| **BOT** | 0.9187 | 24,067.37 |
| **DDOS** | 0.5762 | 449,150.51 |
| **PORTSCAN** | 0.3535 | 19,886,017.09 |
| **WEB_ATTACK** | 0.7108 | 221,484,343.06 |

### 2. Interpretation
- **Mahalanobis Proximity:** The Mininet runtime flow is approximately 162 standard deviations away from the mathematical center of the `BENIGN` cluster. While 162 is an outlier (which is why the Isolation Forest correctly flags it as anomalous with a 0.68 score), it is **orders of magnitude closer** to the `BENIGN` cluster than to the `DDOS` cluster (449,150 std devs). 
- **Nearest Neighbor Discrepancy:** The previous Phase 0 Nearest Neighbor analysis showed the flow was Euclidean-closer to a specific DDOS point. However, Nearest Neighbor only finds local points. The Mahalanobis distance proves that, relative to the *entire population distributions*, the Mininet flow belongs to the outer shell of the BENIGN distribution.

## Stop Criteria Check
- **Was a defect found?** No. 
- **Conclusion:** The dataset similarity analysis proves that the Mininet traffic is statistically closer to the BENIGN training distribution than any attack distribution. It is technically an outlier of the BENIGN class (detectable by Isolation Forest), but it lacks the structural covariance of real DDOS attacks from the CIC-IDS dataset. We will proceed to Phase 6 (Distribution Shift).
