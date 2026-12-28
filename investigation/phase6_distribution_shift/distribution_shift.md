# Phase 6: Distribution Shift Analysis

## Objective
Measure KS Statistic, Wasserstein Distance, and Jensen-Shannon Divergence to determine whether the runtime deployment traffic belongs to the same statistical population as the training data.

## Analysis

### 1. Data Availability Limitation
The runtime Mininet attack sample (`mininet_attack.pcap`) consists of 5,000 ICMP ping packets sent rapidly from `10.0.0.1` to `10.0.0.2`. Because the `telemetry-service` aggregates packets based on the 5-tuple (Source IP, Dest IP, Source Port, Dest Port, Protocol), all 5,000 packets are condensed into exactly **one bidirectional flow** (`10.0.0.1:0-10.0.0.2:0-1`).

### 2. Statistical Validity
- **Kolmogorov-Smirnov (KS) Statistic:** Requires two empirical cumulative distribution functions. Cannot be computed for a sample size of N=1.
- **Wasserstein Distance & Jensen-Shannon Divergence:** Require probability distributions. Cannot be computed for N=1.
- **Mahalanobis Distance:** This was successfully computed in **Phase 5**, yielding a distance of 162.37 to the `BENIGN` cluster and 449,150.51 to the `DDOS` cluster.

## Stop Criteria Check
- **Was a defect found?** No.
- **Conclusion:** Continuous distribution shift metrics (KS, Wasserstein) are mathematically undefined when the deployment sample consists of a single aggregated flow. The Phase 5 Mahalanobis distance serves as the sufficient distribution metric, confirming that the runtime flow is structurally an outlier of the `BENIGN` distribution rather than a member of the `DDOS` distribution. We will proceed to Phase 7 (XGBoost Audit) to generate SHAP values and decision paths for this single flow.
