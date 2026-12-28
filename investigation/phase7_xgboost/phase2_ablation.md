# Phase 2: Feature Sensitivity & LOFO Ablation

## A. Feature Sweep (Continuous)

### Sweep: Init Fwd Win Byts
| Value | P(Attack) | P(Benign) | Predicted |
|-------|-----------|-----------|-----------|
| 0     | 0.1118    | 0.8882    | BENIGN    |
| 8192  | 0.1200    | 0.8800    | BENIGN    |
| 14600 | 0.0859    | 0.9141    | BENIGN    |
| 29200 | 0.4980    | 0.5020    | BENIGN    |
| 65535 | 0.0205    | 0.9795    | BENIGN    |

### Sweep: Fwd Packet Length Max
| Value | P(Attack) | P(Benign) | Predicted |
|-------|-----------|-----------|-----------|
| 0     | 0.1118    | 0.8882    | BENIGN    |
| 64    | 0.0073    | 0.9927    | BENIGN    |
| 128   | 0.0077    | 0.9923    | BENIGN    |
| 512   | 0.0077    | 0.9923    | BENIGN    |
| 1500  | 0.0065    | 0.9935    | BENIGN    |

### Sweep: Fwd Seg Size Min
| Value | P(Attack) | P(Benign) | Predicted |
|-------|-----------|-----------|-----------|
| 0     | 0.0473    | 0.9527    | BENIGN    |
| 20    | 0.0431    | 0.9569    | BENIGN    |
| 32    | 0.0724    | 0.9276    | BENIGN    |
| 64    | 0.1118    | 0.8882    | BENIGN    |

### Sweep: Pkt Size Avg
| Value | P(Attack) | P(Benign) | Predicted |
|-------|-----------|-----------|-----------|
| 0     | 0.1349    | 0.8651    | BENIGN    |
| 64    | 0.1272    | 0.8728    | BENIGN    |
| 128   | 0.2091    | 0.7909    | BENIGN    |
| 512   | 0.1206    | 0.8794    | BENIGN    |
| 1500  | 0.1206    | 0.8794    | BENIGN    |

## B. Leave-One-Feature-Out (LOFO) Ablation

Base P(Attack): 0.1118

| Rank | Feature | ΔP(Attack) | New P(Attack) |
|------|---------|------------|---------------|
| 1    | Init Fwd Win Byts    | +0.3034     | 0.4151        |
| 2    | Fwd Packet Length Max | -0.1044     | 0.0073        |
| 3    | Fwd Header Len       | -0.0856     | 0.0261        |
| 4    | Fwd Seg Size Min     | -0.0686     | 0.0431        |
| 5    | Fwd Packets/s        | -0.0547     | 0.0571        |
| 6    | Anomaly_Score        | +0.0529     | 0.1647        |
| 7    | Bwd IAT Max          | +0.0433     | 0.1550        |
| 8    | Fwd Packet Length Min | -0.0005     | 0.1113        |
| 9    | Pkt Size Avg         | +0.0000     | 0.1118        |
