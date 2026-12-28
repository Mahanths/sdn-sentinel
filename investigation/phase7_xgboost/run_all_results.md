# Phase 1: Anomaly-Score Sensitivity Analysis

WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| Anomaly Score | P(Attack) | P(Benign) | Predicted Class | Decision Margin |
|---------------|-----------|-----------|-----------------|-----------------|
| 0.00          | 0.0006    | 0.9994    | BENIGN          | -0.9989         |
| 0.05          | 0.0011    | 0.9989    | BENIGN          | -0.9978         |
| 0.10          | 0.0010    | 0.9990    | BENIGN          | -0.9980         |
| 0.15          | 0.0009    | 0.9991    | BENIGN          | -0.9982         |
| 0.20          | 0.0011    | 0.9989    | BENIGN          | -0.9978         |
| 0.25          | 0.0019    | 0.9981    | BENIGN          | -0.9961         |
| 0.30          | 0.0021    | 0.9979    | BENIGN          | -0.9959         |
| 0.35          | 0.0016    | 0.9984    | BENIGN          | -0.9968         |
| 0.40          | 0.0016    | 0.9984    | BENIGN          | -0.9968         |
| 0.45          | 0.0016    | 0.9984    | BENIGN          | -0.9968         |
| 0.50          | 0.0016    | 0.9984    | BENIGN          | -0.9968         |
| 0.55          | 0.0018    | 0.9982    | BENIGN          | -0.9963         |
| 0.60          | 0.0018    | 0.9982    | BENIGN          | -0.9963         |
| 0.65          | 0.0018    | 0.9982    | BENIGN          | -0.9963         |
| 0.70          | 0.0018    | 0.9982    | BENIGN          | -0.9963         |
| 0.75          | 0.0018    | 0.9982    | BENIGN          | -0.9963         |
| 0.80          | 0.0018    | 0.9982    | BENIGN          | -0.9963         |
| 0.85          | 0.0018    | 0.9982    | BENIGN          | -0.9963         |
| 0.90          | 0.0018    | 0.9982    | BENIGN          | -0.9963         |
| 0.95          | 0.0018    | 0.9982    | BENIGN          | -0.9963         |
| 1.00          | 0.0018    | 0.9982    | BENIGN          | -0.9963         |

## ASCII Plot: Attack Probability vs Anomaly Score
0.00 |  (0.0006)
0.05 |  (0.0011)
0.10 |  (0.0010)
0.15 |  (0.0009)
0.20 |  (0.0011)
0.25 |  (0.0019)
0.30 |  (0.0021)
0.35 |  (0.0016)
0.40 |  (0.0016)
0.45 |  (0.0016)
0.50 |  (0.0016)
0.55 |  (0.0018)
0.60 |  (0.0018)
0.65 |  (0.0018)
0.70 |  (0.0018)
0.75 |  (0.0018)
0.80 |  (0.0018)
0.85 |  (0.0018)
0.90 |  (0.0018)
0.95 |  (0.0018)
1.00 |  (0.0018)

## Success Criteria Metrics
1. **Maximum ΔP(Attack)**: 0.0015
2. **Prediction Flip Threshold**: None
3. **Sensitivity Classification**: Negligible

# Phase 2: Feature Sensitivity & LOFO Ablation

WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
## A. Feature Sweep (Continuous)

### Sweep: Init Fwd Win Byts (NOT IN JAVA CAPTURE - IMPUTED)
### Sweep: Fwd Pkt Len Max
| Value | P(Attack) | P(Benign) | Predicted |
|-------|-----------|-----------|-----------|
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 0     | 0.1468    | 0.8532    | BENIGN    |
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 64    | 0.0018    | 0.9982    | BENIGN    |
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 128   | 0.0019    | 0.9981    | BENIGN    |
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 512   | 0.0019    | 0.9981    | BENIGN    |
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 1500  | 0.0012    | 0.9988    | BENIGN    |

### Sweep: Fwd Pkts/s
| Value | P(Attack) | P(Benign) | Predicted |
|-------|-----------|-----------|-----------|
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 0     | 0.0029    | 0.9971    | BENIGN    |
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 10    | 0.0017    | 0.9983    | BENIGN    |
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 100   | 0.0018    | 0.9982    | BENIGN    |
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 1000  | 0.0018    | 0.9982    | BENIGN    |

### Sweep: Pkt Len Mean
| Value | P(Attack) | P(Benign) | Predicted |
|-------|-----------|-----------|-----------|
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 0     | 0.0012    | 0.9988    | BENIGN    |
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 64    | 0.0018    | 0.9982    | BENIGN    |
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 128   | 0.0018    | 0.9982    | BENIGN    |
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 512   | 0.0016    | 0.9984    | BENIGN    |
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
| 1500  | 0.0016    | 0.9984    | BENIGN    |

## B. Leave-One-Feature-Out (LOFO) Ablation

WARNING: Missing 10 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
WARNING: Missing 10 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
WARNING: Missing 10 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
WARNING: Missing 11 expected features: ['Pkt Len Var', 'Fwd Seg Size Avg', 'Fwd Seg Size Min', 'Subflow Fwd Packets', 'Pkt Size Avg', 'Subflow Bwd Bytes', 'Init Bwd Win Byts', 'Init Fwd Win Byts', 'Packet Length Std', 'Subflow Fwd Bytes', 'Bwd Seg Size Avg']. Imputing with fitted medians.
Base P(Attack): 0.0018

| Rank | Feature | ΔP(Attack) | New P(Attack) |
|------|---------|------------|---------------|
| 1    | Fwd Packet Length Min | +0.0008     | 0.0027        |
| 2    | Fwd Header Len       | +0.0007     | 0.0025        |
| 3    | Anomaly_Score        | +0.0001     | 0.0019        |
| 4    | Init Fwd Win Byts    | +0.0000     | 0.0018        |
| 5    | Fwd Packet Length Max | +0.0000     | 0.0018        |
| 6    | Fwd Seg Size Min     | +0.0000     | 0.0018        |
| 7    | Pkt Size Avg         | +0.0000     | 0.0018        |
| 8    | Bwd IAT Max          | +0.0000     | 0.0018        |
| 9    | Fwd Packets/s        | +0.0000     | 0.0018        |

# Phase 3: Multiple Real Runtime Attack Evaluation

Available Attack Types: <ArrowStringArray>
['BRUTE_FORCE', 'INFILTRATION', 'PORTSCAN', 'DDOS', 'BOT', 'WEB_ATTACK']
Length: 6, dtype: str

| Attack Type | IF Score | P(Attack) | Prediction |
|-------------|----------|-----------|------------|
