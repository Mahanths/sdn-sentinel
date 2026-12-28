## SHAP Values (Python Execution Path)
Base Value (Expected Log Odds): -1.6830168962478638

Top 15 Feature Contributions (Log Odds):
  Init Fwd Win Byts: -1.5172 (Feature Value: -0.0341)
  Fwd Packet Length Max: +1.2675 (Feature Value: -0.1481)
  Fwd Seg Size Min: +1.0571 (Feature Value: 5.5453)
  Bwd IAT Max: -0.3854 (Feature Value: 0.6887)
  Fwd Header Len: +0.3594 (Feature Value: 4.1560)
  Fwd Packets/s: -0.2866 (Feature Value: -0.6150)
  Pkt Size Avg: -0.2819 (Feature Value: 0.1341)
  Pkt Len Min: +0.2731 (Feature Value: 12301.0348)
  Fwd Packet Length Mean: +0.2645 (Feature Value: 801819.0820)
  Fwd Packet Length Min: -0.2498 (Feature Value: 1.6269)
  Fwd Seg Size Avg: -0.2035 (Feature Value: 0.5217)
  Anomaly_Score: -0.1904 (Feature Value: 0.6866)
  Fwd IAT Total: -0.1759 (Feature Value: -0.2271)
  TotLen Bwd Pkts: -0.1574 (Feature Value: -0.0197)
  Subflow Bwd Bytes: -0.1419 (Feature Value: 0.7322)

Sum of SHAP Values: -0.3898
Final Log Odds: -2.0728
Final Probability (Class 1 - ATTACK): 0.1118
Final Probability (Class 0 - BENIGN): 0.8882

===============================

## SHAP Values (Java Execution Path)
Base Value (Expected Log Odds): -1.6830168962478638

Top 15 Feature Contributions (Log Odds):
  Init Fwd Win Byts: -1.7741 (Feature Value: -0.1318)
  Fwd IAT Total: +1.7150 (Feature Value: 0.8137)
  Fwd Packet Length Max: +0.8789 (Feature Value: -0.4305)
  Pkt Len Var: +0.6234 (Feature Value: -0.0079)
  Anomaly_Score: -0.3125 (Feature Value: 0.0207)
  Subflow Fwd Bytes: +0.3083 (Feature Value: -0.0107)
  Fwd Header Len: -0.2890 (Feature Value: 0.0047)
  Fwd Packet Length Min: -0.2676 (Feature Value: 1.6430)
  Fwd Seg Size Min: -0.1882 (Feature Value: 0.0576)
  Fwd Seg Size Avg: -0.1774 (Feature Value: -0.2083)
  Fwd Packet Length Mean: +0.1602 (Feature Value: 1.1338)
  Flow Bytes/s: +0.1442 (Feature Value: -0.0106)
  Bwd Pkts/s: -0.1184 (Feature Value: -0.1678)
  Fwd IAT Max: -0.1122 (Feature Value: -0.3012)
  Packet Length Mean: +0.1074 (Feature Value: 1.1498)

Sum of SHAP Values: +0.6652
Final Log Odds: -1.0178
Final Probability (Class 1 - ATTACK): 0.2655
Final Probability (Class 0 - BENIGN): 0.7345
