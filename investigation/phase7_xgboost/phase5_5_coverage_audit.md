# Phase 5.5: Runtime Feature Coverage Audit

| Feature | Used During Training | Produced at Runtime | Imputed? | In Top 10? |
|---------|----------------------|---------------------|----------|------------|
| Fwd Packet Length Mean    | Yes                  | Yes                 | No       | No         |
| Bwd IAT Std               | Yes                  | Yes                 | No       | No         |
| Flow Bytes/s              | Yes                  | Yes                 | No       | No         |
| Pkt Len Min               | Yes                  | Yes                 | No       | No         |
| Pkt Len Var               | Yes                  | No                  | Yes      | Yes        |
| Fwd Seg Size Avg          | Yes                  | No                  | Yes      | No         |
| Fwd IAT Total             | Yes                  | Yes                 | No       | No         |
| Fwd Seg Size Min          | Yes                  | No                  | Yes      | Yes        |
| Fwd IAT Mean              | Yes                  | Yes                 | No       | No         |
| Fwd Packet Length Max     | Yes                  | Yes                 | No       | Yes        |
| Fwd Packet Length Std     | Yes                  | Yes                 | No       | Yes        |
| Subflow Fwd Packets       | Yes                  | No                  | Yes      | No         |
| Pkt Len Max               | Yes                  | Yes                 | No       | No         |
| Fwd IAT Min               | Yes                  | Yes                 | No       | No         |
| Pkt Size Avg              | Yes                  | No                  | Yes      | No         |
| Subflow Bwd Bytes         | Yes                  | No                  | Yes      | No         |
| Fwd IAT Max               | Yes                  | Yes                 | No       | No         |
| Flow Pkts/s               | Yes                  | Yes                 | No       | No         |
| Bwd IAT Max               | Yes                  | Yes                 | No       | No         |
| Packet Length Mean        | Yes                  | Yes                 | No       | No         |
| Flow IAT Std              | Yes                  | Yes                 | No       | No         |
| Bwd IAT Tot               | Yes                  | Yes                 | No       | No         |
| Flow IAT Mean             | Yes                  | Yes                 | No       | No         |
| Bwd Pkts/s                | Yes                  | Yes                 | No       | No         |
| Init Bwd Win Byts         | Yes                  | No                  | Yes      | Yes        |
| Bwd Packet Length Mean    | Yes                  | Yes                 | No       | No         |
| Fwd Packets/s             | Yes                  | Yes                 | No       | Yes        |
| Bwd IAT Min               | Yes                  | Yes                 | No       | No         |
| Init Fwd Win Byts         | Yes                  | No                  | Yes      | Yes        |
| Packet Length Std         | Yes                  | No                  | Yes      | No         |
| Bwd Packet Length Std     | Yes                  | Yes                 | No       | Yes        |
| Subflow Fwd Bytes         | Yes                  | No                  | Yes      | No         |
| Fwd IAT Std               | Yes                  | Yes                 | No       | No         |
| Fwd Header Len            | Yes                  | Yes                 | No       | Yes        |
| Bwd IAT Mean              | Yes                  | Yes                 | No       | No         |
| TotLen Bwd Pkts           | Yes                  | Yes                 | No       | Yes        |
| Bwd Seg Size Avg          | Yes                  | No                  | Yes      | No         |
| Fwd Packet Length Min     | Yes                  | Yes                 | No       | No         |
| Bwd Pkt Len Max           | Yes                  | Yes                 | No       | No         |
| Bwd Packet Length Min     | Yes                  | Yes                 | No       | No         |

## Summary Metrics
- **Training Features**: 40
- **Runtime Features Supplied**: 40
- **Imputed Features**: 11
- **Coverage Percentage**: 72.5%

## Impact Analysis
**CRITICAL DEFECT**: The following highly important features are systematically missing at runtime and imputed with benign medians:
- Pkt Len Var
- Fwd Seg Size Min
- Init Bwd Win Byts
- Init Fwd Win Byts
