# Phase H: Runtime Alignment Report

Generated at: 2026-07-24 08:24:04

## Benign Dataset (`Hybrid_Benign_v3.parquet`)
> [!TIP]
> **PASS:** Successfully aligned 40 features.

## Attack Dataset (`Hybrid_Attack_v3.parquet`)
> [!TIP]
> **PASS:** Successfully aligned 40 features.

## Strict Runtime Feature Vector (40 Features)
The datasets have been reordered and locked to match this exact schema derived from `FeatureExtractorImpl.java`:

```text
[00] Flow Duration
[01] Tot Fwd Pkts
[02] Tot Bwd Pkts
[03] TotLen Fwd Pkts
[04] TotLen Bwd Pkts
[05] Fwd Pkt Len Max
[06] Fwd Pkt Len Min
[07] Fwd Pkt Len Mean
[08] Fwd Pkt Len Std
[09] Bwd Pkt Len Max
[10] Bwd Pkt Len Min
[11] Bwd Pkt Len Mean
[12] Bwd Pkt Len Std
[13] Flow Byts/s
[14] Flow Pkts/s
[15] Flow IAT Mean
[16] Flow IAT Std
[17] Flow IAT Max
[18] Flow IAT Min
[19] Fwd IAT Tot
[20] Fwd IAT Mean
[21] Fwd IAT Std
[22] Fwd IAT Max
[23] Fwd IAT Min
[24] Bwd IAT Tot
[25] Bwd IAT Mean
[26] Bwd IAT Std
[27] Bwd IAT Max
[28] Bwd IAT Min
[29] Fwd PSH Flags
[30] Bwd PSH Flags
[31] Fwd URG Flags
[32] Bwd URG Flags
[33] Fwd Header Len
[34] Bwd Header Len
[35] Fwd Pkts/s
[36] Bwd Pkts/s
[37] Pkt Len Min
[38] Pkt Len Max
[39] Pkt Len Mean
```
