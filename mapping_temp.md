| Model Feature (feature_list_v2.json) | Preprocessor Feature (metadata.json) | Historical CSV Column | Java FeatureExtractor Key | Java Calculation | Match Status |
|--------------------------------------|--------------------------------------|-----------------------|---------------------------|------------------|--------------|
| Flow Duration | Fwd Packet Length Mean | Feature01 | Flow Duration | (double) durationMs * 1000 | ALIAS MATCH |
| Tot Fwd Pkts | Bwd IAT Std | Feature02 | Tot Fwd Pkts | (double) accumulator.getFwdPacketCount() | ALIAS MATCH |
| Tot Bwd Pkts | Flow Bytes/s | Feature03 | Tot Bwd Pkts | (double) accumulator.getBwdPacketCount() | ALIAS MATCH |
| TotLen Fwd Pkts | Pkt Len Min | Feature04 | TotLen Fwd Pkts | (double) accumulator.getFwdTotalBytes() | ALIAS MATCH |
| TotLen Bwd Pkts | Pkt Len Var | Feature05 | TotLen Bwd Pkts | (double) accumulator.getBwdTotalBytes() | ALIAS MATCH |
| Fwd Pkt Len Max | Fwd Seg Size Avg | Feature06 | Fwd Pkt Len Max | (double) accumulator.getFwdPktLenMax() | ALIAS MATCH |
| Fwd Pkt Len Min | Fwd IAT Total | Feature07 | Fwd Pkt Len Min | (double) accumulator.getFwdPktLenMin() | ALIAS MATCH |
| Fwd Pkt Len Mean | Fwd Seg Size Min | Feature08 | Fwd Pkt Len Mean | accumulator.getFwdPktLenMean() | ALIAS MATCH |
| Fwd Pkt Len Std | Fwd IAT Mean | Feature09 | Fwd Pkt Len Std | accumulator.getFwdPktLenStd() | ALIAS MATCH |
| Bwd Pkt Len Max | Fwd Packet Length Max | Feature10 | Fwd Packet Length Max | (double) accumulator.getFwdPktLenMax() | ALIAS MATCH |
| Bwd Pkt Len Min | Fwd Packet Length Std | Feature11 | Fwd Packet Length Std | accumulator.getFwdPktLenStd() | ALIAS MATCH |
| Bwd Pkt Len Mean | Subflow Fwd Packets | Feature12 | Subflow Fwd Packets | (double) accumulator.getFwdPacketCount() | ALIAS MATCH |
| Bwd Pkt Len Std | Pkt Len Max | Feature13 | Bwd Pkt Len Std | accumulator.getBwdPktLenStd() | ALIAS MATCH |
| Flow Byts/s | Fwd IAT Min | Feature14 | Flow Byts/s | durationSec > 0 ? totalBytes / durationSec : 0.0 | ALIAS MATCH |
| Flow Pkts/s | Pkt Size Avg | Feature15 | Flow Pkts/s | durationSec > 0 ? totalPkts / durationSec : 0.0 | ALIAS MATCH |
| Flow IAT Mean | Subflow Bwd Bytes | Feature16 | Subflow Bwd Bytes | (double) accumulator.getBwdTotalBytes() | ALIAS MATCH |
| Flow IAT Std | Fwd IAT Max | Feature17 | Flow IAT Std | accumulator.getFlowIatStd() * 1000 | ALIAS MATCH |
| Flow IAT Max | Flow Pkts/s | Feature18 | Flow Pkts/s | durationSec > 0 ? totalPkts / durationSec : 0.0 | ALIAS MATCH |
| Flow IAT Min | Bwd IAT Max | Feature19 | Flow IAT Min | (double) accumulator.getFlowIatMin() * 1000 | ALIAS MATCH |
| Fwd IAT Tot | Packet Length Mean | Feature20 | Fwd IAT Tot | (double) accumulator.getFwdIatTotal() * 1000 | ALIAS MATCH |
| Fwd IAT Mean | Flow IAT Std | Feature21 | Flow IAT Std | accumulator.getFlowIatStd() * 1000 | ALIAS MATCH |
| Fwd IAT Std | Bwd IAT Tot | Feature22 | Fwd IAT Std | accumulator.getFwdIatStd() * 1000 | ALIAS MATCH |
| Fwd IAT Max | Flow IAT Mean | Feature23 | Flow IAT Mean | accumulator.getFlowIatMean() * 1000 | ALIAS MATCH |
| Fwd IAT Min | Bwd Pkts/s | Feature24 | Fwd IAT Min | (double) accumulator.getFwdIatMin() * 1000 | ALIAS MATCH |
| Bwd IAT Tot | Init Bwd Win Byts | Feature25 | Bwd IAT Tot | (double) accumulator.getBwdIatTotal() * 1000 | ALIAS MATCH |
| Bwd IAT Mean | Bwd Packet Length Mean | Feature26 | Bwd Packet Length Mean | accumulator.getBwdPktLenMean() | ALIAS MATCH |
| Bwd IAT Std | Fwd Packets/s | Feature27 | Bwd IAT Std | accumulator.getBwdIatStd() * 1000 | ALIAS MATCH |
| Bwd IAT Max | Bwd IAT Min | Feature28 | Bwd IAT Max | (double) accumulator.getBwdIatMax() * 1000 | ALIAS MATCH |
| Bwd IAT Min | Init Fwd Win Byts | Feature29 | Bwd IAT Min | (double) accumulator.getBwdIatMin() * 1000 | ALIAS MATCH |
| Fwd PSH Flags | Packet Length Std | Feature30 | Fwd PSH Flags | (double) accumulator.getFwdPshFlags() | ALIAS MATCH |
| Bwd PSH Flags | Bwd Packet Length Std | Feature31 | Bwd Packet Length Std | accumulator.getBwdPktLenStd() | ALIAS MATCH |
| Fwd URG Flags | Subflow Fwd Bytes | Feature32 | Subflow Fwd Bytes | (double) accumulator.getFwdTotalBytes() | ALIAS MATCH |
| Bwd URG Flags | Fwd IAT Std | Feature33 | Fwd IAT Std | accumulator.getFwdIatStd() * 1000 | ALIAS MATCH |
| Fwd Header Len | Fwd Header Len | Feature34 | Fwd Header Len | (double) accumulator.getFwdHeaderLen() | EXACT MATCH |
| Bwd Header Len | Bwd IAT Mean | Feature35 | Bwd IAT Mean | accumulator.getBwdIatMean() * 1000 | ALIAS MATCH |
| Fwd Pkts/s | TotLen Bwd Pkts | Feature36 | TotLen Bwd Pkts | (double) accumulator.getBwdTotalBytes() | ALIAS MATCH |
| Bwd Pkts/s | Bwd Seg Size Avg | Feature37 | Bwd Seg Size Avg | accumulator.getBwdPktLenMean() | ALIAS MATCH |
| Pkt Len Min | Fwd Packet Length Min | Feature38 | Fwd Packet Length Min | (double) accumulator.getFwdPktLenMin() | ALIAS MATCH |
| Pkt Len Max | Bwd Pkt Len Max | Feature39 | Bwd Pkt Len Max | (double) accumulator.getBwdPktLenMax() | ALIAS MATCH |
| Pkt Len Mean | Bwd Packet Length Min | Feature40 | Bwd Packet Length Min | (double) accumulator.getBwdPktLenMin() | ALIAS MATCH |
