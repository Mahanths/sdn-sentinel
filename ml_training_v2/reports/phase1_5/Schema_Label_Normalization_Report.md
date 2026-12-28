# Phase 1.5: Schema and Label Normalization Audit

## Schema Comparison
*(Reference schema chosen by majority vote)*

| File | Columns | Extra Columns | Missing Columns | Order Mismatch |
|---|---|---|---|---|
| Tuesday-WorkingHours.pcap_ISCX.csv | 79 | Total Fwd Packets, Total Length of Fwd Packets, Bwd Avg Packets/Bulk, Avg Bwd Segment Size, Bwd Packet Length Max, URG Flag Count, Packet Length Variance, Fwd Packet Length Min, Min Packet Length, Init_Win_bytes_forward, Bwd Packet Length Min, Subflow Fwd Bytes, Fwd Avg Bytes/Bulk, Bwd Avg Bytes/Bulk, Fwd Packets/s, Subflow Bwd Packets, Fwd Avg Packets/Bulk, min_seg_size_forward, Bwd Packet Length Std, Init_Win_bytes_backward, Subflow Fwd Packets, Packet Length Std, ACK Flag Count, Fwd Packet Length Mean, Destination Port, Bwd Packet Length Mean, Bwd Packets/s, Subflow Bwd Bytes, Bwd Header Length, Average Packet Size, Fwd IAT Total, Fwd Header Length, Avg Fwd Segment Size, act_data_pkt_fwd, SYN Flag Count, Fwd Header Length.1, Max Packet Length, FIN Flag Count, Bwd Avg Bulk Rate, Fwd Avg Bulk Rate, Bwd IAT Total, Fwd Packet Length Max, Flow Bytes/s, Fwd Packet Length Std, Total Backward Packets, Flow Packets/s, RST Flag Count, Packet Length Mean, Total Length of Bwd Packets, PSH Flag Count, ECE Flag Count | Bwd Pkts/s, Bwd IAT Tot, Flow Pkts/s, Pkt Len Min, Pkt Size Avg, Tot Fwd Pkts, Timestamp, Bwd Pkt Len Mean, Bwd Byts/b Avg, Fwd Header Len, Fwd Act Data Pkts, Protocol, RST Flag Cnt, Subflow Fwd Byts, Fwd Byts/b Avg, FIN Flag Cnt, Tot Bwd Pkts, ECE Flag Cnt, URG Flag Cnt, Pkt Len Max, Bwd Pkt Len Max, Subflow Bwd Pkts, Fwd Blk Rate Avg, Bwd Pkt Len Min, Subflow Bwd Byts, Bwd Seg Size Avg, Fwd Seg Size Min, Bwd Header Len, Fwd Pkt Len Std, Fwd Seg Size Avg, SYN Flag Cnt, Bwd Blk Rate Avg, Init Bwd Win Byts, Flow Byts/s, Bwd Pkts/b Avg, PSH Flag Cnt, Dst Port, ACK Flag Cnt, Fwd Pkts/s, Pkt Len Var, TotLen Fwd Pkts, Fwd Pkt Len Min, TotLen Bwd Pkts, Subflow Fwd Pkts, Fwd Pkt Len Max, Bwd Pkt Len Std, Pkt Len Std, Fwd IAT Tot, Pkt Len Mean, Fwd Pkts/b Avg, Fwd Pkt Len Mean, Init Fwd Win Byts | False |
| Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv | 80 | None | None | False |
| Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv | 79 | Total Fwd Packets, Total Length of Fwd Packets, Bwd Avg Packets/Bulk, Avg Bwd Segment Size, Bwd Packet Length Max, URG Flag Count, Packet Length Variance, Fwd Packet Length Min, Min Packet Length, Init_Win_bytes_forward, Bwd Packet Length Min, Subflow Fwd Bytes, Fwd Avg Bytes/Bulk, Bwd Avg Bytes/Bulk, Fwd Packets/s, Subflow Bwd Packets, Fwd Avg Packets/Bulk, min_seg_size_forward, Bwd Packet Length Std, Init_Win_bytes_backward, Subflow Fwd Packets, Packet Length Std, ACK Flag Count, Fwd Packet Length Mean, Destination Port, Bwd Packet Length Mean, Bwd Packets/s, Subflow Bwd Bytes, Bwd Header Length, Average Packet Size, Fwd IAT Total, Fwd Header Length, Avg Fwd Segment Size, act_data_pkt_fwd, SYN Flag Count, Fwd Header Length.1, Max Packet Length, FIN Flag Count, Bwd Avg Bulk Rate, Fwd Avg Bulk Rate, Bwd IAT Total, Fwd Packet Length Max, Flow Bytes/s, Fwd Packet Length Std, Total Backward Packets, Flow Packets/s, RST Flag Count, Packet Length Mean, Total Length of Bwd Packets, PSH Flag Count, ECE Flag Count | Bwd Pkts/s, Bwd IAT Tot, Flow Pkts/s, Pkt Len Min, Pkt Size Avg, Tot Fwd Pkts, Timestamp, Bwd Pkt Len Mean, Bwd Byts/b Avg, Fwd Header Len, Fwd Act Data Pkts, Protocol, RST Flag Cnt, Subflow Fwd Byts, Fwd Byts/b Avg, FIN Flag Cnt, Tot Bwd Pkts, ECE Flag Cnt, URG Flag Cnt, Pkt Len Max, Bwd Pkt Len Max, Subflow Bwd Pkts, Fwd Blk Rate Avg, Bwd Pkt Len Min, Subflow Bwd Byts, Bwd Seg Size Avg, Fwd Seg Size Min, Bwd Header Len, Fwd Pkt Len Std, Fwd Seg Size Avg, SYN Flag Cnt, Bwd Blk Rate Avg, Init Bwd Win Byts, Flow Byts/s, Bwd Pkts/b Avg, PSH Flag Cnt, Dst Port, ACK Flag Cnt, Fwd Pkts/s, Pkt Len Var, TotLen Fwd Pkts, Fwd Pkt Len Min, TotLen Bwd Pkts, Subflow Fwd Pkts, Fwd Pkt Len Max, Bwd Pkt Len Std, Pkt Len Std, Fwd IAT Tot, Pkt Len Mean, Fwd Pkts/b Avg, Fwd Pkt Len Mean, Init Fwd Win Byts | False |
| Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv | 79 | Total Fwd Packets, Total Length of Fwd Packets, Bwd Avg Packets/Bulk, Avg Bwd Segment Size, Bwd Packet Length Max, URG Flag Count, Packet Length Variance, Fwd Packet Length Min, Min Packet Length, Init_Win_bytes_forward, Bwd Packet Length Min, Subflow Fwd Bytes, Fwd Avg Bytes/Bulk, Bwd Avg Bytes/Bulk, Fwd Packets/s, Subflow Bwd Packets, Fwd Avg Packets/Bulk, min_seg_size_forward, Bwd Packet Length Std, Init_Win_bytes_backward, Subflow Fwd Packets, Packet Length Std, ACK Flag Count, Fwd Packet Length Mean, Destination Port, Bwd Packet Length Mean, Bwd Packets/s, Subflow Bwd Bytes, Bwd Header Length, Average Packet Size, Fwd IAT Total, Fwd Header Length, Avg Fwd Segment Size, act_data_pkt_fwd, SYN Flag Count, Fwd Header Length.1, Max Packet Length, FIN Flag Count, Bwd Avg Bulk Rate, Fwd Avg Bulk Rate, Bwd IAT Total, Fwd Packet Length Max, Flow Bytes/s, Fwd Packet Length Std, Total Backward Packets, Flow Packets/s, RST Flag Count, Packet Length Mean, Total Length of Bwd Packets, PSH Flag Count, ECE Flag Count | Bwd Pkts/s, Bwd IAT Tot, Flow Pkts/s, Pkt Len Min, Pkt Size Avg, Tot Fwd Pkts, Timestamp, Bwd Pkt Len Mean, Bwd Byts/b Avg, Fwd Header Len, Fwd Act Data Pkts, Protocol, RST Flag Cnt, Subflow Fwd Byts, Fwd Byts/b Avg, FIN Flag Cnt, Tot Bwd Pkts, ECE Flag Cnt, URG Flag Cnt, Pkt Len Max, Bwd Pkt Len Max, Subflow Bwd Pkts, Fwd Blk Rate Avg, Bwd Pkt Len Min, Subflow Bwd Byts, Bwd Seg Size Avg, Fwd Seg Size Min, Bwd Header Len, Fwd Pkt Len Std, Fwd Seg Size Avg, SYN Flag Cnt, Bwd Blk Rate Avg, Init Bwd Win Byts, Flow Byts/s, Bwd Pkts/b Avg, PSH Flag Cnt, Dst Port, ACK Flag Cnt, Fwd Pkts/s, Pkt Len Var, TotLen Fwd Pkts, Fwd Pkt Len Min, TotLen Bwd Pkts, Subflow Fwd Pkts, Fwd Pkt Len Max, Bwd Pkt Len Std, Pkt Len Std, Fwd IAT Tot, Pkt Len Mean, Fwd Pkts/b Avg, Fwd Pkt Len Mean, Init Fwd Win Byts | False |
| Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv | 84 | Src IP, Flow ID, Src Port, Dst IP | None | False |
| Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv | 80 | None | None | False |
| Friday-02-03-2018_TrafficForML_CICFlowMeter.csv | 80 | None | None | False |
| Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv | 80 | None | None | False |
| Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv | 80 | None | None | False |
| Monday-WorkingHours.pcap_ISCX.csv | 79 | Total Fwd Packets, Total Length of Fwd Packets, Bwd Avg Packets/Bulk, Avg Bwd Segment Size, Bwd Packet Length Max, URG Flag Count, Packet Length Variance, Fwd Packet Length Min, Min Packet Length, Init_Win_bytes_forward, Bwd Packet Length Min, Subflow Fwd Bytes, Fwd Avg Bytes/Bulk, Bwd Avg Bytes/Bulk, Fwd Packets/s, Subflow Bwd Packets, Fwd Avg Packets/Bulk, min_seg_size_forward, Bwd Packet Length Std, Init_Win_bytes_backward, Subflow Fwd Packets, Packet Length Std, ACK Flag Count, Fwd Packet Length Mean, Destination Port, Bwd Packet Length Mean, Bwd Packets/s, Subflow Bwd Bytes, Bwd Header Length, Average Packet Size, Fwd IAT Total, Fwd Header Length, Avg Fwd Segment Size, act_data_pkt_fwd, SYN Flag Count, Fwd Header Length.1, Max Packet Length, FIN Flag Count, Bwd Avg Bulk Rate, Fwd Avg Bulk Rate, Bwd IAT Total, Fwd Packet Length Max, Flow Bytes/s, Fwd Packet Length Std, Total Backward Packets, Flow Packets/s, RST Flag Count, Packet Length Mean, Total Length of Bwd Packets, PSH Flag Count, ECE Flag Count | Bwd Pkts/s, Bwd IAT Tot, Flow Pkts/s, Pkt Len Min, Pkt Size Avg, Tot Fwd Pkts, Timestamp, Bwd Pkt Len Mean, Bwd Byts/b Avg, Fwd Header Len, Fwd Act Data Pkts, Protocol, RST Flag Cnt, Subflow Fwd Byts, Fwd Byts/b Avg, FIN Flag Cnt, Tot Bwd Pkts, ECE Flag Cnt, URG Flag Cnt, Pkt Len Max, Bwd Pkt Len Max, Subflow Bwd Pkts, Fwd Blk Rate Avg, Bwd Pkt Len Min, Subflow Bwd Byts, Bwd Seg Size Avg, Fwd Seg Size Min, Bwd Header Len, Fwd Pkt Len Std, Fwd Seg Size Avg, SYN Flag Cnt, Bwd Blk Rate Avg, Init Bwd Win Byts, Flow Byts/s, Bwd Pkts/b Avg, PSH Flag Cnt, Dst Port, ACK Flag Cnt, Fwd Pkts/s, Pkt Len Var, TotLen Fwd Pkts, Fwd Pkt Len Min, TotLen Bwd Pkts, Subflow Fwd Pkts, Fwd Pkt Len Max, Bwd Pkt Len Std, Pkt Len Std, Fwd IAT Tot, Pkt Len Mean, Fwd Pkts/b Avg, Fwd Pkt Len Mean, Init Fwd Win Byts | False |
| Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv | 79 | Total Fwd Packets, Total Length of Fwd Packets, Bwd Avg Packets/Bulk, Avg Bwd Segment Size, Bwd Packet Length Max, URG Flag Count, Packet Length Variance, Fwd Packet Length Min, Min Packet Length, Init_Win_bytes_forward, Bwd Packet Length Min, Subflow Fwd Bytes, Fwd Avg Bytes/Bulk, Bwd Avg Bytes/Bulk, Fwd Packets/s, Subflow Bwd Packets, Fwd Avg Packets/Bulk, min_seg_size_forward, Bwd Packet Length Std, Init_Win_bytes_backward, Subflow Fwd Packets, Packet Length Std, ACK Flag Count, Fwd Packet Length Mean, Destination Port, Bwd Packet Length Mean, Bwd Packets/s, Subflow Bwd Bytes, Bwd Header Length, Average Packet Size, Fwd IAT Total, Fwd Header Length, Avg Fwd Segment Size, act_data_pkt_fwd, SYN Flag Count, Fwd Header Length.1, Max Packet Length, FIN Flag Count, Bwd Avg Bulk Rate, Fwd Avg Bulk Rate, Bwd IAT Total, Fwd Packet Length Max, Flow Bytes/s, Fwd Packet Length Std, Total Backward Packets, Flow Packets/s, RST Flag Count, Packet Length Mean, Total Length of Bwd Packets, PSH Flag Count, ECE Flag Count | Bwd Pkts/s, Bwd IAT Tot, Flow Pkts/s, Pkt Len Min, Pkt Size Avg, Tot Fwd Pkts, Timestamp, Bwd Pkt Len Mean, Bwd Byts/b Avg, Fwd Header Len, Fwd Act Data Pkts, Protocol, RST Flag Cnt, Subflow Fwd Byts, Fwd Byts/b Avg, FIN Flag Cnt, Tot Bwd Pkts, ECE Flag Cnt, URG Flag Cnt, Pkt Len Max, Bwd Pkt Len Max, Subflow Bwd Pkts, Fwd Blk Rate Avg, Bwd Pkt Len Min, Subflow Bwd Byts, Bwd Seg Size Avg, Fwd Seg Size Min, Bwd Header Len, Fwd Pkt Len Std, Fwd Seg Size Avg, SYN Flag Cnt, Bwd Blk Rate Avg, Init Bwd Win Byts, Flow Byts/s, Bwd Pkts/b Avg, PSH Flag Cnt, Dst Port, ACK Flag Cnt, Fwd Pkts/s, Pkt Len Var, TotLen Fwd Pkts, Fwd Pkt Len Min, TotLen Bwd Pkts, Subflow Fwd Pkts, Fwd Pkt Len Max, Bwd Pkt Len Std, Pkt Len Std, Fwd IAT Tot, Pkt Len Mean, Fwd Pkts/b Avg, Fwd Pkt Len Mean, Init Fwd Win Byts | False |
| Friday-WorkingHours-Morning.pcap_ISCX.csv | 79 | Total Fwd Packets, Total Length of Fwd Packets, Bwd Avg Packets/Bulk, Avg Bwd Segment Size, Bwd Packet Length Max, URG Flag Count, Packet Length Variance, Fwd Packet Length Min, Min Packet Length, Init_Win_bytes_forward, Bwd Packet Length Min, Subflow Fwd Bytes, Fwd Avg Bytes/Bulk, Bwd Avg Bytes/Bulk, Fwd Packets/s, Subflow Bwd Packets, Fwd Avg Packets/Bulk, min_seg_size_forward, Bwd Packet Length Std, Init_Win_bytes_backward, Subflow Fwd Packets, Packet Length Std, ACK Flag Count, Fwd Packet Length Mean, Destination Port, Bwd Packet Length Mean, Bwd Packets/s, Subflow Bwd Bytes, Bwd Header Length, Average Packet Size, Fwd IAT Total, Fwd Header Length, Avg Fwd Segment Size, act_data_pkt_fwd, SYN Flag Count, Fwd Header Length.1, Max Packet Length, FIN Flag Count, Bwd Avg Bulk Rate, Fwd Avg Bulk Rate, Bwd IAT Total, Fwd Packet Length Max, Flow Bytes/s, Fwd Packet Length Std, Total Backward Packets, Flow Packets/s, RST Flag Count, Packet Length Mean, Total Length of Bwd Packets, PSH Flag Count, ECE Flag Count | Bwd Pkts/s, Bwd IAT Tot, Flow Pkts/s, Pkt Len Min, Pkt Size Avg, Tot Fwd Pkts, Timestamp, Bwd Pkt Len Mean, Bwd Byts/b Avg, Fwd Header Len, Fwd Act Data Pkts, Protocol, RST Flag Cnt, Subflow Fwd Byts, Fwd Byts/b Avg, FIN Flag Cnt, Tot Bwd Pkts, ECE Flag Cnt, URG Flag Cnt, Pkt Len Max, Bwd Pkt Len Max, Subflow Bwd Pkts, Fwd Blk Rate Avg, Bwd Pkt Len Min, Subflow Bwd Byts, Bwd Seg Size Avg, Fwd Seg Size Min, Bwd Header Len, Fwd Pkt Len Std, Fwd Seg Size Avg, SYN Flag Cnt, Bwd Blk Rate Avg, Init Bwd Win Byts, Flow Byts/s, Bwd Pkts/b Avg, PSH Flag Cnt, Dst Port, ACK Flag Cnt, Fwd Pkts/s, Pkt Len Var, TotLen Fwd Pkts, Fwd Pkt Len Min, TotLen Bwd Pkts, Subflow Fwd Pkts, Fwd Pkt Len Max, Bwd Pkt Len Std, Pkt Len Std, Fwd IAT Tot, Pkt Len Mean, Fwd Pkts/b Avg, Fwd Pkt Len Mean, Init Fwd Win Byts | False |
| Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv | 79 | Total Fwd Packets, Total Length of Fwd Packets, Bwd Avg Packets/Bulk, Avg Bwd Segment Size, Bwd Packet Length Max, URG Flag Count, Packet Length Variance, Fwd Packet Length Min, Min Packet Length, Init_Win_bytes_forward, Bwd Packet Length Min, Subflow Fwd Bytes, Fwd Avg Bytes/Bulk, Bwd Avg Bytes/Bulk, Fwd Packets/s, Subflow Bwd Packets, Fwd Avg Packets/Bulk, min_seg_size_forward, Bwd Packet Length Std, Init_Win_bytes_backward, Subflow Fwd Packets, Packet Length Std, ACK Flag Count, Fwd Packet Length Mean, Destination Port, Bwd Packet Length Mean, Bwd Packets/s, Subflow Bwd Bytes, Bwd Header Length, Average Packet Size, Fwd IAT Total, Fwd Header Length, Avg Fwd Segment Size, act_data_pkt_fwd, SYN Flag Count, Fwd Header Length.1, Max Packet Length, FIN Flag Count, Bwd Avg Bulk Rate, Fwd Avg Bulk Rate, Bwd IAT Total, Fwd Packet Length Max, Flow Bytes/s, Fwd Packet Length Std, Total Backward Packets, Flow Packets/s, RST Flag Count, Packet Length Mean, Total Length of Bwd Packets, PSH Flag Count, ECE Flag Count | Bwd Pkts/s, Bwd IAT Tot, Flow Pkts/s, Pkt Len Min, Pkt Size Avg, Tot Fwd Pkts, Timestamp, Bwd Pkt Len Mean, Bwd Byts/b Avg, Fwd Header Len, Fwd Act Data Pkts, Protocol, RST Flag Cnt, Subflow Fwd Byts, Fwd Byts/b Avg, FIN Flag Cnt, Tot Bwd Pkts, ECE Flag Cnt, URG Flag Cnt, Pkt Len Max, Bwd Pkt Len Max, Subflow Bwd Pkts, Fwd Blk Rate Avg, Bwd Pkt Len Min, Subflow Bwd Byts, Bwd Seg Size Avg, Fwd Seg Size Min, Bwd Header Len, Fwd Pkt Len Std, Fwd Seg Size Avg, SYN Flag Cnt, Bwd Blk Rate Avg, Init Bwd Win Byts, Flow Byts/s, Bwd Pkts/b Avg, PSH Flag Cnt, Dst Port, ACK Flag Cnt, Fwd Pkts/s, Pkt Len Var, TotLen Fwd Pkts, Fwd Pkt Len Min, TotLen Bwd Pkts, Subflow Fwd Pkts, Fwd Pkt Len Max, Bwd Pkt Len Std, Pkt Len Std, Fwd IAT Tot, Pkt Len Mean, Fwd Pkts/b Avg, Fwd Pkt Len Mean, Init Fwd Win Byts | False |
| Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv | 80 | None | None | False |
| Friday-23-02-2018_TrafficForML_CICFlowMeter.csv | 80 | None | None | False |
| Friday-16-02-2018_TrafficForML_CICFlowMeter.csv | 80 | None | None | False |
| Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv | 80 | None | None | False |
| Wednesday-workingHours.pcap_ISCX.csv | 79 | Total Fwd Packets, Total Length of Fwd Packets, Bwd Avg Packets/Bulk, Avg Bwd Segment Size, Bwd Packet Length Max, URG Flag Count, Packet Length Variance, Fwd Packet Length Min, Min Packet Length, Init_Win_bytes_forward, Bwd Packet Length Min, Subflow Fwd Bytes, Fwd Avg Bytes/Bulk, Bwd Avg Bytes/Bulk, Fwd Packets/s, Subflow Bwd Packets, Fwd Avg Packets/Bulk, min_seg_size_forward, Bwd Packet Length Std, Init_Win_bytes_backward, Subflow Fwd Packets, Packet Length Std, ACK Flag Count, Fwd Packet Length Mean, Destination Port, Bwd Packet Length Mean, Bwd Packets/s, Subflow Bwd Bytes, Bwd Header Length, Average Packet Size, Fwd IAT Total, Fwd Header Length, Avg Fwd Segment Size, act_data_pkt_fwd, SYN Flag Count, Fwd Header Length.1, Max Packet Length, FIN Flag Count, Bwd Avg Bulk Rate, Fwd Avg Bulk Rate, Bwd IAT Total, Fwd Packet Length Max, Flow Bytes/s, Fwd Packet Length Std, Total Backward Packets, Flow Packets/s, RST Flag Count, Packet Length Mean, Total Length of Bwd Packets, PSH Flag Count, ECE Flag Count | Bwd Pkts/s, Bwd IAT Tot, Flow Pkts/s, Pkt Len Min, Pkt Size Avg, Tot Fwd Pkts, Timestamp, Bwd Pkt Len Mean, Bwd Byts/b Avg, Fwd Header Len, Fwd Act Data Pkts, Protocol, RST Flag Cnt, Subflow Fwd Byts, Fwd Byts/b Avg, FIN Flag Cnt, Tot Bwd Pkts, ECE Flag Cnt, URG Flag Cnt, Pkt Len Max, Bwd Pkt Len Max, Subflow Bwd Pkts, Fwd Blk Rate Avg, Bwd Pkt Len Min, Subflow Bwd Byts, Bwd Seg Size Avg, Fwd Seg Size Min, Bwd Header Len, Fwd Pkt Len Std, Fwd Seg Size Avg, SYN Flag Cnt, Bwd Blk Rate Avg, Init Bwd Win Byts, Flow Byts/s, Bwd Pkts/b Avg, PSH Flag Cnt, Dst Port, ACK Flag Cnt, Fwd Pkts/s, Pkt Len Var, TotLen Fwd Pkts, Fwd Pkt Len Min, TotLen Bwd Pkts, Subflow Fwd Pkts, Fwd Pkt Len Max, Bwd Pkt Len Std, Pkt Len Std, Fwd IAT Tot, Pkt Len Mean, Fwd Pkts/b Avg, Fwd Pkt Len Mean, Init Fwd Win Byts | False |

## Label Normalization Candidates
| Original Label | Suggested Canonical Label | Reason |
|---|---|---|
| Web Attack � Brute Force | Web Attack - Brute Force | Encoding fix |
| DoS attacks-Slowloris | DoS Slowloris | Naming consistency |
| DoS attacks-SlowHTTPTest | DoS SlowHTTPTest | Naming consistency |
| Infilteration | Infiltration | Spelling |
| Web Attack � Sql Injection | Web Attack - Sql Injection | Encoding fix |
| Web Attack � XSS | Web Attack - XSS | Encoding fix |
| DoS attacks-Hulk | DoS Hulk | Naming consistency |
| DoS slowloris | DoS Slowloris | Naming consistency |
| DoS attacks-GoldenEye | DoS GoldenEye | Naming consistency |
| DoS Slowhttptest | DoS SlowHTTPTest | Naming consistency |
| Benign | BENIGN | Case normalization |

## Encoding Audit
| File | Problematic Label |
|---|---|
| Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv | Web Attack � Brute Force |
| Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv | Web Attack � Sql Injection |
| Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv | Web Attack � XSS |

## Header Validation (Erroneous 'Label' Rows)
| File | Suspected Header Rows |
|---|---|
| Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv | 33 |
| Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv | 25 |
| Friday-16-02-2018_TrafficForML_CICFlowMeter.csv | 1 |

## Phase 1.5 Summary & Training Readiness
### Reference Schema Identified
- Selected a reference schema of **80 columns**.

### Canonical Label Set Proposed
```
BENIGN
Bot
Brute Force -Web
Brute Force -XSS
DDOS attack-HOIC
DDOS attack-LOIC-UDP
DDoS
DDoS attacks-LOIC-HTTP
DoS GoldenEye
DoS Hulk
DoS SlowHTTPTest
DoS Slowloris
FTP-BruteForce
FTP-Patator
Heartbleed
Infiltration
PortScan
SQL Injection
SSH-Bruteforce
SSH-Patator
Web Attack - Brute Force
Web Attack - Sql Injection
Web Attack - XSS
```

### Critical Issues Discovered
- Schema mismatch across datasets (Severity: Critical)
- Header contamination in data rows (Severity: Critical)
- Encoding corruption in labels (Severity: High)
- Label fragmentation due to casing/spelling (Severity: High)

### Training Status
**❌ Not ready for training**

Phase 1.5 validates that the dataset currently contains fatal inconsistencies. Do not proceed with model training until Phase 2 and subsequent phases confirm how these issues will be handled.
