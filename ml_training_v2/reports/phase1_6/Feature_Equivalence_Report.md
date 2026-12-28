# Phase 1.6: Feature Equivalence Audit

## Schema Families Detected
### Family 1 (79 columns)
- **Files:** 8 files (e.g. `Tuesday-WorkingHours.pcap_ISCX.csv`)
### Family 2 (80 columns)
- **Files:** 9 files (e.g. `Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv`)
### Family 3 (84 columns)
- **Files:** 1 files (e.g. `Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv`)

## Family Equivalence Comparison
*(Comparing the two largest families)*

**Family 2** vs **Family 1**

- **Equivalent Features:** 61
- **Unique to Family 2:** 19 (pkt_size_avg, totlen_bwd_pkts, fwd_seg_size_min, bwd_pkts_b_avg, bwd_seg_size_avg, fwd_seg_size_avg, pkt_len_min, totlen_fwd_pkts, init_fwd_win_byts, timestamp, fwd_pkts_b_avg, fwd_byts_b_avg, pkt_len_max, fwd_blk_rate_avg, bwd_byts_b_avg, fwd_act_data_pkts, protocol, bwd_blk_rate_avg, init_bwd_win_byts)
- **Unique to Family 1:** 18 (avg_bwd_seg_size, fwd_header_len_1, min_pkt_len, bwd_avg_bulk_rate, fwd_avg_byts_bulk, fwd_avg_bulk_rate, act_data_pkt_fwd, avg_pkt_size, avg_fwd_seg_size, fwd_avg_pkts_bulk, bwd_avg_byts_bulk, init_win_bytes_forward, tot_len_bwd_pkts, tot_len_fwd_pkts, max_pkt_len, init_win_bytes_backward, bwd_avg_pkts_bulk, min_seg_size_forward)

## Canonical Feature Dictionary
| Semantic ID | Canonical Feature Name | Aliases Discovered |
|---|---|---|
| `ack_flag_cnt` | **ACK Flag Cnt** | ACK Flag Count |
| `act_data_pkt_fwd` | **act_data_pkt_fwd** | *None* |
| `active_max` | **Active Max** | *None* |
| `active_mean` | **Active Mean** | *None* |
| `active_min` | **Active Min** | *None* |
| `active_std` | **Active Std** | *None* |
| `avg_bwd_seg_size` | **Avg Bwd Segment Size** | *None* |
| `avg_fwd_seg_size` | **Avg Fwd Segment Size** | *None* |
| `avg_pkt_size` | **Average Packet Size** | *None* |
| `bwd_avg_bulk_rate` | **Bwd Avg Bulk Rate** | *None* |
| `bwd_avg_byts_bulk` | **Bwd Avg Bytes/Bulk** | *None* |
| `bwd_avg_pkts_bulk` | **Bwd Avg Packets/Bulk** | *None* |
| `bwd_blk_rate_avg` | **Bwd Blk Rate Avg** | *None* |
| `bwd_byts_b_avg` | **Bwd Byts/b Avg** | *None* |
| `bwd_header_len` | **Bwd Header Length** | Bwd Header Len |
| `bwd_iat_max` | **Bwd IAT Max** | *None* |
| `bwd_iat_mean` | **Bwd IAT Mean** | *None* |
| `bwd_iat_min` | **Bwd IAT Min** | *None* |
| `bwd_iat_std` | **Bwd IAT Std** | *None* |
| `bwd_iat_tot` | **Bwd IAT Tot** | Bwd IAT Total |
| `bwd_pkt_len_max` | **Bwd Pkt Len Max** | Bwd Packet Length Max |
| `bwd_pkt_len_mean` | **Bwd Packet Length Mean** | Bwd Pkt Len Mean |
| `bwd_pkt_len_min` | **Bwd Packet Length Min** | Bwd Pkt Len Min |
| `bwd_pkt_len_std` | **Bwd Packet Length Std** | Bwd Pkt Len Std |
| `bwd_pkts_b_avg` | **Bwd Pkts/b Avg** | *None* |
| `bwd_pkts_s` | **Bwd Pkts/s** | Bwd Packets/s |
| `bwd_psh_flags` | **Bwd PSH Flags** | *None* |
| `bwd_seg_size_avg` | **Bwd Seg Size Avg** | *None* |
| `bwd_urg_flags` | **Bwd URG Flags** | *None* |
| `cwe_flag_cnt` | **CWE Flag Count** | *None* |
| `down_up_ratio` | **Down/Up Ratio** | *None* |
| `dst_ip` | **Dst IP** | *None* |
| `dst_port` | **Destination Port** | Dst Port |
| `ece_flag_cnt` | **ECE Flag Count** | ECE Flag Cnt |
| `fin_flag_cnt` | **FIN Flag Cnt** | FIN Flag Count |
| `flow_byts_s` | **Flow Bytes/s** | Flow Byts/s |
| `flow_duration` | **Flow Duration** | *None* |
| `flow_iat_max` | **Flow IAT Max** | *None* |
| `flow_iat_mean` | **Flow IAT Mean** | *None* |
| `flow_iat_min` | **Flow IAT Min** | *None* |
| `flow_iat_std` | **Flow IAT Std** | *None* |
| `flow_id` | **Flow ID** | *None* |
| `flow_pkts_s` | **Flow Pkts/s** | Flow Packets/s |
| `fwd_act_data_pkts` | **Fwd Act Data Pkts** | *None* |
| `fwd_avg_bulk_rate` | **Fwd Avg Bulk Rate** | *None* |
| `fwd_avg_byts_bulk` | **Fwd Avg Bytes/Bulk** | *None* |
| `fwd_avg_pkts_bulk` | **Fwd Avg Packets/Bulk** | *None* |
| `fwd_blk_rate_avg` | **Fwd Blk Rate Avg** | *None* |
| `fwd_byts_b_avg` | **Fwd Byts/b Avg** | *None* |
| `fwd_header_len` | **Fwd Header Len** | Fwd Header Length |
| `fwd_header_len_1` | **Fwd Header Length.1** | *None* |
| `fwd_iat_max` | **Fwd IAT Max** | *None* |
| `fwd_iat_mean` | **Fwd IAT Mean** | *None* |
| `fwd_iat_min` | **Fwd IAT Min** | *None* |
| `fwd_iat_std` | **Fwd IAT Std** | *None* |
| `fwd_iat_tot` | **Fwd IAT Total** | Fwd IAT Tot |
| `fwd_pkt_len_max` | **Fwd Packet Length Max** | Fwd Pkt Len Max |
| `fwd_pkt_len_mean` | **Fwd Packet Length Mean** | Fwd Pkt Len Mean |
| `fwd_pkt_len_min` | **Fwd Packet Length Min** | Fwd Pkt Len Min |
| `fwd_pkt_len_std` | **Fwd Packet Length Std** | Fwd Pkt Len Std |
| `fwd_pkts_b_avg` | **Fwd Pkts/b Avg** | *None* |
| `fwd_pkts_s` | **Fwd Packets/s** | Fwd Pkts/s |
| `fwd_psh_flags` | **Fwd PSH Flags** | *None* |
| `fwd_seg_size_avg` | **Fwd Seg Size Avg** | *None* |
| `fwd_seg_size_min` | **Fwd Seg Size Min** | *None* |
| `fwd_urg_flags` | **Fwd URG Flags** | *None* |
| `idle_max` | **Idle Max** | *None* |
| `idle_mean` | **Idle Mean** | *None* |
| `idle_min` | **Idle Min** | *None* |
| `idle_std` | **Idle Std** | *None* |
| `init_bwd_win_byts` | **Init Bwd Win Byts** | *None* |
| `init_fwd_win_byts` | **Init Fwd Win Byts** | *None* |
| `init_win_bytes_backward` | **Init_Win_bytes_backward** | *None* |
| `init_win_bytes_forward` | **Init_Win_bytes_forward** | *None* |
| `label` | **Label** | *None* |
| `max_pkt_len` | **Max Packet Length** | *None* |
| `min_pkt_len` | **Min Packet Length** | *None* |
| `min_seg_size_forward` | **min_seg_size_forward** | *None* |
| `pkt_len_max` | **Pkt Len Max** | *None* |
| `pkt_len_mean` | **Packet Length Mean** | Pkt Len Mean |
| `pkt_len_min` | **Pkt Len Min** | *None* |
| `pkt_len_std` | **Packet Length Std** | Pkt Len Std |
| `pkt_len_var` | **Pkt Len Var** | Packet Length Variance |
| `pkt_size_avg` | **Pkt Size Avg** | *None* |
| `protocol` | **Protocol** | *None* |
| `psh_flag_cnt` | **PSH Flag Cnt** | PSH Flag Count |
| `rst_flag_cnt` | **RST Flag Cnt** | RST Flag Count |
| `src_ip` | **Src IP** | *None* |
| `src_port` | **Src Port** | *None* |
| `subflow_bwd_byts` | **Subflow Bwd Bytes** | Subflow Bwd Byts |
| `subflow_bwd_pkts` | **Subflow Bwd Pkts** | Subflow Bwd Packets |
| `subflow_fwd_byts` | **Subflow Fwd Bytes** | Subflow Fwd Byts |
| `subflow_fwd_pkts` | **Subflow Fwd Packets** | Subflow Fwd Pkts |
| `syn_flag_cnt` | **SYN Flag Cnt** | SYN Flag Count |
| `timestamp` | **Timestamp** | *None* |
| `tot_bwd_pkts` | **Tot Bwd Pkts** | Total Backward Packets |
| `tot_fwd_pkts` | **Total Fwd Packets** | Tot Fwd Pkts |
| `tot_len_bwd_pkts` | **Total Length of Bwd Packets** | *None* |
| `tot_len_fwd_pkts` | **Total Length of Fwd Packets** | *None* |
| `totlen_bwd_pkts` | **TotLen Bwd Pkts** | *None* |
| `totlen_fwd_pkts` | **TotLen Fwd Pkts** | *None* |
| `urg_flag_cnt` | **URG Flag Count** | URG Flag Cnt |

*Feature mapping dictionary exported to `/home/mahanth-s/sdnproject/ml_training_v2/reports/phase1_6/feature_mapping.json` for use in subsequent phases.*
