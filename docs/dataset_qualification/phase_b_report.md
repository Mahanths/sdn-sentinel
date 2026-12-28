# Phase B Execution Report (Feature Mapping and Semantic Validation)

> **Dataset Qualification Framework – Phase B**

## 1. Compatibility Summary
- **Fully Compatible**: 21 datasets (Eligible for qualification)
- **Partially Compatible**: 1 datasets (Retained for future feature engineering)
- **Incompatible**: 4 datasets (Excluded from training pool)

## 2. Dataset Mapping Details
| Dataset ID | Name | Mapped / 40 | Exact | Synonym | Derived | Missing | Compatibility |
|---|---|---|---|---|---|---|---|
| DS-0001 | Friday-02-03-2018_TrafficForML_CICFlowMeter | 40 | 17 | 23 | 0 | 0 | Fully Compatible |
| DS-0002 | Friday-16-02-2018_TrafficForML_CICFlowMeter | 40 | 17 | 23 | 0 | 0 | Fully Compatible |
| DS-0003 | Friday-23-02-2018_TrafficForML_CICFlowMeter | 40 | 17 | 23 | 0 | 0 | Fully Compatible |
| DS-0004 | Friday-WorkingHours-Afternoon-DDos.pcap_ISCX | 40 | 40 | 0 | 0 | 0 | Fully Compatible |
| DS-0005 | Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX | 40 | 40 | 0 | 0 | 0 | Fully Compatible |
| DS-0006 | Friday-WorkingHours-Morning.pcap_ISCX | 40 | 40 | 0 | 0 | 0 | Fully Compatible |
| DS-0007 | Monday-WorkingHours.pcap_ISCX | 40 | 40 | 0 | 0 | 0 | Fully Compatible |
| DS-0008 | Thuesday-20-02-2018_TrafficForML_CICFlowMeter | 40 | 17 | 23 | 0 | 0 | Fully Compatible |
| DS-0009 | Thursday-01-03-2018_TrafficForML_CICFlowMeter | 40 | 17 | 23 | 0 | 0 | Fully Compatible |
| DS-0010 | Thursday-15-02-2018_TrafficForML_CICFlowMeter | 40 | 17 | 23 | 0 | 0 | Fully Compatible |
| DS-0011 | Thursday-22-02-2018_TrafficForML_CICFlowMeter | 40 | 17 | 23 | 0 | 0 | Fully Compatible |
| DS-0012 | Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX | 40 | 40 | 0 | 0 | 0 | Fully Compatible |
| DS-0013 | Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX | 40 | 40 | 0 | 0 | 0 | Fully Compatible |
| DS-0014 | Tuesday-WorkingHours.pcap_ISCX | 40 | 40 | 0 | 0 | 0 | Fully Compatible |
| DS-0015 | Wednesday-14-02-2018_TrafficForML_CICFlowMeter | 40 | 17 | 23 | 0 | 0 | Fully Compatible |
| DS-0016 | Wednesday-21-02-2018_TrafficForML_CICFlowMeter | 40 | 17 | 23 | 0 | 0 | Fully Compatible |
| DS-0017 | Wednesday-28-02-2018_TrafficForML_CICFlowMeter | 40 | 17 | 23 | 0 | 0 | Fully Compatible |
| DS-0018 | Wednesday-workingHours.pcap_ISCX | 40 | 40 | 0 | 0 | 0 | Fully Compatible |
| DS-0019 | SDN_Intrusion | 40 | 40 | 0 | 0 | 0 | Fully Compatible |
| DS-0020 | TEST-DATA | 3 | 0 | 0 | 3 | 37 | Incompatible |
| DS-0021 | TRAIN-DATA | 3 | 0 | 0 | 3 | 37 | Incompatible |
| DS-0022 | adddosdn_cicflow_dataset | 40 | 0 | 40 | 0 | 0 | Fully Compatible |
| DS-0023 | adddosdn_flow_dataset | 5 | 0 | 3 | 2 | 35 | Incompatible |
| DS-0024 | adddosdn_packet_dataset | 3 | 0 | 0 | 3 | 37 | Incompatible |
| DS-0025 | cic | 40 | 17 | 23 | 0 | 0 | Fully Compatible |
| DS-0026 | cicddos2019_dataset | 36 | 36 | 0 | 0 | 4 | Partially Compatible |

## 3. Top Missing Features Across Datasets
| Feature | Missing Count |
|---|---|
| Total Length of Fwd Packets | 5 |
| Total Length of Bwd Packets | 5 |
| Min Packet Length | 5 |
| Max Packet Length | 5 |
| Total Fwd Packets | 4 |
| Total Backward Packets | 4 |
| Fwd Packet Length Max | 4 |
| Fwd Packet Length Min | 4 |
| Fwd Packet Length Std | 4 |
| Bwd Packet Length Max | 4 |
