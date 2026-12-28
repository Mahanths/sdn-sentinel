# Phase 4F: Dataset Compatibility Report

| Dataset | Classification | Reason |
| :--- | :--- | :--- |
| ARP_MitM_pcap.pcapng | **B (PCAP RECONSTRUCTABLE)** | Raw PCAP format. Must be processed through Python FeatureExtractor to guarantee semantic parity. |
| Active_Wiretap_pcap.pcapng | **B (PCAP RECONSTRUCTABLE)** | Raw PCAP format. Must be processed through Python FeatureExtractor to guarantee semantic parity. |
| Fuzzing_pcap.pcapng | **B (PCAP RECONSTRUCTABLE)** | Raw PCAP format. Must be processed through Python FeatureExtractor to guarantee semantic parity. |
| OS_Scan_pcap.pcapng | **B (PCAP RECONSTRUCTABLE)** | Raw PCAP format. Must be processed through Python FeatureExtractor to guarantee semantic parity. |
| Video_Injection_pcap.pcapng | **B (PCAP RECONSTRUCTABLE)** | Raw PCAP format. Must be processed through Python FeatureExtractor to guarantee semantic parity. |
| SSL_Renegotiation_pcap.pcap | **B (PCAP RECONSTRUCTABLE)** | Raw PCAP format. Must be processed through Python FeatureExtractor to guarantee semantic parity. |
| SYN_DoS_pcap.pcap | **B (PCAP RECONSTRUCTABLE)** | Raw PCAP format. Must be processed through Python FeatureExtractor to guarantee semantic parity. |
| Mirai_pcap.pcap | **B (PCAP RECONSTRUCTABLE)** | Raw PCAP format. Must be processed through Python FeatureExtractor to guarantee semantic parity. |
| SSDP_Flood_pcap.pcap | **B (PCAP RECONSTRUCTABLE)** | Raw PCAP format. Must be processed through Python FeatureExtractor to guarantee semantic parity. |
| cic.csv | **D (NOT SUITABLE)** | Missing 14 features including: fwd packet length mean, flow bytes/s, fwd packet length max... |
| adddosdn_flow_dataset.csv | **D (NOT SUITABLE)** | Only 19 columns present. Impossible to map to 40 V3 features without severe data synthesis. |
| adddosdn_cicflow_dataset.csv | **D (NOT SUITABLE)** | Missing 14 features including: fwd packet length mean, flow bytes/s, fwd packet length max... |
| SDN_Intrusion.csv | **D (NOT SUITABLE)** | Missing 13 features including: pkt len min, pkt len var, fwd seg size avg... |
| TEST-DATA.csv | **D (NOT SUITABLE)** | Only 26 columns present. Impossible to map to 40 V3 features without severe data synthesis. |
| TRAIN-DATA.csv | **D (NOT SUITABLE)** | Only 26 columns present. Impossible to map to 40 V3 features without severe data synthesis. |
| cicddos2019_dataset.csv | **D (NOT SUITABLE)** | Missing 12 features including: pkt len min, pkt len var, fwd seg size avg... |
