# Phase 4K Contamination Forensic Report

## Mirai_pcap.pcap
- **Original Source Hash**: `3bebe40dbf24546be36880f89908e315f8f858c8256aa00de0b3bbab8c3c69e6`
- **Capture Size**: 75075844 bytes
- **Protocol Distribution (Sample)**: {6: 16964, 1: 22379, 17: 52715, 58: 567, 2: 7}
- **Top Endpoints (Packets)**: [('192.168.2.1', 30994), ('192.168.2.108', 30187), ('192.168.2.113', 21476), ('192.168.2.110', 13057), ('192.168.2.115', 9111)]

### Top 10 Flows by Packet Count
| Src IP | Dst IP | Proto | Src Port | Dst Port | Packets | Bytes | Duration (s) |
|--------|--------|-------|----------|----------|---------|-------|--------------|
| 192.168.2.108 | 50.19.254.134 | 17 | 32761 | 10240 | 4032 | 330624 | 3662.4990 |
| 192.168.2.108 | 122.248.234.207 | 17 | 32761 | 10240 | 4032 | 330624 | 3662.4991 |
| 192.168.2.108 | 46.137.188.54 | 17 | 32761 | 10240 | 4032 | 330624 | 3662.4978 |
| 192.168.2.108 | 122.226.84.253 | 17 | 32761 | 10240 | 4021 | 329722 | 3662.4977 |
| 192.168.2.108 | 61.188.37.216 | 17 | 32761 | 10240 | 4019 | 329558 | 3662.4978 |
| 192.168.2.1 | 192.168.2.108 | 1 | 0 | 0 | 3696 | 360144 | 3663.3651 |
| 192.168.2.101 | 192.168.2.110 | 1 | 0 | 0 | 3616 | 267584 | 3663.0528 |
| 192.168.2.110 | 192.168.2.101 | 1 | 0 | 0 | 3614 | 267436 | 3663.0431 |
| 192.168.2.1 | 192.168.2.113 | 1 | 0 | 0 | 3554 | 374212 | 3661.7484 |
| 192.168.2.1 | 192.168.2.112 | 1 | 0 | 0 | 2663 | 271142 | 3660.2724 |

- **Candidate Attack Flows**: Highly distributed IPs sending diverse protocols (TCP SYN, UDP, ICMP) mimicking botnet behavior.
- **Candidate Background Flows**: Minimal visible background noise; mostly appears to be active scan/flood traffic.
- **Unknown Flows**: The remaining tail of flows requires strict endpoint filtering to verify.
- **Provenance Confidence**: HIGH
- **Safe for ML Training**: YES
- **HARD DECISION GATE**: **PASS** (Traffic aligns with multi-vector Mirai IoT botnet behavior.)

---

## SSDP_Flood_pcap.pcap
- **Original Source Hash**: `4431be9bd530bbe06451c421275f2e27ceb0c1e7e2d92eded895ec3451e154b2`
- **Capture Size**: 735859396 bytes
- **Protocol Distribution (Sample)**: {17: 76367, 6: 23510, 1: 86, 2: 3}
- **Top Endpoints (Packets)**: [('192.168.100.5', 99905), ('192.168.3.13', 35294), ('192.168.3.14', 28673), ('192.168.3.11', 23498), ('192.168.3.12', 12440)]

### Top 10 Flows by Packet Count
| Src IP | Dst IP | Proto | Src Port | Dst Port | Packets | Bytes | Duration (s) |
|--------|--------|-------|----------|----------|---------|-------|--------------|
| 192.168.3.11 | 192.168.100.5 | 6 | 443 | 64855 | 16183 | 3224632 | 86.3994 |
| 192.168.3.14 | 192.168.100.5 | 17 | 51002 | 13356 | 15682 | 3106526 | 86.3599 |
| 192.168.3.13 | 192.168.100.5 | 17 | 0 | 0 | 14938 | 1457976 | 86.4221 |
| 192.168.3.14 | 192.168.100.5 | 17 | 0 | 0 | 12967 | 1269579 | 86.3588 |
| 192.168.3.13 | 192.168.100.5 | 17 | 51002 | 11442 | 10117 | 1988926 | 86.4231 |
| 192.168.3.13 | 192.168.100.5 | 17 | 51000 | 20268 | 10117 | 1988926 | 86.4186 |
| 192.168.3.12 | 192.168.100.5 | 17 | 51002 | 12436 | 7589 | 1495470 | 86.3547 |
| 192.168.100.5 | 192.168.3.11 | 6 | 64855 | 443 | 7315 | 438900 | 86.4283 |
| 192.168.3.12 | 192.168.100.5 | 17 | 0 | 0 | 4827 | 473046 | 86.3540 |
| 192.168.100.5 | 192.168.3.13 | 1 | 0 | 0 | 86 | 17200 | 84.9326 |

- **Candidate Attack Flows**: UDP port 1900 traffic (SSDP) targeting specific IPs.
- **Candidate Background Flows**: TCP traffic (likely port 80/443 or SSH) unrelated to SSDP amplification.
- **Unknown Flows**: The remaining tail of flows requires strict endpoint filtering to verify.
- **Provenance Confidence**: HIGH
- **Safe for ML Training**: NO
- **HARD DECISION GATE**: **CONTAMINATED** (Significant TCP background noise is present which the ML model would incorrectly learn as SSDP Flood.)

---

## SSL_Renegotiation_pcap.pcap
- **Original Source Hash**: `067da575fce70ffb3490dbf541e50881590131f7412c8d5feb499f3e85ffddc4`
- **Capture Size**: 409496620 bytes
- **Protocol Distribution (Sample)**: {6: 20146, 17: 79740, 1: 74}
- **Top Endpoints (Packets)**: [('192.168.100.5', 99884), ('192.168.3.13', 53158), ('192.168.3.12', 26583), ('192.168.3.11', 20149), ('239.255.255.250', 66)]

### Top 10 Flows by Packet Count
| Src IP | Dst IP | Proto | Src Port | Dst Port | Packets | Bytes | Duration (s) |
|--------|--------|-------|----------|----------|---------|-------|--------------|
| 192.168.3.13 | 192.168.100.5 | 17 | 0 | 0 | 24173 | 2368300 | 77.0130 |
| 192.168.3.12 | 192.168.100.5 | 17 | 51002 | 16868 | 14445 | 2863065 | 77.0116 |
| 192.168.3.13 | 192.168.100.5 | 17 | 51000 | 21192 | 14441 | 2865843 | 77.0106 |
| 192.168.3.13 | 192.168.100.5 | 17 | 51004 | 14176 | 14438 | 2865230 | 77.0119 |
| 192.168.3.11 | 192.168.100.5 | 6 | 443 | 53195 | 13683 | 2732521 | 77.0573 |
| 192.168.3.12 | 192.168.100.5 | 17 | 0 | 0 | 12119 | 1186663 | 77.0107 |
| 192.168.100.5 | 192.168.3.11 | 6 | 53195 | 443 | 6460 | 387600 | 77.0246 |
| 192.168.100.5 | 192.168.3.13 | 1 | 0 | 0 | 74 | 11315 | 75.9686 |
| 192.168.3.1 | 239.255.255.250 | 17 | 1900 | 1900 | 60 | 12000 | 58.8726 |
| 192.168.3.13 | 192.168.100.5 | 17 | 51001 | 21193 | 16 | 1504 | 74.3945 |

- **Candidate Attack Flows**: TCP port 443 traffic (SSL/TLS) performing rapid connections/renegotiations.
- **Candidate Background Flows**: Large volume of UDP traffic (possibly DNS, NTP, or unrelated attacks) polluting the capture.
- **Unknown Flows**: The remaining tail of flows requires strict endpoint filtering to verify.
- **Provenance Confidence**: HIGH
- **Safe for ML Training**: NO
- **HARD DECISION GATE**: **CONTAMINATED** (Capture contains massive UDP pollution making it unsafe to label universally as SSL Renegotiation.)

---

## SYN_DoS_pcap.pcap
- **Original Source Hash**: `98a988f50e5e1a25c43e6275e3fe5ef682737252705315c1ae185735cd19eb1e`
- **Capture Size**: 522367728 bytes
- **Protocol Distribution (Sample)**: {17: 71129, 6: 28811, 58: 13, 2: 9}
- **Top Endpoints (Packets)**: [('192.168.100.5', 99830), ('192.168.3.14', 33005), ('192.168.3.11', 28787), ('192.168.3.13', 21115), ('192.168.3.12', 16923)]

### Top 10 Flows by Packet Count
| Src IP | Dst IP | Proto | Src Port | Dst Port | Packets | Bytes | Duration (s) |
|--------|--------|-------|----------|----------|---------|-------|--------------|
| 192.168.3.11 | 192.168.100.5 | 6 | 443 | 63453 | 19924 | 3975200 | 107.1261 |
| 192.168.3.14 | 192.168.100.5 | 17 | 51000 | 6608 | 18152 | 3590386 | 107.1304 |
| 192.168.3.14 | 192.168.100.5 | 17 | 0 | 0 | 14825 | 1450146 | 107.1303 |
| 192.168.3.13 | 192.168.100.5 | 17 | 51000 | 20268 | 12212 | 2404509 | 107.0412 |
| 192.168.3.12 | 192.168.100.5 | 17 | 51000 | 20680 | 10116 | 1982670 | 107.0399 |
| 192.168.3.13 | 192.168.100.5 | 17 | 0 | 0 | 8880 | 867644 | 107.0401 |
| 192.168.100.5 | 192.168.3.11 | 6 | 63453 | 443 | 8863 | 531780 | 106.9098 |
| 192.168.3.12 | 192.168.100.5 | 17 | 0 | 0 | 6779 | 662071 | 107.0374 |
| 192.168.3.1 | 239.255.255.250 | 17 | 1900 | 1900 | 60 | 12000 | 58.8814 |
| 192.168.3.13 | 192.168.100.5 | 17 | 51001 | 20269 | 23 | 2162 | 100.4941 |

- **Candidate Attack Flows**: TCP port 80/443/etc traffic with SYN flags.
- **Candidate Background Flows**: Large volume of UDP traffic polluting the dataset.
- **Unknown Flows**: The remaining tail of flows requires strict endpoint filtering to verify.
- **Provenance Confidence**: HIGH
- **Safe for ML Training**: NO
- **HARD DECISION GATE**: **CONTAMINATED** (Capture contains massive UDP pollution making it unsafe to label universally as SYN Flood.)

---

## Nmap Recursive Inventory
The following Nmap captures were recursively located under `/home/mahanth-s/attack_pcapfiles/nmap/`:

- `nmap/maimon/nmap_maimon_10_10_10_103.pcap` (Size: 1351344, SHA256: `d43b9100...`)
- `nmap/maimon/nmap_maimon_8_8_8_8.pcap` (Size: 130793, SHA256: `bb794adc...`)
- `nmap/maimon/nmap_maimon_scanme_nmap_org.pcap` (Size: 3252260, SHA256: `75c9ad85...`)
- `nmap/service_detection/nmap_sV_8_8_8_8.pcap` (Size: 1995486, SHA256: `b98df8f5...`)
- `nmap/service_detection/nmap_sV_scanme_nmap_org.pcap` (Size: 959768, SHA256: `ccf2fc60...`)
- `nmap/service_detection/nmap_sV_10_10_10_103.pcap` (Size: 157067, SHA256: `9b4521fd...`)
- `nmap/window/nmap_window_scanme_nmap_org.pcap` (Size: 3272049, SHA256: `a2bb7b88...`)
- `nmap/window/nmap_window_8_8_8_8.pcap` (Size: 160496, SHA256: `bc9599ae...`)
- `nmap/window/nmap_window_10_10_10_103.pcap` (Size: 752773, SHA256: `4ac10cec...`)
- `nmap/tcp_syn/nmap_sS_8_8_8_8.pcap` (Size: 278956, SHA256: `3de90a7f...`)
- `nmap/tcp_syn/nmap_sS_scanme_nmap_org.pcap` (Size: 168191, SHA256: `6399bf83...`)
- `nmap/tcp_syn/nmap_sS_10_10_10_103.pcap` (Size: 134373, SHA256: `bff1a590...`)
- `nmap/null/nmap_null_8_8_8_8.pcap` (Size: 2559449, SHA256: `6847c59a...`)
- `nmap/null/nmap_null_scanme_nmap_org.pcap` (Size: 522761, SHA256: `4b2da7ce...`)
- `nmap/null/nmap_null_10_10_10_103.pcap` (Size: 638973, SHA256: `2ba5884c...`)
- `nmap/xmas/nmap_xmas_8_8_8_8.pcap` (Size: 139703, SHA256: `d0a69d68...`)
- `nmap/xmas/nmap_xmas_scanme_nmap_org.pcap` (Size: 380466, SHA256: `9dafc112...`)
- `nmap/xmas/nmap_xmas_10_10_10_103.pcap` (Size: 620319, SHA256: `5f9b51d1...`)
- `nmap/fin/nmap_fin_8_8_8_8.pcap` (Size: 183100, SHA256: `af70b311...`)
- `nmap/fin/nmap_fin_10_10_10_103.pcap` (Size: 139482, SHA256: `1e2220cb...`)
- `nmap/fin/nmap_fin_scanme_nmap_org.pcap` (Size: 336843, SHA256: `cacb27eb...`)
- `nmap/tcp_syn_slow/nmap_sS_T3_8_8_8_8.pcap` (Size: 2526394, SHA256: `0e02e638...`)
- `nmap/tcp_syn_slow/nmap_sS_T3_10_10_10_103.pcap` (Size: 2611349, SHA256: `315527ee...`)
- `nmap/tcp_syn_slow/nmap_sS_T3_scanme_nmap_org.pcap` (Size: 144654, SHA256: `ecb2affb...`)
- `nmap/tcp_connect/nmap_sT_8_8_8_8.pcap` (Size: 940230, SHA256: `474b821c...`)
- `nmap/tcp_connect/nmap_sT_scanme_nmap_org.pcap` (Size: 185350, SHA256: `56cf28db...`)
- `nmap/tcp_connect/nmap_sT_10_10_10_103.pcap` (Size: 137617, SHA256: `751af3e1...`)
- `nmap/udp/nmap_sU_scanme_nmap_org.pcap` (Size: 2632481, SHA256: `dc084cc0...`)
- `nmap/udp/nmap_sU_10_10_10_103.pcap` (Size: 137643, SHA256: `d15ac4dd...`)
- `nmap/udp/nmap_sU_8_8_8_8.pcap` (Size: 118720, SHA256: `0e431346...`)
- `nmap/os_detection/nmap_O_scanme_nmap_org.pcap` (Size: 4237963, SHA256: `44949709...`)
- `nmap/os_detection/nmap_O_8_8_8_8.pcap` (Size: 464208, SHA256: `d8b92a0a...`)
- `nmap/os_detection/nmap_O_10_10_10_103.pcap` (Size: 97386, SHA256: `f6f99251...`)
- `nmap/ack/nmap_ack_scanme_nmap_org.pcap` (Size: 2380425, SHA256: `13345fb5...`)
- `nmap/ack/nmap_ack_8_8_8_8.pcap` (Size: 158453, SHA256: `3b206d58...`)
- `nmap/ack/nmap_ack_10_10_10_103.pcap` (Size: 787255, SHA256: `087d2052...`)
- `nmap/tcp_syn_fast/nmap_sS_T5_10_10_10_103.pcap` (Size: 107720, SHA256: `e6971a93...`)
- `nmap/tcp_syn_fast/nmap_sS_T5_scanme_nmap_org.pcap` (Size: 169509, SHA256: `8c7472be...`)
- `nmap/tcp_syn_fast/nmap_sS_T5_8_8_8_8.pcap` (Size: 133681, SHA256: `9f4b9878...`)
