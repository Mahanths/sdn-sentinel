# Phase 4F: Dataset Inventory

## PCAPs
| Filename | Size | Packets | Duration (s) | Type |
| :--- | :--- | :--- | :--- | :--- |
| ARP_MitM_pcap.pcapng | 533.81 MB | 2504267 | 1210.56 | PCAP |
| Active_Wiretap_pcap.pcapng | 484.56 MB | 2278689 | 1316.24 | PCAP |
| Fuzzing_pcap.pcapng | 470.12 MB | 2244139 | 1737.21 | PCAP |
| OS_Scan_pcap.pcapng | 317.65 MB | 1697851 | 3132.76 | PCAP |
| Video_Injection_pcap.pcapng | 542.01 MB | 2472401 | 2125.06 | PCAP |
| SSL_Renegotiation_pcap.pcap | 390.53 MB | 2207571 | 2324.06 | PCAP |
| SYN_DoS_pcap.pcap | 498.17 MB | 2771276 | 3169.22 | PCAP |
| Mirai_pcap.pcap | 71.60 MB | 764137 | 7136.91 | PCAP |
| SSDP_Flood_pcap.pcap | 701.77 MB | 4077266 | 2444.12 | PCAP |

## Flow / CSV Datasets
| Filename | Size | Rows | Columns | Label Col | Distinct Labels |
| :--- | :--- | :--- | :--- | :--- | :--- |
| cic.csv | 341.63 MB | 1048575 | 80 | Label | FTP-BruteForce: 193360<br>Benign: 667626<br>SSH-Bruteforce: 187589 |
| adddosdn_flow_dataset.csv | 181.12 MB | 1559778 | 19 | Label_multi | normal: 1160015<br>udp_flood: 131215<br>icmp_flood: 69636<br>syn_flood: 68159<br>ad_syn: 55167<br>ad_slow: 53963<br>ad_udp: 21623 |
| adddosdn_cicflow_dataset.csv | 117.53 MB | 268887 | 86 | Label_multi | udp_flood: 88699<br>ad_syn: 62188<br>syn_flood: 45186<br>normal: 44201<br>icmp_flood: 16028<br>ad_udp: 10618<br>ad_slow: 1967 |
| SDN_Intrusion.csv | 407.08 MB | 1188333 | 80 | None | N/A |
| TEST-DATA.csv | 16.24 MB | 180000 | 26 | label | DDOS_ICMP: 30000<br>DDOS_TCP: 30000<br>DDOS_UDP: 30000<br>NORMAL_ICMP: 30000<br>NORMAL_TCP: 30000<br>NORMAL_UDP: 30000 |
| TRAIN-DATA.csv | 37.90 MB | 420000 | 26 | label | DDOS_ICMP: 70000<br>DDOS_TCP: 70000<br>DDOS_UDP: 70000<br>NORMAL_ICMP: 70000<br>NORMAL_TCP: 70000<br>NORMAL_UDP: 70000 |
| cicddos2019_dataset.csv | 147.50 MB | 431371 | 80 | Label | Syn: 49373<br>Benign: 97831<br>UDP: 18090<br>Portmap: 685<br>NetBIOS: 644<br>MSSQL: 8523<br>UDPLag: 55<br>TFTP: 98917<br>UDP-lag: 8872<br>DrDoS_DNS: 3669<br>LDAP: 1906<br>WebDDoS: 51<br>DrDoS_UDP: 10420<br>DrDoS_MSSQL: 6212<br>DrDoS_NTP: 121368<br>DrDoS_SNMP: 2717<br>DrDoS_LDAP: 1440<br>DrDoS_NetBIOS: 598 |
