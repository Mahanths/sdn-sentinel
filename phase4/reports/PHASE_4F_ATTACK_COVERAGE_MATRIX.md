# Phase 4F Attack Coverage Matrix

| Attack Family | Total PCAP Packets | Eligible ML Flows (≥2 Pkts) | Usefulness for Retraining |
|---|---|---|---|
| OS_Scan | ~1.7M | 65,581 | High (Multi-packet behavioral) |
| Mirai | ~760k | 13,979 | High (Multi-packet behavioral) |
| SSDP_Flood | ~4.0M | 33,691 | Medium (Some multi-packet UDP replies) |
| SYN_DoS | ~2.7M | 727 | Low (Overwhelmingly 1-packet spoofed flows) |
| ARP_MitM | ~2.5M | 107 | Low (Mostly non-IP / 1-packet) |
| Active_Wiretap| ~2.2M | 88 | Low |
| Video_Injection| ~2.4M | 59 | Low |
| Fuzzing | ~2.2M | 30 | Low |
| SSL_Renegotiation| ~2.2M| 420 | Low |
