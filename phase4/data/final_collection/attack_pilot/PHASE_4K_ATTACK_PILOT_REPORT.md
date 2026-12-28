# Phase 4K Attack Pilot Report

## 1. Source Provenance & Conversion
- **Mirai** (Mirai_pcap.pcap)
  - Source SHA-256: `3bebe40dbf24546be36880f89908e315f8f858c8256aa00de0b3bbab8c3c69e6`
  - Temp TCPDump PCAP SHA-256: `8e2e62e81b581e6c83ce8ba92e853fcd3a92a7795d76aed8f05c399cf1fa6247`
  - Original was strictly untouched and verified after deletion.
- **SSDP Flood** (SSDP_Flood_pcap.pcap)
  - Source SHA-256: `4431be9bd530bbe06451c421275f2e27ceb0c1e7e2d92eded895ec3451e154b2`
  - Temp TCPDump PCAP SHA-256: `966e604e54509d11e6ec70d2a220dedaa0ddb8bd446944cbbcfc7ec5aa22eca5`
  - Original was strictly untouched and verified after deletion.
- **SSL Renegotiation** (SSL_Renegotiation_pcap.pcap)
  - Source SHA-256: `067da575fce70ffb3490dbf541e50881590131f7412c8d5feb499f3e85ffddc4`
  - Temp TCPDump PCAP SHA-256: `0e4f8112087d512253768aa4a446969d46d5b764838c01e4a06ca92e74b67bc9`
  - Original was strictly untouched and verified after deletion.
- **SYN DoS / Flood** (SYN_DoS_pcap.pcap)
  - Source SHA-256: `98a988f50e5e1a25c43e6275e3fe5ef682737252705315c1ae185735cd19eb1e`
  - Temp TCPDump PCAP SHA-256: `ff460a67cced68027137f113cb6f4d77f7be6befcb1b673e70d94c337b555c84`
  - Original was strictly untouched and verified after deletion.

## 2. Extraction & Validation Statistics
| Family | Status | RAW Pkts | Valid Rows | Dropped | RAW=V+D | 40 Feat | NaNs | N=1 | N>=2 | Protocols |
|--------|--------|----------|------------|---------|---------|---------|------|-----|------|-----------|
| Mirai | PASS | 20000 | 18320 | 1680 | True | 40 | 0 | 3551 | 14769 | {17.0: 10400, 1.0: 4452, 6.0: 3355, 58.0: 111, 2.0: 2} |
| SSDP Flood | FAIL (Expected purely UDP) | 20000 | 19992 | 8 | True | 40 | 0 | 17 | 19975 | {17.0: 15335, 6.0: 4640, 1.0: 17} |
| SSL Renegotiation | FAIL (Expected purely TCP) | 20000 | 19992 | 8 | True | 40 | 0 | 12 | 19980 | {17.0: 15919, 6.0: 4059, 1.0: 14} |
| SYN DoS / Flood | FAIL (Expected purely TCP) | 20000 | 19996 | 4 | True | 40 | 0 | 17 | 19979 | {17.0: 14347, 6.0: 5649} |
