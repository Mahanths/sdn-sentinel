# Phase 1: Dataset Inventory Report

## Executive Summary
Total files processed: 18

## Dataset Table
| File | Dataset | Size (MB) | Rows | Cols | Missing | Infinite | Labels |
|---|---|---|---|---|---|---|---|
| Tuesday-WorkingHours.pcap_ISCX.csv | CICIDS2018 | 128.82 | 445909 | 79 | 201 | 327 | BENIGN, FTP-Patator, SSH-Pa... |
| Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv | CICIDS2018 | 199.56 | 613104 | 80 | 4041 | 0 | Benign, Label, Infilteration |
| Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv | CICIDS2018 | 73.34 | 286467 | 79 | 15 | 727 | BENIGN, PortScan |
| Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv | CICIDS2018 | 79.25 | 288602 | 79 | 18 | 396 | BENIGN, Infiltration |
| Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv | CICIDS2018 | 3867.08 | 7948748 | 84 | 36767 | 82139 | DDoS attacks-LOIC-HTTP, Benign |
| Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv | CICIDS2018 | 102.85 | 331125 | 80 | 1834 | 2388 | Benign, Label, Infilteration |
| Friday-02-03-2018_TrafficForML_CICFlowMeter.csv | CICIDS2018 | 336.04 | 1048575 | 80 | 2558 | 5542 | Bot, Benign |
| Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv | CICIDS2018 | 364.91 | 1048575 | 80 | 3569 | 7651 | Benign, Brute Force -Web, B... |
| Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv | CICIDS2018 | 313.66 | 1048575 | 80 | 0 | 0 | DDOS attack-HOIC, Benign, D... |
| Monday-WorkingHours.pcap_ISCX.csv | CICIDS2018 | 168.73 | 529918 | 79 | 64 | 810 | BENIGN |
| Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv | CICIDS2018 | 49.61 | 170366 | 79 | 20 | 250 | BENIGN, Web Attack � Brute ... |
| Friday-WorkingHours-Morning.pcap_ISCX.csv | CICIDS2018 | 55.62 | 191033 | 79 | 28 | 216 | BENIGN, Bot |
| Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv | CICIDS2018 | 73.55 | 225745 | 79 | 4 | 64 | DDoS, BENIGN |
| Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv | CICIDS2018 | 358.53 | 1048575 | 80 | 4921 | 11133 | Benign, DoS attacks-GoldenE... |
| Friday-23-02-2018_TrafficForML_CICFlowMeter.csv | CICIDS2018 | 365.11 | 1048575 | 80 | 3754 | 7662 | Benign, Brute Force -Web, B... |
| Friday-16-02-2018_TrafficForML_CICFlowMeter.csv | CICIDS2018 | 318.26 | 1048575 | 80 | 0 | 0 | DoS attacks-SlowHTTPTest, D... |
| Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv | CICIDS2018 | 341.63 | 1048575 | 80 | 2277 | 5371 | FTP-BruteForce, Benign, SSH... |
| Wednesday-workingHours.pcap_ISCX.csv | CICIDS2018 | 214.74 | 692703 | 79 | 1008 | 1586 | BENIGN, DoS Hulk, DoS slowl... |

## Label Summary (Aggregate)
| Label | Total Flows |
|---|---|
| Benign | 13484708 |
| BENIGN | 2273097 |
| DDOS attack-HOIC | 686012 |
| DDoS attacks-LOIC-HTTP | 576191 |
| DoS attacks-Hulk | 461912 |
| Bot | 288157 |
| DoS Hulk | 231073 |
| FTP-BruteForce | 193360 |
| SSH-Bruteforce | 187589 |
| Infilteration | 161934 |
| PortScan | 158930 |
| DoS attacks-SlowHTTPTest | 139890 |
| DDoS | 128027 |
| DoS attacks-GoldenEye | 41508 |
| DoS attacks-Slowloris | 10990 |
| DoS GoldenEye | 10293 |
| FTP-Patator | 7938 |
| SSH-Patator | 5897 |
| DoS slowloris | 5796 |
| DoS Slowhttptest | 5499 |
| DDOS attack-LOIC-UDP | 1730 |
| Web Attack � Brute Force | 1507 |
| Web Attack � XSS | 652 |
| Brute Force -Web | 611 |
| Brute Force -XSS | 230 |
| SQL Injection | 87 |
| Label | 59 |
| Infiltration | 36 |
| Web Attack � Sql Injection | 21 |
| Heartbleed | 11 |

## Files Requiring Investigation
- **Tuesday-WorkingHours.pcap_ISCX.csv**
  - Missing Values: 201
  - Infinite Values: 327
- **Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv**
  - Missing Values: 4041
- **Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv**
  - Missing Values: 15
  - Infinite Values: 727
- **Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv**
  - Missing Values: 18
  - Infinite Values: 396
- **Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv**
  - Missing Values: 36767
  - Infinite Values: 82139
- **Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv**
  - Missing Values: 1834
  - Infinite Values: 2388
- **Friday-02-03-2018_TrafficForML_CICFlowMeter.csv**
  - Missing Values: 2558
  - Infinite Values: 5542
- **Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv**
  - Missing Values: 3569
  - Infinite Values: 7651
- **Monday-WorkingHours.pcap_ISCX.csv**
  - Missing Values: 64
  - Infinite Values: 810
- **Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv**
  - Missing Values: 20
  - Infinite Values: 250
- **Friday-WorkingHours-Morning.pcap_ISCX.csv**
  - Missing Values: 28
  - Infinite Values: 216
- **Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv**
  - Missing Values: 4
  - Infinite Values: 64
- **Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv**
  - Missing Values: 4921
  - Infinite Values: 11133
- **Friday-23-02-2018_TrafficForML_CICFlowMeter.csv**
  - Missing Values: 3754
  - Infinite Values: 7662
- **Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv**
  - Missing Values: 2277
  - Infinite Values: 5371
- **Wednesday-workingHours.pcap_ISCX.csv**
  - Missing Values: 1008
  - Infinite Values: 1586

