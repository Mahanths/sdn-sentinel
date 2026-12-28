# Phase 3: Attack Label Verification

**Total Valid Flows Analyzed:** 19,063,686
*(Note: Erroneous header rows like 'Label' have been excluded from these statistics)*

## 1. Global Label Distribution
| Canonical Label | Attack Family | Flows | % of Dataset |
|---|---|---|---|
| **BENIGN** | Normal | 15,757,805 | 82.6588% |
| **DoS Hulk** | DoS | 692,985 | 3.6351% |
| **DDOS attack-HOIC** | DDoS | 686,012 | 3.5985% |
| **DDoS attacks-LOIC-HTTP** | DDoS | 576,191 | 3.0225% |
| **Bot** | Botnet | 288,157 | 1.5115% |
| **FTP-BruteForce** | Brute Force | 193,360 | 1.0143% |
| **SSH-Bruteforce** | Brute Force | 187,589 | 0.9840% |
| **Infiltration** | Infiltration | 161,970 | 0.8496% |
| **PortScan** | Reconnaissance | 158,930 | 0.8337% |
| **DoS SlowHTTPTest** | DoS | 145,389 | 0.7626% |
| **DDoS** | DDoS | 128,027 | 0.6716% |
| **DoS GoldenEye** | DoS | 51,801 | 0.2717% |
| **DoS Slowloris** | DoS | 16,786 | 0.0881% |
| **FTP-Patator** | Brute Force | 7,938 | 0.0416% |
| **SSH-Patator** | Brute Force | 5,897 | 0.0309% |
| **DDOS attack-LOIC-UDP** | DDoS | 1,730 | 0.0091% |
| **Web Attack - Brute Force** | Web Attack | 1,507 | 0.0079% |
| **Web Attack - XSS** | Web Attack | 652 | 0.0034% |
| **Brute Force -Web** | Web Attack | 611 | 0.0032% |
| **Brute Force -XSS** | Web Attack | 230 | 0.0012% |
| **SQL Injection** | Web Attack | 87 | 0.0005% |
| **Web Attack - Sql Injection** | Web Attack | 21 | 0.0001% |
| **Heartbleed** | Exploit | 11 | 0.0001% |

## 2. Attack Family Summary
| Attack Family | Total Flows | % of Dataset |
|---|---|---|
| **Normal** | 15,757,805 | 82.6588% |
| **DDoS** | 1,391,960 | 7.3016% |
| **DoS** | 906,961 | 4.7575% |
| **Brute Force** | 394,784 | 2.0709% |
| **Botnet** | 288,157 | 1.5115% |
| **Infiltration** | 161,970 | 0.8496% |
| **Reconnaissance** | 158,930 | 0.8337% |
| **Web Attack** | 3,108 | 0.0163% |
| **Exploit** | 11 | 0.0001% |

## 3. Dataset Location Mapping
*(Shows which files contain which attacks)*

### BENIGN
- **Total Flows:** 15,757,805
- **Original Aliases Mapped:** BENIGN, Benign
- **Found in Files:**
  - `Friday-02-03-2018_TrafficForML_CICFlowMeter.csv`
  - `Friday-16-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Friday-23-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`
  - `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`
  - `Friday-WorkingHours-Morning.pcap_ISCX.csv`
  - `Monday-WorkingHours.pcap_ISCX.csv`
  - `Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv`
  - `Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv`
  - `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`
  - `Tuesday-WorkingHours.pcap_ISCX.csv`
  - `Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Wednesday-workingHours.pcap_ISCX.csv`

### DoS Hulk
- **Total Flows:** 692,985
- **Original Aliases Mapped:** DoS attacks-Hulk, DoS Hulk
- **Found in Files:**
  - `Friday-16-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Wednesday-workingHours.pcap_ISCX.csv`

### DDOS attack-HOIC
- **Total Flows:** 686,012
- **Original Aliases Mapped:** DDOS attack-HOIC
- **Found in Files:**
  - `Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv`

### DDoS attacks-LOIC-HTTP
- **Total Flows:** 576,191
- **Original Aliases Mapped:** DDoS attacks-LOIC-HTTP
- **Found in Files:**
  - `Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv`

### Bot
- **Total Flows:** 288,157
- **Original Aliases Mapped:** Bot
- **Found in Files:**
  - `Friday-02-03-2018_TrafficForML_CICFlowMeter.csv`
  - `Friday-WorkingHours-Morning.pcap_ISCX.csv`

### FTP-BruteForce
- **Total Flows:** 193,360
- **Original Aliases Mapped:** FTP-BruteForce
- **Found in Files:**
  - `Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`

### SSH-Bruteforce
- **Total Flows:** 187,589
- **Original Aliases Mapped:** SSH-Bruteforce
- **Found in Files:**
  - `Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv`

### Infiltration
- **Total Flows:** 161,970
- **Original Aliases Mapped:** Infiltration, Infilteration
- **Found in Files:**
  - `Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv`
  - `Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv`
  - `Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv`

### PortScan
- **Total Flows:** 158,930
- **Original Aliases Mapped:** PortScan
- **Found in Files:**
  - `Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv`

### DoS SlowHTTPTest
- **Total Flows:** 145,389
- **Original Aliases Mapped:** DoS attacks-SlowHTTPTest, DoS Slowhttptest
- **Found in Files:**
  - `Friday-16-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Wednesday-workingHours.pcap_ISCX.csv`

### DDoS
- **Total Flows:** 128,027
- **Original Aliases Mapped:** DDoS
- **Found in Files:**
  - `Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv`

### DoS GoldenEye
- **Total Flows:** 51,801
- **Original Aliases Mapped:** DoS attacks-GoldenEye, DoS GoldenEye
- **Found in Files:**
  - `Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Wednesday-workingHours.pcap_ISCX.csv`

### DoS Slowloris
- **Total Flows:** 16,786
- **Original Aliases Mapped:** DoS attacks-Slowloris, DoS slowloris
- **Found in Files:**
  - `Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Wednesday-workingHours.pcap_ISCX.csv`

### FTP-Patator
- **Total Flows:** 7,938
- **Original Aliases Mapped:** FTP-Patator
- **Found in Files:**
  - `Tuesday-WorkingHours.pcap_ISCX.csv`

### SSH-Patator
- **Total Flows:** 5,897
- **Original Aliases Mapped:** SSH-Patator
- **Found in Files:**
  - `Tuesday-WorkingHours.pcap_ISCX.csv`

### DDOS attack-LOIC-UDP
- **Total Flows:** 1,730
- **Original Aliases Mapped:** DDOS attack-LOIC-UDP
- **Found in Files:**
  - `Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv`

### Web Attack - Brute Force
- **Total Flows:** 1,507
- **Original Aliases Mapped:** Web Attack � Brute Force
- **Found in Files:**
  - `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`

### Web Attack - XSS
- **Total Flows:** 652
- **Original Aliases Mapped:** Web Attack � XSS
- **Found in Files:**
  - `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`

### Brute Force -Web
- **Total Flows:** 611
- **Original Aliases Mapped:** Brute Force -Web
- **Found in Files:**
  - `Friday-23-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv`

### Brute Force -XSS
- **Total Flows:** 230
- **Original Aliases Mapped:** Brute Force -XSS
- **Found in Files:**
  - `Friday-23-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv`

### SQL Injection
- **Total Flows:** 87
- **Original Aliases Mapped:** SQL Injection
- **Found in Files:**
  - `Friday-23-02-2018_TrafficForML_CICFlowMeter.csv`
  - `Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv`

### Web Attack - Sql Injection
- **Total Flows:** 21
- **Original Aliases Mapped:** Web Attack � Sql Injection
- **Found in Files:**
  - `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv`

### Heartbleed
- **Total Flows:** 11
- **Original Aliases Mapped:** Heartbleed
- **Found in Files:**
  - `Wednesday-workingHours.pcap_ISCX.csv`

## Phase 3 Summary & Readiness Assessment
1. **Class Imbalance:** Normal/BENIGN traffic heavily dominates the dataset. Techniques such as SMOTE, downsampling, or class weighting will be strictly required during model training.
2. **Rare Classes:** Certain attacks (e.g. Heartbleed, SQL Injection, Web Attack variants) have extremely low representation. Isolation Forest and XGBoost may struggle to generalize these attacks without synthetic augmentation or additional datasets.
3. **Cross-dataset Consistency:** The label normalization successfully unified fragmented CICIDS2017 and CICIDS2018 labels into robust attack classes.
