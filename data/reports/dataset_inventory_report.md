# Phase A & B: Dataset Inventory and Label Standardization

Generated at: 2026-07-24 00:56:55

## Dataset: Tuesday-WorkingHours.pcap_ISCX.csv
- **Rows:** 445,909
- **Columns:** 79 (Numeric: 78, Categorical: 1, Time: 0)
- **Memory Footprint:** 288.81 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 201 (0.0006%)
- **Infinite Values:** 327
- **Duplicate Rows (Exact):** 24,065

**Raw Labels:**
  - `BENIGN`: 432,074
  - `FTP-Patator`: 7,938
  - `SSH-Patator`: 5,897

**Standardized Labels:**
  - `BENIGN`: 432,074
  - `BRUTE_FORCE`: 13,835

**Binary Labels:**
  - `BENIGN (0)`: 432,074
  - `ATTACK (1)`: 13,835

---
## Dataset: Wednesday-28-02-2018_TrafficForML_CICFlowMeter.csv
- **Rows:** 613,104
- **Columns:** 80 (Numeric: 0, Categorical: 80, Time: 0)
- **Memory Footprint:** 2444.73 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 4,041 (0.0082%)
- **Infinite Values:** 0
- **Duplicate Rows (Exact):** 6,121

**Raw Labels:**
  - `Benign`: 544,200
  - `Label`: 33
  - `Infilteration`: 68,871

**Standardized Labels:**
  - `BENIGN`: 544,200
  - `UNKNOWN_ATTACK`: 68,904

**Binary Labels:**
  - `BENIGN (0)`: 544,200
  - `ATTACK (1)`: 68,904

---
## Dataset: Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv
- **Rows:** 286,467
- **Columns:** 79 (Numeric: 78, Categorical: 1, Time: 0)
- **Memory Footprint:** 185.80 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 15 (0.0001%)
- **Infinite Values:** 727
- **Duplicate Rows (Exact):** 72,353

**Raw Labels:**
  - `BENIGN`: 127,537
  - `PortScan`: 158,930

**Standardized Labels:**
  - `BENIGN`: 127,537
  - `PORTSCAN`: 158,930

**Binary Labels:**
  - `BENIGN (0)`: 127,537
  - `ATTACK (1)`: 158,930

---
## Dataset: Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv
- **Rows:** 288,602
- **Columns:** 79 (Numeric: 78, Categorical: 1, Time: 0)
- **Memory Footprint:** 186.88 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 18 (0.0001%)
- **Infinite Values:** 396
- **Duplicate Rows (Exact):** 35,630

**Raw Labels:**
  - `BENIGN`: 288,566
  - `Infiltration`: 36

**Standardized Labels:**
  - `BENIGN`: 288,566
  - `INFILTRATION`: 36

**Binary Labels:**
  - `BENIGN (0)`: 288,566
  - `ATTACK (1)`: 36

---
## Dataset: Thuesday-20-02-2018_TrafficForML_CICFlowMeter.csv
- **Rows:** 7,948,748
- **Columns:** 84 (Numeric: 79, Categorical: 5, Time: 0)
- **Memory Footprint:** 7309.24 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 36,767 (0.0055%)
- **Infinite Values:** 82,139
- **Duplicate Rows (Exact):** 2

**Raw Labels:**
  - `DDoS attacks-LOIC-HTTP`: 576,191
  - `Benign`: 7,372,557

**Standardized Labels:**
  - `DDOS`: 576,191
  - `BENIGN`: 7,372,557

**Binary Labels:**
  - `ATTACK (1)`: 576,191
  - `BENIGN (0)`: 7,372,557

---
## Dataset: Thursday-01-03-2018_TrafficForML_CICFlowMeter.csv
- **Rows:** 331,125
- **Columns:** 80 (Numeric: 0, Categorical: 80, Time: 0)
- **Memory Footprint:** 664.11 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 1,834 (0.0069%)
- **Infinite Values:** 2,388
- **Duplicate Rows (Exact):** 92

**Raw Labels:**
  - `Benign`: 238,037
  - `Label`: 25
  - `Infilteration`: 93,063

**Standardized Labels:**
  - `BENIGN`: 238,037
  - `UNKNOWN_ATTACK`: 93,088

**Binary Labels:**
  - `BENIGN (0)`: 238,037
  - `ATTACK (1)`: 93,088

---
## Dataset: Friday-02-03-2018_TrafficForML_CICFlowMeter.csv
- **Rows:** 1,048,575
- **Columns:** 80 (Numeric: 78, Categorical: 2, Time: 0)
- **Memory Footprint:** 746.18 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 2,558 (0.0030%)
- **Infinite Values:** 5,542
- **Duplicate Rows (Exact):** 5,450

**Raw Labels:**
  - `Bot`: 286,191
  - `Benign`: 762,384

**Standardized Labels:**
  - `BOT`: 286,191
  - `BENIGN`: 762,384

**Binary Labels:**
  - `ATTACK (1)`: 286,191
  - `BENIGN (0)`: 762,384

---
## Dataset: Thursday-22-02-2018_TrafficForML_CICFlowMeter.csv
- **Rows:** 1,048,575
- **Columns:** 80 (Numeric: 78, Categorical: 2, Time: 0)
- **Memory Footprint:** 747.00 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 3,569 (0.0043%)
- **Infinite Values:** 7,651
- **Duplicate Rows (Exact):** 3,278

**Raw Labels:**
  - `Benign`: 1,048,213
  - `Brute Force -Web`: 249
  - `Brute Force -XSS`: 79
  - `SQL Injection`: 34

**Standardized Labels:**
  - `BENIGN`: 1,048,213
  - `BRUTE_FORCE`: 328
  - `UNKNOWN_ATTACK`: 34

**Binary Labels:**
  - `BENIGN (0)`: 1,048,213
  - `ATTACK (1)`: 362

---
## Dataset: Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv
- **Rows:** 1,048,575
- **Columns:** 80 (Numeric: 78, Categorical: 2, Time: 0)
- **Memory Footprint:** 753.57 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 0 (0.0000%)
- **Infinite Values:** 0
- **Duplicate Rows (Exact):** 17,557

**Raw Labels:**
  - `DDOS attack-HOIC`: 686,012
  - `Benign`: 360,833
  - `DDOS attack-LOIC-UDP`: 1,730

**Standardized Labels:**
  - `DDOS`: 687,742
  - `BENIGN`: 360,833

**Binary Labels:**
  - `ATTACK (1)`: 687,742
  - `BENIGN (0)`: 360,833

---
## Dataset: Monday-WorkingHours.pcap_ISCX.csv
- **Rows:** 529,918
- **Columns:** 79 (Numeric: 78, Categorical: 1, Time: 0)
- **Memory Footprint:** 343.15 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 64 (0.0002%)
- **Infinite Values:** 810
- **Duplicate Rows (Exact):** 26,935

**Raw Labels:**
  - `BENIGN`: 529,918

**Standardized Labels:**
  - `BENIGN`: 529,918

**Binary Labels:**
  - `BENIGN (0)`: 529,918

---
## Dataset: Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv
- **Rows:** 170,366
- **Columns:** 79 (Numeric: 78, Categorical: 1, Time: 0)
- **Memory Footprint:** 110.43 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 20 (0.0001%)
- **Infinite Values:** 250
- **Duplicate Rows (Exact):** 6,066

**Raw Labels:**
  - `BENIGN`: 168,186
  - `Web Attack � Brute Force`: 1,507
  - `Web Attack � XSS`: 652
  - `Web Attack � Sql Injection`: 21

**Standardized Labels:**
  - `BENIGN`: 168,186
  - `BRUTE_FORCE`: 1,507
  - `WEB_ATTACK`: 673

**Binary Labels:**
  - `BENIGN (0)`: 168,186
  - `ATTACK (1)`: 2,180

---
## Dataset: Friday-WorkingHours-Morning.pcap_ISCX.csv
- **Rows:** 191,033
- **Columns:** 79 (Numeric: 78, Categorical: 1, Time: 0)
- **Memory Footprint:** 123.70 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 28 (0.0002%)
- **Infinite Values:** 216
- **Duplicate Rows (Exact):** 6,888

**Raw Labels:**
  - `BENIGN`: 189,067
  - `Bot`: 1,966

**Standardized Labels:**
  - `BENIGN`: 189,067
  - `BOT`: 1,966

**Binary Labels:**
  - `BENIGN (0)`: 189,067
  - `ATTACK (1)`: 1,966

---
## Dataset: Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv
- **Rows:** 225,745
- **Columns:** 79 (Numeric: 78, Categorical: 1, Time: 0)
- **Memory Footprint:** 145.94 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 4 (0.0000%)
- **Infinite Values:** 64
- **Duplicate Rows (Exact):** 2,633

**Raw Labels:**
  - `DDoS`: 128,027
  - `BENIGN`: 97,718

**Standardized Labels:**
  - `DDOS`: 128,027
  - `BENIGN`: 97,718

**Binary Labels:**
  - `ATTACK (1)`: 128,027
  - `BENIGN (0)`: 97,718

---
## Dataset: Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv
- **Rows:** 1,048,575
- **Columns:** 80 (Numeric: 78, Categorical: 2, Time: 0)
- **Memory Footprint:** 747.75 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 4,921 (0.0059%)
- **Infinite Values:** 11,133
- **Duplicate Rows (Exact):** 2,421

**Raw Labels:**
  - `Benign`: 996,077
  - `DoS attacks-GoldenEye`: 41,508
  - `DoS attacks-Slowloris`: 10,990

**Standardized Labels:**
  - `BENIGN`: 996,077
  - `DOS`: 52,498

**Binary Labels:**
  - `BENIGN (0)`: 996,077
  - `ATTACK (1)`: 52,498

---
## Dataset: Friday-23-02-2018_TrafficForML_CICFlowMeter.csv
- **Rows:** 1,048,575
- **Columns:** 80 (Numeric: 78, Categorical: 2, Time: 0)
- **Memory Footprint:** 747.01 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 3,754 (0.0045%)
- **Infinite Values:** 7,662
- **Duplicate Rows (Exact):** 2,614

**Raw Labels:**
  - `Benign`: 1,048,009
  - `Brute Force -Web`: 362
  - `Brute Force -XSS`: 151
  - `SQL Injection`: 53

**Standardized Labels:**
  - `BENIGN`: 1,048,009
  - `BRUTE_FORCE`: 513
  - `UNKNOWN_ATTACK`: 53

**Binary Labels:**
  - `BENIGN (0)`: 1,048,009
  - `ATTACK (1)`: 566

---
## Dataset: Friday-16-02-2018_TrafficForML_CICFlowMeter.csv
- **Rows:** 1,048,575
- **Columns:** 80 (Numeric: 78, Categorical: 2, Time: 0)
- **Memory Footprint:** 1079.80 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 0 (0.0000%)
- **Infinite Values:** 0
- **Duplicate Rows (Exact):** 147,543

**Raw Labels:**
  - `DoS attacks-SlowHTTPTest`: 139,890
  - `DoS attacks-Hulk`: 461,912
  - `Benign`: 446,772
  - `Label`: 1

**Standardized Labels:**
  - `DOS`: 601,802
  - `BENIGN`: 446,772
  - `UNKNOWN_ATTACK`: 1

**Binary Labels:**
  - `ATTACK (1)`: 601,803
  - `BENIGN (0)`: 446,772

---
## Dataset: Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv
- **Rows:** 1,048,575
- **Columns:** 80 (Numeric: 78, Categorical: 2, Time: 0)
- **Memory Footprint:** 749.91 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 2,277 (0.0027%)
- **Infinite Values:** 5,371
- **Duplicate Rows (Exact):** 225,628

**Raw Labels:**
  - `FTP-BruteForce`: 193,360
  - `Benign`: 667,626
  - `SSH-Bruteforce`: 187,589

**Standardized Labels:**
  - `BRUTE_FORCE`: 380,949
  - `BENIGN`: 667,626

**Binary Labels:**
  - `ATTACK (1)`: 380,949
  - `BENIGN (0)`: 667,626

---
## Dataset: Wednesday-workingHours.pcap_ISCX.csv
- **Rows:** 692,703
- **Columns:** 79 (Numeric: 78, Categorical: 1, Time: 0)
- **Memory Footprint:** 449.16 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 1,008 (0.0018%)
- **Infinite Values:** 1,586
- **Duplicate Rows (Exact):** 81,909

**Raw Labels:**
  - `BENIGN`: 440,031
  - `DoS Hulk`: 231,073
  - `DoS slowloris`: 5,796
  - `DoS Slowhttptest`: 5,499
  - `DoS GoldenEye`: 10,293
  - `Heartbleed`: 11

**Standardized Labels:**
  - `BENIGN`: 440,031
  - `DOS_HULK`: 231,073
  - `DOS_SLOWLORIS`: 5,796
  - `DOS_SLOWHTTPTEST`: 5,499
  - `DOS_GOLDENEYE`: 10,293
  - `HEARTBLEED`: 11

**Binary Labels:**
  - `BENIGN (0)`: 440,031
  - `ATTACK (1)`: 252,672

---
## Dataset: cic.csv
- **Rows:** 1,048,575
- **Columns:** 80 (Numeric: 78, Categorical: 2, Time: 0)
- **Memory Footprint:** 749.91 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 2,277 (0.0027%)
- **Infinite Values:** 5,371
- **Duplicate Rows (Exact):** 225,628

**Raw Labels:**
  - `FTP-BruteForce`: 193,360
  - `Benign`: 667,626
  - `SSH-Bruteforce`: 187,589

**Standardized Labels:**
  - `BRUTE_FORCE`: 380,949
  - `BENIGN`: 667,626

**Binary Labels:**
  - `ATTACK (1)`: 380,949
  - `BENIGN (0)`: 667,626

---
## Dataset: adddosdn_flow_dataset.csv
- **Rows:** 1,559,778
- **Columns:** 19 (Numeric: 18, Categorical: 1, Time: 0)
- **Memory Footprint:** 296.91 MB
- **Label Column:** `Label_multi`
- **Missing Values (NaN):** 6,239,112 (21.0526%)
- **Infinite Values:** 0
- **Duplicate Rows (Exact):** 0

**Raw Labels:**
  - `normal`: 1,160,015
  - `udp_flood`: 131,215
  - `icmp_flood`: 69,636
  - `syn_flood`: 68,159
  - `ad_syn`: 55,167
  - `ad_slow`: 53,963
  - `ad_udp`: 21,623

**Standardized Labels:**
  - `BENIGN`: 1,160,015
  - `UNKNOWN_ATTACK`: 399,763

**Binary Labels:**
  - `BENIGN (0)`: 1,160,015
  - `ATTACK (1)`: 399,763

---
## Dataset: TEST-DATA.csv
- **Rows:** 180,000
- **Columns:** 26 (Numeric: 23, Categorical: 3, Time: 0)
- **Memory Footprint:** 61.63 MB
- **Label Column:** `label`
- **Missing Values (NaN):** 0 (0.0000%)
- **Infinite Values:** 0
- **Duplicate Rows (Exact):** 11,151

**Raw Labels:**
  - `DDOS_ICMP`: 30,000
  - `DDOS_TCP`: 30,000
  - `DDOS_UDP`: 30,000
  - `NORMAL_ICMP`: 30,000
  - `NORMAL_TCP`: 30,000
  - `NORMAL_UDP`: 30,000

**Standardized Labels:**
  - `DDOS`: 90,000
  - `BENIGN`: 90,000

**Binary Labels:**
  - `ATTACK (1)`: 90,000
  - `BENIGN (0)`: 90,000

---
## Dataset: TRAIN-DATA.csv
- **Rows:** 420,000
- **Columns:** 26 (Numeric: 23, Categorical: 3, Time: 0)
- **Memory Footprint:** 143.79 MB
- **Label Column:** `label`
- **Missing Values (NaN):** 0 (0.0000%)
- **Infinite Values:** 0
- **Duplicate Rows (Exact):** 42,086

**Raw Labels:**
  - `DDOS_ICMP`: 70,000
  - `DDOS_TCP`: 70,000
  - `DDOS_UDP`: 70,000
  - `NORMAL_ICMP`: 70,000
  - `NORMAL_TCP`: 70,000
  - `NORMAL_UDP`: 70,000

**Standardized Labels:**
  - `DDOS`: 210,000
  - `BENIGN`: 210,000

**Binary Labels:**
  - `ATTACK (1)`: 210,000
  - `BENIGN (0)`: 210,000

---
## Dataset: adddosdn_cicflow_dataset.csv
- **Rows:** 268,887
- **Columns:** 86 (Numeric: 81, Categorical: 5, Time: 0)
- **Memory Footprint:** 244.51 MB
- **Label Column:** `Label_multi`
- **Missing Values (NaN):** 0 (0.0000%)
- **Infinite Values:** 0
- **Duplicate Rows (Exact):** 0

**Raw Labels:**
  - `udp_flood`: 88,699
  - `ad_syn`: 62,188
  - `syn_flood`: 45,186
  - `normal`: 44,201
  - `icmp_flood`: 16,028
  - `ad_udp`: 10,618
  - `ad_slow`: 1,967

**Standardized Labels:**
  - `UNKNOWN_ATTACK`: 224,686
  - `BENIGN`: 44,201

**Binary Labels:**
  - `ATTACK (1)`: 224,686
  - `BENIGN (0)`: 44,201

---
## Dataset: cicddos2019_dataset.csv
- **Rows:** 431,371
- **Columns:** 80 (Numeric: 78, Categorical: 2, Time: 0)
- **Memory Footprint:** 302.01 MB
- **Label Column:** `Label`
- **Missing Values (NaN):** 0 (0.0000%)
- **Infinite Values:** 0
- **Duplicate Rows (Exact):** 0

**Raw Labels:**
  - `Syn`: 49,373
  - `Benign`: 97,831
  - `UDP`: 18,090
  - `Portmap`: 685
  - `NetBIOS`: 644
  - `MSSQL`: 8,523
  - `UDPLag`: 55
  - `TFTP`: 98,917
  - `UDP-lag`: 8,872
  - `DrDoS_DNS`: 3,669
  - `LDAP`: 1,906
  - `WebDDoS`: 51
  - `DrDoS_UDP`: 10,420
  - `DrDoS_MSSQL`: 6,212
  - `DrDoS_NTP`: 121,368
  - `DrDoS_SNMP`: 2,717
  - `DrDoS_LDAP`: 1,440
  - `DrDoS_NetBIOS`: 598

**Standardized Labels:**
  - `UNKNOWN_ATTACK`: 187,065
  - `BENIGN`: 97,831
  - `DOS`: 146,424
  - `DDOS`: 51

**Binary Labels:**
  - `ATTACK (1)`: 333,540
  - `BENIGN (0)`: 97,831

---
## Dataset: adddosdn_packet_dataset.csv
- **Rows:** 1,685,938
- **Columns:** 33 (Numeric: 26, Categorical: 7, Time: 0)
- **Memory Footprint:** 902.86 MB
- **Label Column:** `Label_multi`
- **Missing Values (NaN):** 17,775,667 (31.9500%)
- **Infinite Values:** 0
- **Duplicate Rows (Exact):** 0

**Raw Labels:**
  - `normal`: 559,346
  - `ad_udp`: 255,615
  - `udp_flood`: 200,196
  - `ad_syn`: 243,420
  - `icmp_flood`: 205,324
  - `syn_flood`: 182,871
  - `ad_slow`: 39,166

**Standardized Labels:**
  - `BENIGN`: 559,346
  - `UNKNOWN_ATTACK`: 1,126,592

**Binary Labels:**
  - `BENIGN (0)`: 559,346
  - `ATTACK (1)`: 1,126,592

---
## Dataset: SDN_Intrusion.csv
- **Rows:** 1,188,333
- **Columns:** 80 (Numeric: 79, Categorical: 1, Time: 0)
- **Memory Footprint:** 778.18 MB
- **Label Column:** `Not Found`
- **Missing Values (NaN):** 71 (0.0001%)
- **Infinite Values:** 1,031
- **Duplicate Rows (Exact):** 0

**Raw Labels:**

**Standardized Labels:**

**Binary Labels:**

---
