# Phase 4K Attack Flow Provenance Report

This report details the secondary forensic extraction isolating ATTACK_CONFIRMED flows from BACKGROUND and UNKNOWN flows using behavioral heuristics.

## Mirai_pcap.pcap (Mirai)
- **Original SHA-256**: `3bebe40dbf24546be36880f89908e315f8f858c8256aa00de0b3bbab8c3c69e6`
- **Total RAW Packets Processed**: 50000
- **Total Unique Flows Observed**: 9917
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 5261, UNKNOWN: 4656
- **Valid Extracted Rows**: 46438
- **Row Provenance Distribution**: {'UNKNOWN': 38122, 'BACKGROUND': 8316}
- **N=1 Rows**: 8825 | **N>=2 Rows**: 37613
- **Integrity**: 40 Features: YES, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## SSDP_Flood_pcap.pcap (SSDP_Flood)
- **Original SHA-256**: `4431be9bd530bbe06451c421275f2e27ceb0c1e7e2d92eded895ec3451e154b2`
- **Total RAW Packets Processed**: 50000
- **Total Unique Flows Observed**: 23
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 23
- **Valid Extracted Rows**: 49982
- **Row Provenance Distribution**: {'UNKNOWN': 49982}
- **N=1 Rows**: 20 | **N>=2 Rows**: 49962
- **Integrity**: 40 Features: YES, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## SSL_Renegotiation_pcap.pcap (SSL_Renegotiation)
- **Original SHA-256**: `067da575fce70ffb3490dbf541e50881590131f7412c8d5feb499f3e85ffddc4`
- **Total RAW Packets Processed**: 50000
- **Total Unique Flows Observed**: 14
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 14
- **Valid Extracted Rows**: 49984
- **Row Provenance Distribution**: {'UNKNOWN': 49984}
- **N=1 Rows**: 13 | **N>=2 Rows**: 49971
- **Integrity**: 40 Features: YES, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## SYN_DoS_pcap.pcap (SYN_DoS)
- **Original SHA-256**: `98a988f50e5e1a25c43e6275e3fe5ef682737252705315c1ae185735cd19eb1e`
- **Total RAW Packets Processed**: 50000
- **Total Unique Flows Observed**: 28
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 28
- **Valid Extracted Rows**: 49984
- **Row Provenance Distribution**: {'UNKNOWN': 49984}
- **N=1 Rows**: 25 | **N>=2 Rows**: 49959
- **Integrity**: 40 Features: YES, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_maimon_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `d43b9100fe2605d44584e66022e245f7078eabe6f5ffcaaba481f0381bdb5c26`
- **Total RAW Packets Processed**: 1642
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_maimon_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `bb794adcded28a914a22d39af1b7c31882f9da3bfd4a411e64b28f96be39aa9f`
- **Total RAW Packets Processed**: 638
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_maimon_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `75c9ad859871a7e4984dfd05d343305fb0be40b4fcd4ad756f8e79d0d55f3673`
- **Total RAW Packets Processed**: 3302
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sV_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `b98df8f592aef9787c7a7cd5261b846fc9747721052bfb0753956951a73ee44f`
- **Total RAW Packets Processed**: 6897
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sV_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `ccf2fc608c1645ba8896f1902109eb7d8c9c5bf15483d972b29b63081a31f98c`
- **Total RAW Packets Processed**: 2287
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sV_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `9b4521fd0eab4dfb7bc0654506ac95e0ef521b9b7348f643d5f83e557e6ad91c`
- **Total RAW Packets Processed**: 585
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_window_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `a2bb7b888f1910b9e27972df0df0b7fe52eab8eef11b1306792e15b028fd47c4`
- **Total RAW Packets Processed**: 3267
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_window_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `bc9599ae95dccd7acb0ff5a77cefbcf8f1f1ffcaced99551f076f7dbcd92a538`
- **Total RAW Packets Processed**: 647
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_window_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `4ac10cecc4ee65d292415304748ca8db422e036d30f5c1cc25a416fd647f0548`
- **Total RAW Packets Processed**: 1206
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sS_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `3de90a7fb7c86aefc56480054bf50a778ccee5a6f3b036cf45e0138b2d84e2bd`
- **Total RAW Packets Processed**: 919
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sS_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `6399bf83de121f99f6b1248e20b76234e3e21049938c593aaee591a34edc9d68`
- **Total RAW Packets Processed**: 886
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sS_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `bff1a59003d6e2e73bcd0c542e64882a7d00882f1645a8d5fb6bc2a2abfc1d44`
- **Total RAW Packets Processed**: 555
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_null_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `6847c59a3cc1b2799caeb2e420462cd4c93438ff0c2b0f29e425a3f55374c7ce`
- **Total RAW Packets Processed**: 802
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_null_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `4b2da7ce482dbcbfd2f3a10a3dc86917458f21e459332b29f2eb021ce5aa0d17`
- **Total RAW Packets Processed**: 2448
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_null_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `2ba5884c7e359e587e890824129f981977b1e26658da40bae27fcebc05a0c91d`
- **Total RAW Packets Processed**: 1180
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_xmas_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `d0a69d681df9a34b4417781d90c9e780cfd065ebb35b8b8c577724121f7c69a2`
- **Total RAW Packets Processed**: 697
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_xmas_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `9dafc1120e59418173d03e2f95d31100924980a4def1634906435f426163bf8a`
- **Total RAW Packets Processed**: 1865
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_xmas_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `5f9b51d1c23843eb31c8d296efe176eb17e6ba3f058ba7478b90e41e2e83afd1`
- **Total RAW Packets Processed**: 1088
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_fin_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `af70b311f854c43b08ceb9332248c5cd91c930be00401c94dde55fea669746cf`
- **Total RAW Packets Processed**: 753
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_fin_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `1e2220cbb854d598811bc405e575fd50466681efd14188335fe240e4fcfafcb2`
- **Total RAW Packets Processed**: 500
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_fin_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `cacb27eba5a9bfc9fd6b697533acea0467b1d679776426b3515bbd0e4b43e056`
- **Total RAW Packets Processed**: 1480
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sS_T3_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `0e02e638728953fd8f1005d3cbc3665640263bd785a5f93e62a407f58ef63866`
- **Total RAW Packets Processed**: 784
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sS_T3_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `315527ee0cdbb4d1a7daa24bd7054fbb55bea4483d55f7038fd499e9665ebd8b`
- **Total RAW Packets Processed**: 1127
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sS_T3_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `ecb2affbd7234aa6b8d0eb78d73ce201ee6596cdf1f6bf55e152e8e8b3607f84`
- **Total RAW Packets Processed**: 757
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sT_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `474b821c0285d94f267aa030c2f29f8074f0de4f62e2685e9c12adc911d0e8df`
- **Total RAW Packets Processed**: 1669
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sT_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `56cf28dbc556fe62eeb56b5666a3aa070b7322517b83c934c69143f108e5ceb2`
- **Total RAW Packets Processed**: 841
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sT_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `751af3e19b2c82b0977075f8d301022afb76f3a989994bfbcbda3a1009be2901`
- **Total RAW Packets Processed**: 607
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sU_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `dc084cc0e81e49a60b0344884a23fb0fe11e714af1471cd4f12abe3408fd9aaf`
- **Total RAW Packets Processed**: 1700
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sU_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `d15ac4dde4630267550e2fca7286a2750cbc71c849703ade5bb9f76e119d3796`
- **Total RAW Packets Processed**: 590
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sU_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `0e431346a0a85a8143530d9ff8236ccd556927762874199126ffa042b2b79deb`
- **Total RAW Packets Processed**: 518
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_O_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `44949709ab98603224cba10846bb53f9f46b1fc5c10cd2a22ece58092e4d2cdd`
- **Total RAW Packets Processed**: 5508
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_O_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `d8b92a0a3c937c34215017399747c810cbaef027ab3464dbb6f96f133dea54a4`
- **Total RAW Packets Processed**: 3006
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_O_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `f6f9925141b23c8a0c559d3424ab00fe901521ff35ca69ba0900ddab50a1e456`
- **Total RAW Packets Processed**: 442
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_ack_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `13345fb5701e3efb1de2eff4ba46780907d46c17323bb445f1ab65559c6ec533`
- **Total RAW Packets Processed**: 1470
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_ack_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `3b206d58795b6658906a6f5756b2bd47e2707d6e9c6918460a39a4aec834a5cc`
- **Total RAW Packets Processed**: 693
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_ack_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `087d2052831cae3052a321421b650c21e7ed6f3044dc12e576977e22fa11f61a`
- **Total RAW Packets Processed**: 1326
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sS_T5_10_10_10_103.pcap (Nmap)
- **Original SHA-256**: `e6971a93fc1fb404045e116df14d0db8f92ffabd05749db7b6584a3708d24099`
- **Total RAW Packets Processed**: 498
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sS_T5_scanme_nmap_org.pcap (Nmap)
- **Original SHA-256**: `8c7472be6d535a5537ee54bea61216a7d2adaa5503d51618d085a422ce688fab`
- **Total RAW Packets Processed**: 792
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

## nmap_sS_T5_8_8_8_8.pcap (Nmap)
- **Original SHA-256**: `9f4b9878ebe926d107e688e6a8037dda4cf485bf4aac3d70a81da51bb2ce05f2`
- **Total RAW Packets Processed**: 590
- **Total Unique Flows Observed**: 0
- **Flow Provenance Counts**: ATTACK_CONFIRMED: 0, BACKGROUND: 0, UNKNOWN: 0
- **Valid Extracted Rows**: 0
- **Row Provenance Distribution**: {}
- **N=1 Rows**: 0 | **N>=2 Rows**: 0
- **Integrity**: 40 Features: NO, NaNs: 0, Infs: 0
- **Extractor SHA-256 Check**: PASS

**GATE DECISION**: REJECT / INSUFFICIENT PROVENANCE

---

