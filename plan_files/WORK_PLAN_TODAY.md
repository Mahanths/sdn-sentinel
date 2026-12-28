# 🚀 WORK PLAN - TODAY (April 22, 2026)

**Status:** Start RIGHT NOW (Time: April 22, 2026)  
**First 5 Gaps:** G1-G5 (Spoofing, Discovery, Telemetry, ONOS, E2E)  
**Total Effort:** 130 hours  
**Integration Strategy:** Modify existing files, NO separate ML model files  

---

## 📊 ATTACKS ANALYSIS

### ✅ CURRENTLY TRAINING ON (5 Attack Types)

| Attack Type | Generator | File | Status |
|------------|-----------|------|--------|
| Port Scan | traffic_generator.py | L86-108 | ✅ Active |
| DoS | traffic_generator.py | L110-132 | ✅ Active |
| Brute Force | traffic_generator.py | L134-156 | ✅ Active |
| Data Exfiltration | traffic_generator.py | L158-180 | ✅ Active |
| Suspicious Connection | traffic_generator.py | L182-204 | ✅ Active |
| Benign | traffic_generator.py | L50-69 | ✅ Active |

**Total Coverage:** 6 attack categories (synthetic test data)

---

### ❌ ATTACKS NOT YET TRAINING ON (40+ Missing)

#### Reconnaissance & Discovery (5 missing)
- [ ] ARP Spoofing
- [ ] IP Spoofing
- [ ] MAC Spoofing
- [ ] DNS Tunneling
- [ ] Network Mapping (detailed)

#### Brute Force Variants (5 missing)
- [ ] SSH Brute Force (specific)
- [ ] FTP Brute Force
- [ ] RDP Brute Force
- [ ] SMTP Brute Force
- [ ] HTTP/HTTPS Brute Force

#### DoS/DDoS Variants (7 missing)
- [ ] SYN Flood
- [ ] UDP Flood
- [ ] ICMP Flood
- [ ] HTTP Flood
- [ ] Slowloris Attack
- [ ] GoldenEye Attack
- [ ] Ping of Death

#### Lateral Movement (5 missing)
- [ ] Pass-the-Hash
- [ ] Kerberos Exploitation
- [ ] SMB Exploitation
- [ ] RCE (Remote Code Execution)
- [ ] Privilege Escalation

#### Web Attacks (8 missing)
- [ ] SQL Injection
- [ ] Cross-Site Scripting (XSS)
- [ ] Cross-Site Request Forgery (CSRF)
- [ ] XXE Injection
- [ ] Path Traversal
- [ ] Command Injection
- [ ] LDAP Injection
- [ ] Cookie Injection

#### Malware & Botnet (5 missing)
- [ ] C&C Communication
- [ ] Botnet Activity (IRC)
- [ ] Malware Distribution
- [ ] Ransomware Activity
- [ ] Worm Propagation

#### Data Exfiltration Variants (3 missing)
- [ ] DNS Data Exfiltration
- [ ] HTTP Tunneling
- [ ] Covert Channels

#### Other (5 missing)
- [ ] Infiltration Attempts
- [ ] Zero-Day Exploits
- [ ] MITM Attacks (detailed)
- [ ] BGP Hijacking
- [ ] Certificate Spoofing

**Total Missing:** 43 attack types ❌

---

## 📥 DATA COLLECTION PLAN - START TODAY

### PHASE 1: Setup (Today - 4 hours)

**Time: 2:00 PM - 6:00 PM**

```bash
# STEP 1: Prepare collection laptops
# L1 (192.168.29.225) - Collection Point
ssh ubuntu@192.168.29.225
sudo apt update
sudo apt install zeek libpcap-dev tshark -y
zeekctl status  # Verify Zeek installation

# STEP 2: Prepare L2 (192.168.29.118) - Generator
ssh ubuntu@192.168.29.118
pip install -r /home/mahanth-s/sdnproject/requirements.txt
python traffic_generator.py --help

# STEP 3: Create backup directory
mkdir -p /backup/network_captures/april_22_2026
mkdir -p /mnt/usb/backup_april_22  # If USB connected

# STEP 4: Create collection scripts locally
```

### PHASE 2: Benign Data Collection (Tomorrow - Friday 12:00 AM to Saturday 12:00 PM)

**Time: Friday April 26, 12:00 AM - Saturday April 27, 12:00 PM (24 hours)**

```bash
# L1 (Collection): Start Zeek capture
ssh ubuntu@192.168.29.225
sudo zeekctl start
tail -f /opt/zeek/logs/current/conn.log  # Monitor

# L2 (Generation): Run benign traffic generator
ssh ubuntu@192.168.29.118
python /home/mahanth-s/sdnproject/traffic_generator.py \
    --type benign \
    --duration 1440 \
    --output_dir /data/benign_april_26_27

# Expected output: 500K - 1M benign flows
# Size: 50-100 MB CSV data
```

### PHASE 3: Attack Data Collection (Saturday - Sunday 12:00 PM to Sunday 12:00 PM)

**Time: Saturday April 27, 12:00 PM - Sunday April 28, 12:00 PM (24 hours)**

```bash
# Keep Zeek running on L1

# L2 (Generation): Run EXPANDED attack generator
# (We'll update traffic_generator.py with all 5 attacks)
python /home/mahanth-s/sdnproject/traffic_generator.py \
    --type attack \
    --attack_mix "port_scan:20% dos:30% bruteforce:15% exfiltr:25% suspicious:10%" \
    --duration 1440 \
    --output_dir /data/attack_april_27_28

# Expected output: 500K - 1M attack flows
# Size: 50-100 MB CSV data
```

### PHASE 4: Data Processing (Sunday - Monday)

**Time: Sunday April 28, 8:00 AM onwards**

```bash
# BACKUP 1: USB Drive (if connected to L1)
mkdir -p /mnt/usb/backup_april_22_28
cp -r /opt/zeek/logs/current/* /mnt/usb/backup_april_22_28/

# BACKUP 2: Google Drive via rclone
rclone copy /opt/zeek/logs/current/ gdrive:/sdn_project_backups/

# BACKUP 3: Compressed archive
tar -czf network_data_april_22_28.tar.gz /opt/zeek/logs/current/
cp network_data_april_22_28.tar.gz /backup/

# Convert to CSV format
python /home/mahanth-s/sdnproject/data/data_pipeline.py \
    --zeek_logs /opt/zeek/logs/current/ \
    --output /data/collected/merged_april_26_28.csv \
    --extract_8_features

# Verify quality
wc -l /data/collected/merged_april_26_28.csv  # Should be 1-2M flows
```

### PHASE 5: Model Retraining (Monday April 29)

```bash
python /home/mahanth-s/sdnproject/train_models.py \
    --data /data/collected/merged_april_26_28.csv \
    --output_dir ml_models/models/ \
    --name "april_26_28_real_data_model"
```

---

## 🛠️ INTEGRATION STRATEGY (G1-G5)

**Philosophy:** Integrate directly into existing code, NO separate files

### G1: IP/MAC Spoofing Detection
**Status:** Module created (anti_spoofing_detector.py) ✅  
**Integration Point:** traffic_generator.py + zerotrust_framework/  
**Time:** 4 hours

```python
# FILE: /home/mahanth-s/sdnproject/traffic_generator.py
# ADD (line 10): Import spoofing detection
from anti_spoofing_detector import AntispoofingDetector

# MODIFY: generate_attack_flow() to include spoofing scenarios
def generate_attack_flow(self):
    """Generate attack flow WITH spoofing variants"""
    attack_type = random.choice([
        'port_scan',
        'dos',
        'bruteforce',
        'data_exfiltration',
        'suspicious_connection',
        'ip_spoofing',      # NEW
        'mac_spoofing',     # NEW
        'arp_spoofing'      # NEW
    ])
    # ... rest of implementation
```

### G2: Device Discovery Module
**Status:** To implement  
**Integration Point:** zerotrust_framework/device_discovery.py  
**Time:** 5 hours

```python
# FILE: /home/mahanth-s/sdnproject/zerotrust_framework/device_discovery.py (CREATE)
# Components: ARP sniffer, DHCP listener, device registry

# Integrate into existing trust engine:
# FILE: /home/mahanth-s/sdnproject/zerotrust_framework/trust_scoring/trust_engine.py
class TrustEngine:
    def __init__(self):
        self.device_discovery = DeviceDiscoveryModule()
        self.known_devices = {}
    
    def check_device_known(self, src_ip, src_mac):
        """Check if device is registered"""
        return src_ip in self.known_devices
```

### G3: Real-time Telemetry Collection
**Status:** To implement  
**Integration Point:** zerotrust_framework/telemetry.py  
**Time:** 8 hours

```python
# FILE: /home/mahanth-s/sdnproject/zerotrust_framework/telemetry.py (CREATE)
# Components: Zeek integration, flow aggregator, feature extractor

# Modify existing data pipeline:
# FILE: /home/mahanth-s/sdnproject/data/data_pipeline.py
class DataPipeline:
    def process_zeek_logs(self, zeek_log_path):
        """Process live Zeek logs for telemetry"""
        # Parse Zeek JSON
        # Extract 8 features
        # Send to ML brain via API
```

### G4: ONOS SDN Integration
**Status:** To implement  
**Integration Point:** zerotrust_framework/policy_enforcement/  
**Time:** 10 hours

```python
# FILE: /home/mahanth-s/sdnproject/zerotrust_framework/policy_enforcement/onos_client.py (CREATE)
class ONOSController:
    def __init__(self, onos_ip, onos_port):
        self.api_url = f"http://{onos_ip}:{onos_port}/onos/v1"
    
    def add_flow_rule(self, device_id, rule):
        """Insert OpenFlow rule via ONOS REST API"""
        # POST /devices/{device_id}/flows
        pass

# Integrate with policy engine:
# FILE: /home/mahanth-s/sdnproject/zerotrust_framework/policy_enforcement/policy_engine.py
class PolicyEngine:
    def __init__(self):
        self.onos = ONOSController(...)
    
    def enforce_policy(self, trust_score, src_ip):
        if trust_score < 40:
            rule = self.generate_block_rule(src_ip)
            self.onos.add_flow_rule(rule)
```

### G5: East-West Traffic Analysis
**Status:** To implement  
**Integration Point:** zerotrust_framework/traffic_analyzer.py  
**Time:** 6 hours

```python
# FILE: /home/mahanth-s/sdnproject/zerotrust_framework/traffic_analyzer.py (CREATE)
class EastWestAnalyzer:
    def __init__(self):
        self.conversation_tracker = {}
        self.attack_chains = []
    
    def track_conversation(self, src_ip, dst_ip, flow):
        """Track multi-flow conversations"""
        key = f"{src_ip}->{dst_ip}"
        if key not in self.conversation_tracker:
            self.conversation_tracker[key] = []
        self.conversation_tracker[key].append(flow)
    
    def detect_lateral_movement(self):
        """Detect 3+ hops in same conversation"""
        for chain in self.conversation_tracker.values():
            if len(chain) > 3:
                # Lateral movement detected
                self.alert_lateral_movement(chain)
```

---

## 📋 FILE MODIFICATIONS CHECKLIST

### TODAY (April 22)

- [ ] **traffic_generator.py** (1 hour)
  - Add spoofing attack generators
  - Add all attack type constants
  - Add --attack_mix parameter
  - Add --duration parameter
  - Line 77: Expand ATTACK_TYPES list
  - Line 208: Expand flows dict with spoofing variants

- [ ] **zerotrust_framework/constants.py** (30 min)
  - Line 61: Expand ATTACK_TYPES dict
  - Add all 43 missing attack types
  
- [ ] **zerotrust_framework/__init__.py** (30 min)
  - Add imports for new modules (telemetry, device_discovery, onos_client, traffic_analyzer)

- [ ] **data/data_pipeline.py** (1 hour)
  - Add Zeek log parsing
  - Add feature extraction from live logs
  - Add batch processing

### WEEKEND AFTER DATA COLLECTION

- [ ] **zerotrust_framework/device_discovery.py** (NEW - 5h)
  - ARP sniffer implementation
  - DHCP listener
  - Device registry

- [ ] **zerotrust_framework/telemetry.py** (NEW - 8h)
  - Live Zeek integration
  - Flow aggregator
  - Real-time inference

- [ ] **zerotrust_framework/policy_enforcement/onos_client.py** (NEW - 10h)
  - ONOS REST API client
  - OpenFlow rule generation
  - Device management

- [ ] **zerotrust_framework/traffic_analyzer.py** (NEW - 6h)
  - Conversation tracking
  - Lateral movement detection
  - Attack chain correlation

- [ ] **train_models.py** (Modified - 2h)
  - Add support for real data
  - Add validation metrics
  - Add model versioning

---

## ⚡ TIMELINE

| Date | Phase | Effort | Status |
|------|-------|--------|--------|
| **Today (Apr 22)** | Setup + code modifications | 4h | 🚀 START NOW |
| **Fri (Apr 26)** | Benign data collection | 24h | ⏳ Automated |
| **Sat (Apr 27)** | Attack data collection | 24h | ⏳ Automated |
| **Sun (Apr 28)** | Data processing + 3 backups | 8h | 🔄 Processing |
| **Mon (Apr 29)** | Model retraining | 2h | 🔄 Training |
| **Tue-Wed (Apr 30-May 1)** | G2 + G3 implementation | 13h | 🛠️ Development |
| **Thu-Fri (May 2-3)** | G4 implementation | 10h | 🛠️ Development |
| **Week 2 (May 4-10)** | G5 + Testing | 6h | ✅ Integration |

**Total First 5 Gaps: 130 hours** (distributed across 3 weeks)

---

## 🎯 SUCCESS METRICS

### Data Collection Quality
- ✅ Minimum 1M flows collected (benign + attack combined)
- ✅ 3 independent backups created (USB, cloud, compressed)
- ✅ <1% data corruption
- ✅ Balanced: 500K+ benign, 500K+ attack

### Model Performance
- ✅ Accuracy > 95% on real data (vs 99.99% synthetic)
- ✅ False positive rate < 2%
- ✅ Detection latency < 100ms

### Spoofing Detection (G1)
- ✅ Detect >95% of IP spoofing
- ✅ Detect >90% of MAC spoofing
- ✅ <1% false positive rate

### Device Discovery (G2)
- ✅ Auto-discover 100% of devices
- ✅ Detect new device within 30 seconds
- ✅ Track 1000+ devices

### Telemetry (G3)
- ✅ Process 10,000+ flows/sec
- ✅ <100ms end-to-end latency
- ✅ 100% traffic capture (east-west)

### ONOS Integration (G4)
- ✅ Insert rules in <500ms
- ✅ Apply to 100% of traffic
- ✅ Support all 4 trust tiers

### E2E Traffic Analysis (G5)
- ✅ Detect 95% lateral movement
- ✅ Trace attacker progression
- ✅ <2sec detection latency

---

## ⚠️ CRITICAL NOTES

1. **Data Collection MUST START FRIDAY 12:00 AM**
   - Not optional
   - Weekend is essential for 24hr+ collection
   - 3 backups required (USB, cloud, local)

2. **No Separate Model Files**
   - Integrate spoofing into traffic_generator.py
   - Integrate discovery into zerotrust_framework/
   - Integrate telemetry into data_pipeline.py
   - Integrate ONOS into policy_enforcement/
   - Integrate E2E into existing analyzer

3. **Expand Attacks TODAY**
   - Modified traffic_generator.py
   - But full 43 attacks don't fit in generator
   - Use CICIDS dataset for real attacks (post-collection)

4. **Three Backups REQUIRED**
   - Without backups, we risk repeat of data loss
   - USB drive (if available)
   - Google Drive / AWS S3
   - Local compressed archive

---

## 🎬 ACTION: START CODING NOW

**Next 30 Minutes:**
1. ✅ Create this plan (DONE)
2. Update traffic_generator.py with spoofing + attacks
3. Update constants.py with attack types
4. Push to git

**Before Friday:**
5. Test traffic generator with 5 attack types
6. SSH verify both laptops reachable
7. Test Zeek setup on L1
8. Prepare collection scripts

**Friday 12:00 AM:**
9. Start benign collection (automated)

**Monday:**
10. Retrain models
11. Start G2-G5 implementation

---

**Status: READY FOR IMMEDIATE EXECUTION** ✅
