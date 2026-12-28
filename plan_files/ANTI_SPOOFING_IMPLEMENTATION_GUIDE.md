# 🛡️ ANTI-SPOOFING DETECTION GUIDE

**Document Date:** April 22, 2026  
**Status:** Implementation Guide for Anti-Spoofing Module  
**Effort:** 15 hours  
**Module:** `anti_spoofing_detector.py`

---

## OVERVIEW

This guide walks through implementing IP/MAC spoofing detection in the Zero-Trust framework. The anti-spoofing module is a **critical security component** that prevents attackers from masking their identity by forging source IP or MAC addresses.

### Why This Matters

**Real-World Attack**: 
```
Attacker compromises Device A (192.168.1.100)
↓
Attacker forges Device A's MAC: AA:BB:CC:DD:EE:00
↓
Attacker spoofs Device A's IP: 192.168.1.100
↓
Sends malicious traffic as "Device A"
↓
ML model detects anomaly BUT
  (without spoofing detection: wrongly blames Device A)
  (with spoofing detection: catches forged identity!)
```

**Without Spoofing Detection:**
- ❌ Attacker masks as trusted device
- ❌ Innocent device blamed for attack
- ❌ Trust score penalizes wrong device

**With Spoofing Detection:**
- ✅ Detect forged identity immediately
- ✅ Penalize actual attacker
- ✅ Protect innocent device reputation

---

## ARCHITECTURE

### Module Structure

```python
anti_spoofing_detector.py (600 LOC)
├── Enums & DataClasses
│   ├── SpoofingType (Enum)
│   │   ├── IP_SPOOFING
│   │   ├── MAC_SPOOFING
│   │   ├── ARP_SPOOFING
│   │   ├── PORT_SPOOFING
│   │   ├── OS_MISMATCH
│   │   └── IMPOSSIBLE_LOCATION
│   │
│   ├── SpoofingAlert (DataClass)
│   │   ├── alert_id: str
│   │   ├── timestamp: datetime
│   │   ├── spoofing_type: SpoofingType
│   │   ├── confidence: float (0-1)
│   │   ├── src_ip: str
│   │   ├── claimed_mac: str
│   │   ├── actual_mac: str
│   │   ├── details: str
│   │   └── recommendation: str
│   │
│   └─ DeviceRecord (DataClass)
│       ├── mac_address: str
│       ├── ip_addresses: List[str]
│       ├── ports: List[int]
│       ├── first_seen: datetime
│       ├── last_seen: datetime
│       ├── os_type: str (Windows/Linux/Mac/iOS/Android)
│       ├── os_version: str
│       ├── ttl_baseline: int (255 or 64)
│       ├── tcp_window_size: int
│       ├── packet_size_baseline: int
│       ├── behavior_profile: dict
│       └── alert_history: List[SpoofingAlert]
│
└── AntispoofingDetector (Main Class)
    ├── __init__()
    │   ├── device_registry: Dict[str, DeviceRecord]
    │   ├── arp_cache: Dict[str, str]  # IP → MAC
    │   └── topology_graph: NetworkX Graph
    │
    ├── register_device(mac, ip, port)
    ├── update_baseline(mac, os_type, metrics)
    ├── check_ip_mac_consistency(ip, mac)
    ├── check_arp_spoofing(src_ip, src_mac, dst_ip)
    ├── check_port_based_origin(ip, incoming_port)
    ├── check_fingerprint_consistency(packet_metrics)
    ├── check_impossible_locations(ip, location)
    ├── detect_spoofing(flow_dict)
    ├── get_trust_adjustment(spoofing_type)
    ├── get_device_info(ip_or_mac)
    └── generate_alert(spoofing_type, confidence, details)
```

### Data Flow

```
┌─────────────────────────────────────┐
│ Incoming Flow/Packet                │
│ {src_ip, src_mac, dst_ip, ...}      │
└──────────────┬──────────────────────┘
               │
               ↓
┌──────────────────────────────────────┐
│ AntispoofingDetector.detect_spoofing()│
└──────────────┬───────────────────────┘
               │
        ┌──────┴──────┬──────────┬──────────┬──────────┐
        ↓             ↓          ↓          ↓          ↓
    ┌────────┐ ┌──────────┐ ┌──────┐ ┌───────────┐ ┌──────────┐
    │IP-MAC  │ │ARP Check │ │Port  │ │Fingerprint│ │Impossible│
    │Consist.│ │          │ │Based │ │ Matching  │ │Locations │
    └──┬─────┘ └──┬───────┘ └──┬───┘ └─────┬─────┘ └──┬───────┘
       │0.95      │0.90        │0.85       │0.65       │0.99
       │          │            │           │           │
       └──────────┼────────────┼───────────┼───────────┘
                  │            │           │
                  ↓            ↓           ↓
         ┌─────────────────────────────┐
         │ Aggregate Confidence Scores │
         │ (max confidence wins)       │
         └────────────┬────────────────┘
                      │
         ┌────────────┴────────────┐
         │                         │
    Confidence                  Confidence
      > 70%?                     ≤ 70%?
         │                         │
         ↓                         ↓
   ┌──────────────┐        ┌──────────────┐
   │is_spoofed=   │        │is_spoofed=   │
   │  TRUE        │        │  FALSE       │
   │trust_adjust= │        │trust_adjust= │
   │  -75         │        │  0           │
   └──────────────┘        └──────────────┘
         │                         │
         └─────────┬───────────────┘
                   ↓
        ┌────────────────────────┐
        │ Return to Trust Engine │
        │ for policy decision    │
        └────────────────────────┘
```

---

## INTEGRATION WITH TRUST ENGINE

### Current Trust Scoring Formula

```
T_new = 0.90 * T_old - 40 * P_mal - 25 * S_anom + R_bonus
```

### Enhanced with Spoofing Detection

```
T_new = 0.90 * T_old - 40 * P_mal - 25 * S_anom + R_bonus - S_spoofing_penalty

where:
  S_spoofing_penalty = {
    65  if spoofing_confidence >= 70% (likely spoofing)
    100 if spoofing_confidence >= 95% (certain spoofing)
    0   if spoofing_confidence < 70%   (not spoofing)
  }
```

### Example: Score Calculation

**Scenario: Attacker forges as Device A**

```
Device A baseline:
  - Previous trust: T_old = 85 (trusted)
  - Malicious probability: P_mal = 0.05 (benign)
  - Anomaly score: S_anom = 0.10 (normal)
  
Attacker's traffic:
  - IP: 192.168.1.100 (claims Device A)
  - MAC: FF:FF:FF:FF:FF:FF (forged)
  - Port: 25 (SSH, unusual from Device A)
  
Spoofing Detection Results:
  - IP-MAC consistency: FAIL ✗ (0.95 confidence = spoofing)
  - ARP spoofing: FAIL ✗ (0.90 confidence = spoofing)
  - Port-based origin: SUSPICIOUS (0.85 confidence)
  - Final: is_spoofed = TRUE, confidence = 0.95
  - S_spoofing_penalty = 100 (certain spoofing)

Trust Calculation:
  T_new = 0.90 * 85 - 40 * 0.05 - 25 * 0.10 - 100
  T_new = 76.5 - 2.0 - 2.5 - 100
  T_new = -28 (SEVERE violation!)
  
Decision: BLOCK ALL TRAFFIC from 192.168.1.100
         (Actual Device A innocent, but IP spoofed)

Real Device A (unspoofed traffic):
  T_new = 0.90 * 85 - 40 * 0.05 - 25 * 0.10 + 0
  T_new = 76.5 - 2.0 - 2.5
  T_new = 72 (Still trusted)
  
Decision: ALLOW (Device A reputation protected)
```

---

## IMPLEMENTATION STEPS

### Phase 1: Device Registration (Hours 1-3)

**File: `brain/device_registry.py`** (NEW)

```python
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from datetime import datetime
from enum import Enum

class OSType(Enum):
    WINDOWS = "Windows"
    LINUX = "Linux"
    MAC = "Mac"
    IOS = "iOS"
    ANDROID = "Android"
    UNKNOWN = "Unknown"

@dataclass
class DeviceRecord:
    """Track device identity and baselines"""
    mac_address: str
    ip_addresses: List[str] = field(default_factory=list)
    ports: List[int] = field(default_factory=list)
    first_seen: datetime = field(default_factory=datetime.now)
    last_seen: datetime = field(default_factory=datetime.now)
    os_type: OSType = OSType.UNKNOWN
    os_version: str = "Unknown"
    ttl_baseline: Optional[int] = None  # 255, 64, 128
    tcp_window_size: Optional[int] = None
    packet_size_baseline: Optional[int] = None
    behavior_profile: Dict = field(default_factory=dict)
    alert_history: List['SpoofingAlert'] = field(default_factory=list)
    
    def add_ip(self, ip: str):
        if ip not in self.ip_addresses:
            self.ip_addresses.append(ip)
        self.last_seen = datetime.now()
    
    def add_port(self, port: int):
        if port not in self.ports:
            self.ports.append(port)
    
    def update_os_fingerprint(self, ttl: int, tcp_window: int, pkt_size: int):
        """Update OS detection baseline"""
        self.ttl_baseline = ttl
        self.tcp_window_size = tcp_window
        self.packet_size_baseline = pkt_size
        
        # Detect OS from TTL
        if ttl in [254, 255]:
            self.os_type = OSType.WINDOWS
        elif ttl in [63, 64]:
            self.os_type = OSType.LINUX
        elif ttl == 63:
            self.os_type = OSType.MAC
        
    def to_dict(self):
        return {
            "mac": self.mac_address,
            "ips": self.ip_addresses,
            "ports": self.ports,
            "os": self.os_type.value,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "alerts": len(self.alert_history)
        }
```

### Phase 2: Core Detection Methods (Hours 4-8)

**File: `anti_spoofing_detector.py`** (ALREADY CREATED ✅)

The module already includes all 7 detection methods:

```python
1. check_ip_mac_consistency(ip, mac)
   └─ Verify IP-MAC mapping from device registry
   └─ Confidence: 0.95
   
2. check_arp_spoofing(src_ip, src_mac, dst_ip)
   └─ Detect ARP poisoning attempts
   └─ Confidence: 0.90
   
3. check_port_based_origin(ip, incoming_port)
   └─ Verify traffic comes from authorized port
   └─ Confidence: 0.85
   
4. check_fingerprint_consistency(packet_metrics)
   └─ Validate OS fingerprint (TTL, TCP window, packet sizes)
   └─ Confidence: 0.65
   
5. check_impossible_locations(ip, location)
   └─ Detect simultaneous locations
   └─ Confidence: 0.99
   
6. detect_spoofing(flow)
   └─ Master method, runs all checks and aggregates
   └─ Returns: is_spoofed (bool), confidence (0-1), spoofing_type
   
7. get_trust_adjustment(spoofing_type)
   └─ Return penalty to apply to trust score
   └─ Returns: -65 to -100 (varies by type)
```

### Phase 3: Trust Engine Integration (Hours 9-11)

**File: `brain/trust_calculator.py`** (MODIFY)

```python
# CURRENT CODE (lines 40-60)
def calculate_trust_score(self, flow_data):
    """Calculate trust score for a flow"""
    
    # Current formula
    pred_prob = self.get_prediction(flow_data)
    
    T_new = (
        0.90 * self.baseline_trust -
        40 * pred_prob -
        25 * self.get_anomaly_score(flow_data) +
        self.reputation_bonus
    )
    
    return max(0, min(100, T_new))


# MODIFIED CODE (WITH SPOOFING DETECTION)
def calculate_trust_score(self, flow_data):
    """Calculate trust score for a flow"""
    
    # Run spoofing detection
    spoofing_result = self.spoofing_detector.detect_spoofing(flow_data)
    
    # Current formula
    pred_prob = self.get_prediction(flow_data)
    
    T_new = (
        0.90 * self.baseline_trust -
        40 * pred_prob -
        25 * self.get_anomaly_score(flow_data) +
        self.reputation_bonus
    )
    
    # NEW: Apply spoofing penalty
    if spoofing_result['is_spoofed']:
        spoofing_penalty = self.spoofing_detector.get_trust_adjustment(
            spoofing_result['spoofing_type']
        )
        T_new -= abs(spoofing_penalty)
        
        # Log spoofing alert
        logging.warning(
            f"SPOOFING DETECTED: Type={spoofing_result['spoofing_type']}, "
            f"SrcIP={flow_data['src_ip']}, Confidence={spoofing_result['confidence']}"
        )
    
    return max(0, min(100, T_new))
```

### Phase 4: Database Schema (Hours 12-13)

**File: `brain/database.py`** (CREATE)

```python
from sqlalchemy import create_engine, Column, String, Integer, Float, DateTime, JSON
from sqlalchemy.ext.declarative import declarative_base
from datetime import datetime

Base = declarative_base()

class DeviceModel(Base):
    """Store device records in database"""
    __tablename__ = "devices"
    
    id = Column(Integer, primary_key=True)
    mac_address = Column(String(17), unique=True, index=True)
    ip_addresses = Column(JSON)  # List of IPs
    ports = Column(JSON)  # List of ports
    os_type = Column(String(50))
    ttl_baseline = Column(Integer)
    tcp_window = Column(Integer)
    packet_size = Column(Integer)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    trust_score = Column(Float, default=85.0)
    
    def __repr__(self):
        return f"<Device {self.mac_address}>"

class SpoofingAlertModel(Base):
    """Store spoofing alerts"""
    __tablename__ = "spoofing_alerts"
    
    id = Column(Integer, primary_key=True)
    alert_id = Column(String(36), unique=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    src_ip = Column(String(15), index=True)
    claimed_mac = Column(String(17))
    actual_mac = Column(String(17))
    spoofing_type = Column(String(50))
    confidence = Column(Float)
    details = Column(String(500))
    action_taken = Column(String(100))  # BLOCKED, QUARANTINED, etc.
    
    def __repr__(self):
        return f"<Alert {self.alert_id}>"

# Create tables
engine = create_engine('sqlite:///:memory:')  # Or use PostgreSQL
Base.metadata.create_all(engine)
```

### Phase 5: API Endpoints (Hours 14-15)

**File: `brain/app.py`** (ADD ENDPOINTS)

```python
from fastapi import APIRouter, HTTPException, Depends
from anti_spoofing_detector import AntispoofingDetector

router = APIRouter(prefix="/security", tags=["security"])
spoofing_detector = AntispoofingDetector()

@router.post("/check_spoofing")
async def check_spoofing(flow_data: dict):
    """
    Check if a flow contains spoofing attempts
    
    Request:
    {
      "src_ip": "192.168.1.100",
      "src_mac": "AA:BB:CC:DD:EE:00",
      "dst_ip": "192.168.1.200",
      "dst_port": 22,
      "ttl": 64,
      "tcp_window": 65535
    }
    
    Response:
    {
      "is_spoofed": true,
      "confidence": 0.95,
      "spoofing_type": "IP_SPOOFING",
      "trust_adjustment": -100,
      "details": "IP-MAC mismatch detected",
      "alerts": [...]
    }
    """
    result = spoofing_detector.detect_spoofing(flow_data)
    return result

@router.post("/register_device")
async def register_device(
    mac: str,
    ip: str,
    port: int,
    os_type: str = "UNKNOWN"
):
    """Register a device in the spoofing detector"""
    spoofing_detector.register_device(mac, ip, port, os_type)
    return {"status": "registered", "device": f"{mac} -> {ip}:{port}"}

@router.get("/devices")
async def get_all_devices():
    """Get all registered devices"""
    devices = spoofing_detector.get_all_devices()
    return {"total": len(devices), "devices": devices}

@router.get("/device_info/{ip_or_mac}")
async def get_device_info(ip_or_mac: str):
    """Get info about a specific device"""
    info = spoofing_detector.get_device_info(ip_or_mac)
    if not info:
        raise HTTPException(status_code=404, detail="Device not found")
    return info

@router.get("/spoofing_alerts")
async def get_spoofing_alerts(limit: int = 100):
    """Get recent spoofing alerts"""
    alerts = spoofing_detector.get_recent_alerts(limit)
    return {"total": len(alerts), "alerts": alerts}

@router.post("/baseline_update")
async def update_baseline(mac: str, metrics: dict):
    """
    Update device baseline (OS fingerprint, packet sizes, etc.)
    
    Metrics:
    {
      "ttl": 64,
      "tcp_window": 65535,
      "packet_size": 1500,
      "os_type": "LINUX"
    }
    """
    spoofing_detector.update_baseline(mac, metrics)
    return {"status": "baseline_updated", "device": mac}
```

---

## TESTING STRATEGY

### Unit Tests

**File: `tests/test_anti_spoofing.py`** (NEW)

```python
import pytest
from anti_spoofing_detector import (
    AntispoofingDetector,
    SpoofingType,
    DeviceRecord
)

@pytest.fixture
def detector():
    """Create detector instance"""
    return AntispoofingDetector()

def test_ip_mac_consistency_valid(detector):
    """Test valid IP-MAC mapping"""
    detector.register_device("AA:BB:CC:DD:EE:00", "192.168.1.100", 22)
    
    flow = {
        "src_ip": "192.168.1.100",
        "src_mac": "AA:BB:CC:DD:EE:00",
        "dst_ip": "192.168.1.200"
    }
    
    result = detector.check_ip_mac_consistency("192.168.1.100", "AA:BB:CC:DD:EE:00")
    assert result['is_consistent'] == True
    assert result['confidence'] > 0.9

def test_ip_mac_consistency_spoofed(detector):
    """Test spoofed IP-MAC mapping"""
    detector.register_device("AA:BB:CC:DD:EE:00", "192.168.1.100", 22)
    
    # Attacker claims to be 192.168.1.100 but different MAC
    result = detector.check_ip_mac_consistency(
        "192.168.1.100",
        "FF:FF:FF:FF:FF:FF"  # WRONG MAC!
    )
    assert result['is_consistent'] == False
    assert result['confidence'] > 0.9

def test_arp_spoofing_detection(detector):
    """Test ARP spoofing detection"""
    detector.register_device("AA:BB:CC:DD:EE:00", "192.168.1.100", 22)
    
    # Same MAC, different IP (ARP spoofing)
    result = detector.check_arp_spoofing(
        src_ip="192.168.1.100",
        src_mac="FF:FF:FF:FF:FF:FF",  # Different MAC
        dst_ip="192.168.1.200"
    )
    assert result['is_spoofed'] == True

def test_full_spoofing_detection(detector):
    """Test full spoofing detection pipeline"""
    detector.register_device("AA:BB:CC:DD:EE:00", "192.168.1.100", 22)
    detector.update_baseline("AA:BB:CC:DD:EE:00", {
        "ttl": 64,
        "os_type": "LINUX"
    })
    
    flow = {
        "src_ip": "192.168.1.100",
        "src_mac": "FF:FF:FF:FF:FF:FF",  # SPOOFED
        "dst_ip": "192.168.1.200",
        "dst_port": 22,
        "ttl": 255,  # DIFFERENT TTL (Windows)
        "protocol": "tcp"
    }
    
    result = detector.detect_spoofing(flow)
    assert result['is_spoofed'] == True
    assert result['confidence'] >= 0.70
    assert result['spoofing_type'] in [
        SpoofingType.IP_SPOOFING,
        SpoofingType.MAC_SPOOFING
    ]

def test_trust_adjustment_calculation(detector):
    """Test trust score penalty"""
    result = {
        "is_spoofed": True,
        "spoofing_type": SpoofingType.IP_SPOOFING,
        "confidence": 0.95
    }
    
    penalty = detector.get_trust_adjustment(result['spoofing_type'])
    assert penalty >= -100
    assert penalty <= -65
```

### Integration Tests

**File: `tests/test_spoofing_integration.py`** (NEW)

```python
import pytest
from brain.app import app
from fastapi.testclient import TestClient

client = TestClient(app)

def test_check_spoofing_endpoint():
    """Test /security/check_spoofing endpoint"""
    flow = {
        "src_ip": "192.168.1.100",
        "src_mac": "AA:BB:CC:DD:EE:00",
        "dst_ip": "192.168.1.200"
    }
    
    response = client.post("/security/check_spoofing", json=flow)
    assert response.status_code == 200
    data = response.json()
    assert "is_spoofed" in data
    assert "confidence" in data

def test_register_device_endpoint():
    """Test /security/register_device endpoint"""
    response = client.post(
        "/security/register_device",
        params={
            "mac": "AA:BB:CC:DD:EE:00",
            "ip": "192.168.1.100",
            "port": 22,
            "os_type": "LINUX"
        }
    )
    assert response.status_code == 200
    assert response.json()["status"] == "registered"

def test_trust_score_with_spoofing():
    """Test trust score calculation with spoofing"""
    # Register legitimate device
    client.post(
        "/security/register_device",
        params={
            "mac": "AA:BB:CC:DD:EE:00",
            "ip": "192.168.1.100",
            "port": 22,
            "os_type": "LINUX"
        }
    )
    
    # Send spoofed traffic
    flow = {
        "src_ip": "192.168.1.100",
        "src_mac": "FF:FF:FF:FF:FF:FF",  # SPOOFED
        "dst_ip": "192.168.1.200",
        ...other features...
    }
    
    response = client.post("/infer", json=flow)
    data = response.json()
    
    # Should have low trust score due to spoofing
    assert data["trust_score"] < 40  # BLOCK threshold
```

### Live Traffic Testing

**File: `tests/test_spoofing_live.sh`** (NEW)

```bash
#!/bin/bash

echo "=== Anti-Spoofing Live Traffic Test ==="

# Start brain API
python brain/app.py &
API_PID=$!
sleep 3

# Test 1: Register legitimate device
echo "[Test 1] Register Device A"
curl -X POST http://localhost:8000/security/register_device \
  -H "Content-Type: application/json" \
  -d '{
    "mac": "AA:BB:CC:DD:EE:00",
    "ip": "192.168.1.100",
    "port": 22,
    "os_type": "LINUX"
  }'
echo ""

# Test 2: Check spoofed traffic
echo "[Test 2] Check Spoofed Traffic"
curl -X POST http://localhost:8000/security/check_spoofing \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "192.168.1.100",
    "src_mac": "FF:FF:FF:FF:FF:FF",
    "dst_ip": "192.168.1.200"
  }'
echo ""

# Test 3: Infer with spoofed flow
echo "[Test 3] Full Inference with Spoofing"
curl -X POST http://localhost:8000/infer \
  -H "Content-Type: application/json" \
  -d '{
    "src_ip": "192.168.1.100",
    "src_mac": "FF:FF:FF:FF:FF:FF",
    "dst_ip": "192.168.1.200",
    "src_port": 54321,
    "dst_port": 22,
    "protocol": "tcp",
    "packet_count": 100,
    "byte_count": 50000,
    "duration": 30
  }'
echo ""

# Test 4: Get device info
echo "[Test 4] Get Device Info"
curl -X GET http://localhost:8000/security/device_info/192.168.1.100
echo ""

# Test 5: Get spoofing alerts
echo "[Test 5] Get Spoofing Alerts"
curl -X GET "http://localhost:8000/security/spoofing_alerts?limit=10"
echo ""

# Cleanup
kill $API_PID
echo "=== Test Complete ==="
```

---

## DEPLOYMENT CHECKLIST

- [ ] **Code Review**
  - [ ] `anti_spoofing_detector.py` reviewed
  - [ ] Security best practices checked
  - [ ] Error handling complete
  - [ ] Logging comprehensive

- [ ] **Testing**
  - [ ] All unit tests passing
  - [ ] Integration tests passing
  - [ ] Live traffic tests successful
  - [ ] False positive rate < 1%

- [ ] **Database**
  - [ ] Device registry schema created
  - [ ] Spoofing alerts table created
  - [ ] Indexes optimized
  - [ ] Backups configured

- [ ] **API Integration**
  - [ ] `/security/check_spoofing` endpoint working
  - [ ] `/security/register_device` working
  - [ ] `/security/device_info` working
  - [ ] `/security/spoofing_alerts` working

- [ ] **Trust Engine**
  - [ ] Spoofing penalty integrated
  - [ ] Trust scores recalculated
  - [ ] Policies enforced correctly

- [ ] **Monitoring**
  - [ ] Spoofing alerts logged
  - [ ] Metrics exported to Prometheus
  - [ ] Dashboard created
  - [ ] Alerts configured

- [ ] **Documentation**
  - [ ] API documentation updated
  - [ ] Configuration guide written
  - [ ] Troubleshooting guide created

---

## CONFIGURATION

**File: `brain/config.py`** (ADD)

```python
# Anti-Spoofing Configuration

SPOOFING_DETECTION = {
    "enabled": True,
    "confidence_threshold": 0.70,  # Alert if >= 70%
    
    "ip_mac_weight": 0.95,
    "arp_spoofing_weight": 0.90,
    "port_based_weight": 0.85,
    "fingerprint_weight": 0.65,
    "impossible_location_weight": 0.99,
    
    "trust_adjustments": {
        "IP_SPOOFING": -75,
        "MAC_SPOOFING": -75,
        "ARP_SPOOFING": -80,
        "PORT_SPOOFING": -65,
        "OS_MISMATCH": -50,
        "IMPOSSIBLE_LOCATION": -100,
    },
    
    "device_timeout_seconds": 3600,  # Remove unseen devices after 1 hour
    "alert_retention_days": 30,
    
    "database": {
        "type": "sqlite",  # or "postgresql"
        "path": "data/spoofing_detector.db"
    }
}
```

---

## MONITORING & ALERTS

### Metrics to Track

```
- spoofing_attempts_detected_total (counter)
- spoofing_confidence_distribution (histogram)
- spoofing_by_type (breakdown by IP/MAC/ARP)
- false_positive_rate (%)
- detection_latency_ms (histogram)
- devices_registered (gauge)
- active_alerts (gauge)
```

### Alert Rules

```
- alert: HighSpoofingActivity
  expr: rate(spoofing_attempts_detected_total[5m]) > 10
  for: 1m
  annotations:
    summary: "Spoofing attacks detected at high rate"

- alert: SingleDeviceMultipleSpoofing
  expr: count by (src_ip) (spoofing_alerts) > 5
  for: 5m
  annotations:
    summary: "Device {{ $labels.src_ip }} triggered multiple spoofing alerts"

- alert: HighFalsePositiveRate
  expr: false_positive_rate > 0.05
  for: 10m
  annotations:
    summary: "Spoofing detector false positive rate > 5%"
```

---

## NEXT STEPS

1. **Today**: Review this guide with team
2. **Tomorrow**: Start Phase 1 (Device Registration)
3. **Week 1**: Complete Phase 2-4 (Core detection + Database)
4. **Week 2**: Complete Phase 5 (API endpoints + Testing)
5. **Week 3**: Deploy to production and monitor

---

**Status:** Ready for implementation  ✅
