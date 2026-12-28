# Real Device ML Path Audit

**Status**: DISCOVERY PENDING
**Gate Decision**: GATE B — MORE DATA REQUIRED

## 1. Physical Path
*To be determined by audit script.*
```text
Real Device
 -> TP-Link
 -> enx00e04c3a1890
 -> Ubuntu
 -> security/telemetry path
 -> ens33
 -> Jio Router
 -> Internet
```

## 2. Logical Path
*To be determined by audit script.*
```text
Real Device
 -> device-side ingress
 -> OVS/monitoring
 -> mirror0
 -> CaptureManager
 -> FlowAssembler
 -> FeatureExtractor
 -> Isolation Forest
 -> XGBoost
```

## 3. Volumetric Path
*To be determined by audit script.*
```text
CaptureManager
 -> VolumetricAssembler
 -> volumetric features
 -> volumetric detector
```

## 4. Current State
### 4.1 USB Ethernet (`enx00e04c3a1890`)
- **Routing Status**:
- **OVS Attachment**:
- **Traffic Visibility**:

### 4.2 ML Pipeline (`mirror0`)
- **Traffic Visibility**:

### 4.3 Network Services
- **TP-Link Gateway**:
- **DHCP Provider**:
- **NAT / iptables**:

## 5. Architectural Invariants Maintained
- `ens33` remains untouched.
- Default route remains `ens33`.
- No ONOS/ML code modifications.
- No permanent flows installed.
