# Physical SDN Middle-Agent Topology

**Status**: DISCOVERY PENDING
**Gate Decision**: GATE B — MORE DATA REQUIRED

## 1. Physical Topology
*To be populated based on script output.*

### Hardware Path
- **Internet Gateway**: Jio Router
- **Uplink Interface**: `ens33` (Built-in Ethernet)
- **SDN Dataplane**: Ubuntu Laptop (Middle Agent)
- **Downlink Interface**: USB Ethernet (`enx...`)
- **Access Point**: TP-Link L2 Switch/AP
- **Endpoint**: Real Devices

## 2. Interface Roles
*To be populated based on script output.*
- **ens33**:
- **USB Ethernet**:
- **OVS (s1)**:
- **ONOS**:
- **ML Pipeline**:

## 3. Current Forwarding Architecture
*To be populated based on script output.*
- **Linux Routing State**:
- **OVS Dataplane Status**:
- **TP-Link Gateway**:

## 4. Current Traffic Flow
*To be populated based on script output.*
- **Intended Direction**: `Real Device -> TP-Link -> USB Ethernet -> OVS -> ens33 -> Jio Router`
- **Current Observed Direction**:
- **ML Pipeline Visibility**:

## 5. Architectural Invariants
- `ens33` is STRICTLY prohibited from being attached to OVS.
- `ens33` retains the host DHCP lease and default route.
- The volumetric pipeline code remains untouched.
