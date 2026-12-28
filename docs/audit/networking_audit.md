# SDN Sentinel — Networking & Infrastructure Audit

* **Document Title**: Networking & Infrastructure Audit
* **Version**: v1.0.0
* **Date Generated**: 2026-06-25
* **Project Version**: v2.0.0-hybrid-sdn
* **Repository Root**: `/home/mahanth-s/sdnproject`
* **Git Commit**: Not Available (Git not initialized in workspace)
* **Author**: Antigravity AI Software Architect
* **Verification Status**: ✅ Verified from Source Code
* **Related Documents**: [configuration_audit.md](configuration_audit.md), [README.md](README.md)

---

## 1. SDN Switch & Controller Configuration
`✅ Verified from Source Code`

Sources: `config/sentinel_config.yaml`, `scripts/start_sdn.sh`

### Controller parameters
- **Controller Type**: ONOS (Open Network Operating System)
- **Port**: 8181 (REST API), 6653 (OpenFlow Control)
- **Required Applications**:
  - `org.onosproject.openflow-base`: Interface for OpenFlow switches.
  - `org.onosproject.fwd`: Reactive packet forwarding provider.
  - `org.onosproject.hostprovider`: Discovers and logs host IP-MAC mappings.
  - `org.onosproject.proxyarp`: Handles ARP proxying.
  - `org.onosproject.lldpprovider`: Renders topology paths using LLDP.

### Switch Bridge Parameters (Open vSwitch)
- **Bridge Name**: `ovs-br0` (or `s1` in default Mininet scripts)
- **Protocol**: OpenFlow 1.3 (Enforced via `protocols=OpenFlow13`)
- **Fail Mode**: `secure` (Stops all standard packet forwarding if connection to the ONOS controller is lost).

---

## 2. OpenFlow 1.3 Table Structure & Flow Priorities
`✅ Verified from Source Code`

Source: `brain/onos_client.py`, `config/sentinel_config.yaml`

Flow rules are installed on Table 0 to enforce zero-trust policies:

```
[Ingress Packet]
       │
       ├──► Priority 50,000: Block Rule (IP/MAC match) ──► [DROP]
       │
       ├──► Priority 40,000: Isolate Rule (Allows only ARP/DHCP)
       │         ├───► ARP (EtherType 0x0806) ──────────► [FORWARD/NORMAL]
       │         ├───► DHCP (UDP Ports 67/68) ──────────► [FORWARD/NORMAL]
       │         └───► All other IP traffic ────────────► [DROP]
       │
       ├──► Priority 22,000: Rate Limit Rule ───────────► [Apply OF METER]
       │
       └──► Priority 10: Default Forwarding ────────────► [NORMAL/FORWARD]
```

### Flow Cookie Namespace
- **Value**: `0x5D4E000000000000` (Defined in `sentinel_config.yaml`)
- **Purpose**: A unique 64-bit hexadecimal namespace identifier for SDN Sentinel rules. Allows the API server to identify and modify Sentinel-installed rules without interfering with ONOS default flows.

---

## 3. Bandwidth Throttling via OpenFlow Meters
`✅ Verified from Source Code`

Source: `brain/onos_client.py`

### Meter Rules Configuration:
When a device transitions to the `rate_limit` state, an OpenFlow meter is installed on the switch before the flow rule is pushed:
1. **Meter Installation**: POSTs a meter specification to `/meters/{deviceId}`:
   - **Meter Unit**: `KB/S`
   - **Bands**:
     - `type`: `DROP`
     - `rate`: $128$ KB/s (equivalent to $1.0$ Mbps limit).
     - `burstSize`: $256$ KB.
2. **Meter Association**: A flow rule at priority 22000 matching the target host is installed. The rule's instruction directs traffic through the newly created `meterId`.
3. **Meter Cleanup**: During policy recovery, the flow rule is removed, followed by a DELETE call to `/meters/{deviceId}/{meterId}` to prevent meter leaks in OVS.

---

## 4. Packet Traversal Life Cycle
`✅ Verified from Source Code`

### 1. Ingress Packet Arrival
A packet arrives at an OVS switch port from host `h1`.

### 2. Table 0 Evaluation
The switch parses the packet headers and checks matches against Table 0 rules in priority order:
- **Case A: Host is Blocked**
  - Matches the priority 50,000 rule.
  - Action: Immediately dropped (`DROP`). No packet telemetry reaches the controller.
- **Case B: Host is Isolated**
  - Matches the priority 40,000 rule.
  - If the packet is ARP (`0x0806`) or DHCP (`UDP 67/68`), it matches the allow sub-rule and is forwarded.
  - All other IP payloads match the drop sub-rule and are dropped.
- **Case C: Host is Rate-Limited**
  - Matches the priority 22,000 rule.
  - Action: The packet is routed through `meterId`. If the traffic volume exceeds $128$ KB/s, the packet is dropped. If it is within limits, it falls through to normal forwarding.
- **Case D: Host is Normal/Trusted**
  - No policy rules match. The packet falls through to the priority 10 forwarding rule.
  - Action: Forwarded using the normal L2/L3 routing path.

### 3. Telemetry Sniffing
As the packet travels over the network interface, a copy is captured by Scapy in `traffic_agent.py` to extract features and update trust metrics.

---

## 5. Navigation
`✅ Verified from Source Code`

- Back to [Master Index](README.md)
- Proceed to [Architecture Document](architecture_document.md)
- Proceed to [Security Audit Report](security_audit.md)
