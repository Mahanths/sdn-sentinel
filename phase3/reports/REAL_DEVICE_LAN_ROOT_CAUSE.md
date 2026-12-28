# REAL DEVICE LAN ROOT CAUSE

**Status**: VERIFIED
**Gate Decision**: GATE B — MORE DATA REQUIRED

## 1. The Root Cause
In `/home/mahanth-s/sdnproject/config.json`, the `"physical_ingress_interface"` was mistakenly set to `"ens33"`. 

The `infrastructure.py` script correctly identified `ens33` as the host's WAN/management interface and executed a `FATAL ARCHITECTURE PREVENTION` block, refusing to attach it to the OVS bridge `s1`. However, because it aborted, the *actual* intended physical ingress interface (`enx00e04c3a1890`) was entirely ignored. 

This resulted in `enx00e04c3a1890` becoming an orphaned interface. DHCP requests from real devices connected to the TP-Link were reaching the USB adapter but dying immediately because the adapter was not bridged into the SDN dataplane.

## 2. The Correction
The configuration was updated to accurately reflect the physical USB Ethernet interface:
```json
"physical_ingress_interface": "enx00e04c3a1890"
```

## 3. Before vs After Topology

### BEFORE (Broken State)
```text
Real Device
    | (DHCP Request)
TP-Link
    |
enx00e04c3a1890 [ORPHANED - NOT IN OVS]
    X  <-- THE BREAK
s1 (OVS)
    |
ovs-wan
    |
ovs-router (dnsmasq listening here)
```

### AFTER (Operational State)
```text
                 Jio Router
                     │
                  Ethernet
                     │
                  ens33
              192.168.29.98
                     │
              ┌──────▼──────┐
              │   Ubuntu    │
              │ SDN Gateway │
              └──────┬──────┘
                     │
              ┌──────▼──────┐
              │    OVS s1   │
              │              │
              │ enx00...     │◄──── TP-Link ◄──── Real Devices
              │      │       │
              │   ovs-wan    │
              └──────┼───────┘
                     │
                 ovs-router
                 10.10.10.1
                     │
                  dnsmasq
                     │
              DHCP 10.10.10.x
```

## 4. Safety Validation Checks

✅ **A. Host / Management Invariant**: `ens33` is UP, holds `192.168.29.98`, and the default route remains exactly as before.
✅ **B. OVS Architecture**: `s1` strictly contains `enx00e04c3a1890` (Physical LAN Ingress), `ovs-wan` (Router Uplink), and `mirror0` (Telemetry Mirror). `ens33` is **NOT** present in the bridge.
✅ **C. Router Subnet**: `ovs-router` is UP with the correct IP `10.10.10.1/24`.
✅ **D. USB LAN Link**: `enx00e04c3a1890` is UP and correctly stripped of IPv4 addressing (acting as a pure Layer 2 OVS port).
✅ **E. DHCP Service**: `dnsmasq` is running and bound to `ovs-router`.

## 5. Pending Manual Verification
Awaiting user confirmation of the following real-device milestones before commencing telemetry/ML calibration:
- [ ] Connect a real device (phone/laptop) to the TP-Link AP.
- [ ] Verify the device receives a `10.10.10.x` IP address.
- [ ] Verify the device sees `10.10.10.1` as its gateway.
- [ ] Verify the device can browse the Internet.
