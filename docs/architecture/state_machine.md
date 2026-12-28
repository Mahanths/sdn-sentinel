# SDN Sentinel — ONOS Security Application State Machines

* **Document Title**: Architectural State Machines (`Audit 18`)
* **Version**: v1.0.0-foundation
* **Date Generated**: 2026-07-12
* **Target Module**: `org.sdnsentinel.security:onos-security-app` (`v1.0.0-SNAPSHOT`)
* **Verification Status**: ✅ Verified from Source Code (`RegistryState`, `HostSecurityRecord`, `EnforcementResponse`)

---

## 1. Protected Assets Registry State Machine (`RegistryState`)

The `ProtectedAssetsRegistryImpl` component manages the lifecycle of infrastructure asset definitions (`protected-assets.json`) using an atomic, fail-fast state machine represented by the `RegistryState` enum (`NOT_INITIALIZED`, `LOADING`, `READY`, `FAILED`).

```mermaid
stateDiagram-v2
    [*] --> NOT_INITIALIZED: Component @Activate / Instantiation

    NOT_INITIALIZED --> LOADING: reloadFromConfiguration() initiated
    READY --> LOADING: Dynamic runtime configuration reload

    state LOADING {
        [*] --> LocateStream: Check ${karaf.etc}, local etc/, classpath
        LocateStream --> ReadJson: Stream opened successfully
        ReadJson --> ValidateSchema: Parse JSON root object
        ValidateSchema --> CheckVersion: Check "version" field
        
        CheckVersion --> VersionOk: version == 1
        CheckVersion --> FailFastError: version != 1 (Rejection)
        
        VersionOk --> ValidateEntries: Iterate "assets" array
        ValidateEntries --> StagingMap: Check assetId, MAC/VLAN dedupe, valid AssetType
        ValidateEntries --> FailFastError: Missing assetId / duplicate MAC|VLAN / malformed
        
        StagingMap --> AtomicSwap: All entries valid & zero errors
        AtomicSwap --> [*]: SecurityStoreService.clearAndPutProtectedAssets()
    }

    LOADING --> READY: Atomic swap completed successfully (Zero errors)
    LOADING --> FAILED: Fail-Fast abort on validation error / stream failure / schema mismatch

    FAILED --> LOADING: Manual / Automated retry via reloadFromConfiguration()
    READY --> [*]: Component @Deactivate
```

### Invariant Rules (`RegistryState`)
* **Fail-Fast Rejection (`2C-1 / 2C-3`)**: If `protected-assets.json` is missing or contains `version != 1`, any duplicate `assetId`, or any duplicate `MAC + VLAN` tuple, the transition to `READY` is strictly blocked. Existing storage remains unmodified (`RegistryState.FAILED`).
* **Atomic Swap Guarantee (`2C-2`)**: Partial configuration updates are strictly forbidden. The `SecurityStoreService` map is only updated after 100% of candidate assets are validated inside staging memory.

---

## 2. Host Security Lifecycle & Enforcement State Machine

Each discovered network host is tracked via a `HostSecurityRecord` stored inside the `sdn-sentinel-hosts` `ConsistentMap`. Host lifecycle and enforcement states evolve deterministically based on network behaviors, trust scores (`0-100`), and policy rules.

```mermaid
stateDiagram-v2
    [*] --> INITIALIZING: HostService emits HOST_ADDED

    INITIALIZING --> MONITOR: Trust Score >= 80 (Default baseline)
    INITIALIZING --> BLOCKED: Matches infrastructure anti-spoofing blacklist / duplicate VIP MAC

    state ActiveMonitoring {
        MONITOR --> RATE_LIMIT: Trust Score drops [50 - 79] / Minor anomaly detected
        RATE_LIMIT --> MONITOR: Trust Score recovers >= 80 over time (Decay / clean traffic)
        
        RATE_LIMIT --> ISOLATE: Trust Score drops [30 - 49] / Lateral scan detected
        ISOLATE --> RATE_LIMIT: Administrator mediation / Trust score recovery >= 50
        
        ISOLATE --> BLOCKED: Trust Score drops < 30 / Active attack signature confirmed
        MONITOR --> BLOCKED: High-severity immediate threat (e.g. ARP/IP spoofing VIP)
        RATE_LIMIT --> BLOCKED: Threat escalation
    }

    ActiveMonitoring --> DORMANT: HostService emits HOST_REMOVED (Inactivity timeout)
    DORMANT --> MONITOR: Host returns with clean credentials & valid lease
    BLOCKED --> MONITOR: Manual admin override / clearHostEnforcement(mac)
```

### State Definitions
1. `INITIALIZING`: Transient bootstrapping state assigned when a MAC address is first observed on the data plane before initial profile valuation.
2. `MONITOR`: Steady-state operation (`EnforcementState = NORMAL`). Packets traverse standard OpenFlow forwarding pipelines without restriction.
3. `RATE_LIMIT`: Throttled enforcement state applied when trust scores degrade into caution thresholds (`50-79`). Metering rules cap bandwidth allocations.
4. `ISOLATE`: Quarantine enforcement state applied when trust scores degrade (`30-49`). Egress flow rules confine traffic to remediation/quarantine VLANs.
5. `BLOCKED`: Hard drop state applied on critical security events or trust scores `< 30`. OpenFlow drop rules purge all ingress packets at the edge switch port.
6. `DORMANT`: Archived state assigned when physical hosts disconnect, preserving behavioral history and trust decay metrics without active datapath flow entries.

---

## 3. Policy Execution & Stage 4/5 Extension Pipeline State Machine

When `submitEnforcement(EnforcementRequest)` is invoked across the application boundary, the enforcement pipeline follows a modular verification and dispatch flow:

```mermaid
stateDiagram-v2
    [*] --> RequestReceived: submitEnforcement(EnforcementRequest)
    
    RequestReceived --> PreCheck: Log marker [STAGE-4/5-INSERTION-POINT] reached
    
    state PreCheck {
        [*] --> CheckProtected: Query ProtectedAssetsRegistryService.getAssetByMac()
        CheckProtected --> ProtectedVIP: Match found (Infrastructure Switch / Gateway / VIP)
        CheckProtected --> EvaluateHook: No protected match (Standard Host)
        
        ProtectedVIP --> BypassEnforcement: Prevent accidental self-lockout / VIP drop
        
        EvaluateHook --> Stage4Evaluation: PolicyService / TrustManagerService optional hooks
        Stage4Evaluation --> Stage5Dispatch: EnforcementService optional hook
    }

    BypassEnforcement --> ResponseConstructed: status="SKIPPED", message="Protected Asset Bypass"
    Stage5Dispatch --> ResponseConstructed: status="SKIPPED" (Foundation construction phase) / "APPLIED" (Production stage)
    
    ResponseConstructed --> [*]: Return EnforcementResponse DTO
```
