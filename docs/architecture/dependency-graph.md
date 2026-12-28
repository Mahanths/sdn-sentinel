# SDN Sentinel — ONOS Security Application Foundation Dependency Graph

* **Document Title**: ONOS Security Application Foundation Dependency Graph (`Audit 16`)
* **Version**: v1.0.0-foundation
* **Date Generated**: 2026-07-12
* **Target Module**: `org.sdnsentinel.security:onos-security-app` (`v1.0.0-SNAPSHOT`)
* **Verification Status**: ✅ Verified via OSGi Declarative Services (`Immediate=true`, Mandatory Reference Resolution)

---

## 1. Architectural Overview & Dependency Flow

The SDN Sentinel ONOS Security Application (`onos-security-app`) is built on a modular, multi-layered OSGi Declarative Services architecture. The dependency flow is strictly layered from Northbound REST endpoints down through domain engine services and state managers to persistent distributed storage:

```mermaid
graph TD
    subgraph Northbound REST Layer
        PolicyWebResource["PolicyWebResource (REST /onos/v1/security/policies)"]
        EnforcementWebResource["EnforcementWebResource (REST /onos/v1/security/enforce)"]
        HostWebResource["HostWebResource (REST /onos/v1/security/hosts)"]
        MetricsWebResource["MetricsWebResource (REST /onos/v1/security/metrics)"]
        HealthWebResource["HealthWebResource (REST /onos/v1/security/health)"]
    end

    subgraph Service & Engine Layer
        PolicyEngineService["PolicyEngineService (PolicyEngineImpl)"]
        SecurityService["SecurityService (AppComponent)"]
        HostRegistryService["HostRegistryService (HostContextManager)"]
        ProtectedAssetsRegistry["ProtectedAssetsRegistryService (ProtectedAssetsRegistryImpl)"]
        SecurityConfig["SecurityConfig (NetworkConfigRegistry)"]
    end

    subgraph Event & Inter-Component Bus
        EventBus["ONOS EventBus / AbstractListenerManager<SecurityEvent, SecurityListener>"]
        HostContextManager["HostContextManager (ONOS HostListener)"]
    end

    subgraph Distributed Storage & State Layer
        SecurityStoreService["SecurityStoreService (SecurityStoreImpl)"]
        ConsistentMap["Atomix ConsistentMap / StorageService"]
        OnosCore["ONOS CoreService / ApplicationId"]
    end

    %% Northbound Wiring
    PolicyWebResource -->|getService| PolicyEngineService
    EnforcementWebResource -->|getService| SecurityService
    HostWebResource -->|getService| HostRegistryService
    MetricsWebResource -->|getService| SecurityService
    HealthWebResource -->|getService| ProtectedAssetsRegistry

    %% Core Application Wiring
    SecurityService -->|Reference| HostRegistryService
    SecurityService -->|Reference| OnosCore
    SecurityService -->|Sink / Post| EventBus

    %% Policy Engine Wiring
    PolicyEngineService -->|Reference| SecurityStoreService
    PolicyEngineService -->|Reference| ProtectedAssetsRegistry
    PolicyEngineService -->|Optional Reference| PolicyService["PolicyService (Stage 4 Hook)"]

    %% Host Context & Listener Wiring
    HostContextManager -->|Reference| SecurityStoreService
    HostContextManager -->|Optional Reference| TrustManagerService["TrustManagerService (Stage 4 Hook)"]
    HostContextManager -->|Listens| OnosHostProvider["ONOS HostService / HostListener"]
    HostContextManager -->|Publishes| EventBus

    %% Protected Assets Registry Wiring
    ProtectedAssetsRegistry -->|Reference| SecurityStoreService
    ProtectedAssetsRegistry -->|Reference| ClusterService["ONOS ClusterService"]

    %% Persistent Storage Wiring
    SecurityStoreService -->|Reference| ConsistentMap
    SecurityStoreService -->|Reference| OnosCore
```

---

## 2. Core Operational Dependency Pipelines

### A. Data Path 1: REST Policy Query Pipeline (`GET /onos/v1/security/policies`)
1. **REST Request**: Client queries `PolicyWebResource.getPolicies()`.
2. **Service Resolution**: `getService(PolicyEngineService.class)` resolves the singleton `PolicyEngineImpl`.
3. **Domain Evaluation**: `PolicyEngineImpl.getActivePolicies()` queries `SecurityStoreService.getAllPolicies()`.
4. **Persistent Map Lookup**: `SecurityStoreImpl` accesses the Atomix `ConsistentMap<String, Policy>` storage backend (`sdn-sentinel-policies`).
5. **DTO Isolation Mapping**: Domain `Policy` objects returned to the REST controller are strictly isolated and transformed using `DtoMapper.toPolicyDtoList(policies)`.
6. **JSON Serialization**: Clean `PolicyDto` instances (`policyId`, `name`, `priority`, `action`, `parameters`) are serialized to JSON without exposing internal domain state or storage primitives.

### B. Data Path 2: Host Event & Trust Processing (`HostService -> HostContextManager -> EventBus -> PolicyEngine -> SecurityStore`)
1. **Host Event Trigger**: ONOS `HostService` detects network host addition, migration, or update (`HostEvent`).
2. **Listener Processing**: `HostContextManager.InternalHostListener` captures `HOST_ADDED` or `HOST_UPDATED`.
3. **Trust & Context Evaluation**: `HostContextManager` constructs or updates `HostSecurityRecord` (`trustScore`, `behaviorScore`, `riskScore`), safely checking the optional `TrustManagerService` hook (`if (trustManager != null)`).
4. **Persistent Store Update**: `HostContextManager` persists the updated record via `SecurityStoreService.putHost(record)` into Atomix `ConsistentMap<String, HostSecurityRecord>` (`sdn-sentinel-hosts`).
5. **Event Notification**: `HostContextManager` constructs and posts a `SecurityEvent` across the centralized `EventBus`.
6. **Policy Engine Reaction**: `PolicyEngineImpl` consumes `SecurityEvent`, re-evaluating enforcement rules against `SecurityStoreService` and submitting any required enforcement actions to `SecurityService.submitEnforcement()`.

### C. Data Path 3: Protected Assets Initialization (`ProtectedAssetsLoader -> Registry -> SecurityStore -> PolicyEngine`)
1. **Component Activation**: `ProtectedAssetsRegistryImpl` activates in `SINGLETON` scope (`immediate = true`).
2. **Configuration Loader**: `reloadFromConfiguration()` locates `protected-assets.json` (`${karaf.etc}`, local `etc/`, or bundle classpath resources).
3. **Fail-Fast Schema Validation**: Checks schema version (`version == 1`) and validates every asset entry (`assetId`, `macAddress`, `vlanId`, `AssetType`). If any duplicate or malformed entry is detected, transaction aborts immediately (`RegistryState.FAILED`).
4. **Atomic Storage Swap**: On clean validation, `SecurityStoreService.clearAndPutProtectedAssets(candidateMap)` atomically overwrites the Atomix `ConsistentMap<String, ProtectedAsset>` (`sdn-sentinel-protected-assets`).
5. **Policy Verification**: `PolicyEngineImpl` accesses `ProtectedAssetsRegistryService.getAssetByMac(mac, vlan)` to ensure infrastructure VIPs and protected assets are excluded from quarantine actions.

---

## 3. OSGi Component Activation Determinism & Dependency Matrix

| Component Name | Scope / Immediate | Mandatory `@Reference` Dependencies | Optional Dependencies | Activation Order & Determinism |
| :--- | :--- | :--- | :--- | :--- |
| **`SecurityStoreImpl`** | `SINGLETON` (`immediate=true`) | `StorageService`, `CoreService` | None | **Tier 1 (Root)**: Activates first upon ONOS core readiness. |
| **`SecurityConfig`** | `DEFAULT` (`immediate=false`) | `NetworkConfigRegistry` | None | **Tier 1 (Config)**: Activates upon config event registration. |
| **`ProtectedAssetsRegistryImpl`** | `SINGLETON` (`immediate=true`) | `SecurityStoreService`, `ClusterService` | None | **Tier 2 (Registry)**: Activates immediately after `SecurityStoreService` satisfies storage reference. |
| **`PolicyEngineImpl`** | `SINGLETON` (`immediate=true`) | `SecurityStoreService`, `ProtectedAssetsRegistryService` | `PolicyService` | **Tier 3 (Engine)**: Activates after both `SecurityStoreService` and `ProtectedAssetsRegistryService` are active. |
| **`HostContextManager`** | `SINGLETON` (`immediate=true`) | `HostService`, `SecurityStoreService` | `TrustManagerService` | **Tier 3 (Context)**: Activates in parallel with `PolicyEngineImpl` once `SecurityStoreService` and ONOS `HostService` are satisfied. |
| **`AppComponent`** | `SINGLETON` (`immediate=true`) | `CoreService`, `HostRegistryService` | None | **Tier 4 (Top Application)**: Activates last once `HostRegistryService` (`HostContextManager`) is active and registered. |

---

## 4. Verification Summary
* **Dependency Cycles**: `ZERO` circular mandatory dependencies (`PASS`).
* **Optional Null-Safety**: All optional references (`TrustManagerService`, `PolicyService`) verified for null-check safety prior to invocation (`PASS`).
* **Service Scope Integrity**: All core services explicitly declared with `ServiceScope.SINGLETON` (`PASS`).
