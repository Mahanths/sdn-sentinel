# Phase 11 Resolution Plan: Fixes for Warnings, OSGi, and Benchmarks

## Goal
Resolve all OSGi package resolution failures, migrate deprecated ONOS APIs, document ONOS OpenFlow startup behaviors, and fix the `benchmark_perf700.py` reporting script. No warnings will be suppressed; all will be structurally addressed as per the strict Phase 11 Rules.

## User Review Required
Please review my technical diagnosis and proposed fixes for the 7 points you provided. Do you approve of this plan to clean up the Phase 11 foundation?

## Proposed Changes

### 1. OSGi Package Resolution Failure (CRITICAL)
- **Root Cause**: While `org.sdnsentinel.security.model.telemetry` is explicitly exported in our `pom.xml`, the Bnd plugin automatically injects it back into `<Import-Package>`, which causes OSGi resolution cycles in some Karaf environments where it attempts to resolve its own package externally.
- **Fix**: We will append `!org.sdnsentinel.security.*` to the `<Import-Package>` instruction in `pom.xml`. This prevents the bundle from importing its own internal packages, completely eliminating the "missing requirement" error.

### 2. Deprecated API Warning (`VerificationServiceImpl`)
- **Root Cause**: `flowRuleService.getFlowEntriesById(appId)` is deprecated in ONOS 2.7.0.
- **Fix**: We will replace it with the modern equivalent: iterating over `deviceService.getAvailableDevices()` and calling `flowRuleService.getFlowEntries(device.id())`, filtering the resulting `FlowEntry` stream by `appId`. This provides identical behavior without suppressing warnings.

### 3. ONOS OpenFlow Warnings
- **Root Cause**: `Dropping messages for switch ... because channel is not connected` occurs when OpenFlow groups/meters are polled *before* the switch transitions to `MASTER` state.
- **Diagnosis**: This is an internal ONOS OpenFlow subsystem startup artifact. `DefaultSwitchHandshaker` drops these background stat polls until the handshake completes.
- **Action**: No code changes needed in SDN Sentinel. We will formally document this as expected ONOS startup behaviour.

### 4. Meter Statistics Warnings
- **Root Cause**: `MeterStatsCollector` is an internal ONOS core component (`org.onosproject.net.meter.impl.MeterStatsCollector`), not part of SDN Sentinel.
- **Action**: Since we do not control this thread, we cannot prevent premature polling. We will document this as an upstream ONOS component behavior.

### 5. Benchmark Issue ("No successful requests recorded")
- **Root Cause**: Because the OSGi bundle failed to load (due to Issue #1), the SDN Sentinel REST API was offline, returning `HTTP 404` for all benchmark requests. The Python script correctly caught these errors, but a logic bug at line 232 (`if not self.latencies: return`) caused the script to exit *before* printing the failure breakdown.
- **Fix**: We will fix `benchmark_perf700.py` to print the failure breakdown *even if* `self.latencies` is empty. Once the OSGi bug is fixed, the REST API will come back online, and the benchmark will naturally succeed.

### 6. SSH Timeout Warnings
- **Action**: Documented as expected idle timeout.

### 7. Phase 11 Strict Warning Policy
- **Action**: Confirmed. Zero `@SuppressWarnings` will be used for these fixes. We will execute `mvn clean compile -Xlint:deprecation` to prove the warnings are structurally eliminated.

## Verification Plan
1. Run `mvn clean compile -Xlint:deprecation` to confirm 0 warnings.
2. Run `mvn clean install -DskipTests` to confirm valid OSGi generation.
3. You will redeploy the app and run `benchmark_perf700.py` to confirm the REST API is online and responding with `202 ACCEPTED`.
