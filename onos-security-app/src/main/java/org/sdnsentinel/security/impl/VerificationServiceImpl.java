package org.sdnsentinel.security.impl;

import org.onosproject.core.ApplicationId;
import org.onosproject.core.CoreService;
import org.onosproject.net.Device;
import org.onosproject.net.DeviceId;
import org.onosproject.net.device.DeviceService;
import org.onosproject.net.flow.FlowEntry;
import org.onosproject.net.flow.FlowRuleService;
import org.onosproject.net.flow.instructions.Instruction;
import org.onosproject.net.flow.instructions.Instructions;
import org.onosproject.net.meter.Band;
import org.onosproject.net.meter.Meter;
import org.onosproject.net.meter.MeterService;
import org.onosproject.net.meter.MeterState;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.service.VerificationService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import org.sdnsentinel.security.telemetry.TimingRecorder;
import org.sdnsentinel.security.model.telemetry.TransactionOutcome;
import org.sdnsentinel.security.telemetry.TimingRecorder.TelemetryCarrier;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Stage 5 OSGi component implementing {@link VerificationService}.
 * Performs deep read-back verification of installed flows/meters and confirms complete rule withdrawal
 * during atomic rollback (`verifyNoFlowsExist`).
 */
@Component(immediate = true, service = VerificationService.class)
public class VerificationServiceImpl implements VerificationService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected FlowRuleService flowRuleService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected DeviceService deviceService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected CoreService coreService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected MeterService meterService;

    private ApplicationId appId;

    @Activate
    protected void activate() {
        log.info("Activating VerificationServiceImpl (Stage 5 Closed-Loop Read-Back Engine)...");
        if (coreService != null) {
            appId = coreService.registerApplication(SecurityConstants.APP_ID);
        }
        log.info("VerificationServiceImpl activated.");
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating VerificationServiceImpl...");
        log.info("VerificationServiceImpl deactivated.");
    }

    @Override
    public boolean verifyFlows(HostSecurityRecord host, Set<String> expectedFlowIds, ActionProfile profile, TelemetryCarrier telemetry) {
        TimingRecorder.markVerificationBegin(telemetry);
        boolean requiresActiveFlow = profile != null && profile != ActionProfile.ALLOW_NORMAL;
        if ((expectedFlowIds == null || expectedFlowIds.isEmpty()) && !requiresActiveFlow) {
            TimingRecorder.recordOutcome(telemetry, TransactionOutcome.SUCCESS);
            TimingRecorder.markVerificationComplete(telemetry);
            return true;
        }
        if (flowRuleService == null || appId == null || host == null || host.getMac() == null) {
            if (!requiresActiveFlow && (flowRuleService == null || appId == null)) {
                log.debug("ONOS FlowRuleService unmounted during permissive verification check");
                TimingRecorder.recordOutcome(telemetry, TransactionOutcome.SUCCESS);
                TimingRecorder.markVerificationComplete(telemetry);
                return true;
            }
            TimingRecorder.recordOutcome(telemetry, TransactionOutcome.VERIFICATION_FAILED);
            TimingRecorder.markFailure(telemetry);
            return false;
        }

        long expectedCookie = FlowBuilder.computeAppCookie(host.getMac());
        String normMac = host.getMac().trim().toUpperCase();
        DeviceId expectedDevice = (host.getSwitchId() != null && !"Unknown".equalsIgnoreCase(host.getSwitchId().trim()))
                ? DeviceId.deviceId(host.getSwitchId().trim())
                : null;
        boolean passed = false;
        Set<String> matchedIds = new HashSet<>();

        // Asynchronous OpenFlow propagation requires a retry loop
        for (int attempt = 1; attempt <= SecurityConstants.VERIFICATION_RETRIES; attempt++) {
            long retryBeginNs = System.nanoTime();
            matchedIds.clear();
            for (FlowEntry entry : flowRuleService.getFlowEntriesById(appId)) {
                if (expectedDevice != null && !expectedDevice.equals(entry.deviceId())) {
                    continue;
                }
                if (entry.table().type() == org.onosproject.net.flow.TableId.Type.INDEX
                        && ((org.onosproject.net.flow.IndexTableId) entry.table()).id() == SecurityConstants.ENFORCEMENT_TABLE_ID
                        && entry.state() == FlowEntry.FlowEntryState.ADDED
                        && isHostOwnedFlow(entry, expectedCookie, normMac)) {
                    matchedIds.add(entry.id().toString());
                }
            }

            passed = (expectedFlowIds != null && !expectedFlowIds.isEmpty())
                    ? matchedIds.containsAll(expectedFlowIds)
                    : !matchedIds.isEmpty();
            long retryDurationNs = System.nanoTime() - retryBeginNs;
            TimingRecorder.markVerificationRetry(telemetry, retryDurationNs);

            if (passed) {
                break;
            }
            
            if (attempt < SecurityConstants.VERIFICATION_RETRIES) {
                try {
                    Thread.sleep(SecurityConstants.VERIFICATION_DELAY_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    TimingRecorder.recordOutcome(telemetry, TransactionOutcome.VERIFICATION_FAILED);
                    TimingRecorder.markFailure(telemetry);
                    break;
                }
            }
        }

        if (!passed) {
            log.warn("[Stage 5 Drift/Error] Verification failed for host {}: expected flows {} but active switch Table {} has {}",
                    host.getMac(), expectedFlowIds, SecurityConstants.ENFORCEMENT_TABLE_ID, matchedIds);
            TimingRecorder.recordOutcome(telemetry, TransactionOutcome.VERIFICATION_FAILED);
            TimingRecorder.markFailure(telemetry);
        } else {
            TimingRecorder.recordOutcome(telemetry, TransactionOutcome.SUCCESS);
            TimingRecorder.markVerificationComplete(telemetry);
        }
        return passed;
    }

    private static boolean isHostOwnedFlow(FlowEntry entry, long expectedCookie, String normMac) {
        if (entry == null) {
            return false;
        }
        if (entry.id() != null && entry.id().value() == expectedCookie) {
            return true;
        }
        // A1.2 GAP-11: Structured Ethernet criterion matching only (no raw substring fallback)
        if (entry.selector() != null && entry.selector().criteria() != null && normMac != null) {
            for (org.onosproject.net.flow.criteria.Criterion c : entry.selector().criteria()) {
                if (c instanceof org.onosproject.net.flow.criteria.EthCriterion) {
                    org.onosproject.net.flow.criteria.EthCriterion eth = (org.onosproject.net.flow.criteria.EthCriterion) c;
                    if ((eth.type() == org.onosproject.net.flow.criteria.Criterion.Type.ETH_SRC
                            || eth.type() == org.onosproject.net.flow.criteria.Criterion.Type.ETH_DST)
                            && eth.mac() != null && eth.mac().toString().equalsIgnoreCase(normMac)) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    @Override
    public boolean verifyFlows(HostSecurityRecord host, Set<String> expectedFlowIds, ActionProfile profile) {
        return verifyFlows(host, expectedFlowIds, profile, null);
    }

    @Override
    public boolean verifyMeters(HostSecurityRecord host, Set<String> expectedMeterIds, MeterProfile profile, TelemetryCarrier telemetry) {
        Long expectedRateKbps = resolveExpectedRateKbps(profile, telemetry);
        if ((expectedMeterIds == null || expectedMeterIds.isEmpty()) && profile == null && expectedRateKbps == null) {
            return true;
        }
        if (meterService == null || appId == null || host == null || host.getMac() == null) {
            return false; // Fail closed when ONOS MeterService/appId or host identity is unavailable
        }

        String switchId = (host.getSwitchId() != null && !"Unknown".equalsIgnoreCase(host.getSwitchId().trim()))
                ? host.getSwitchId().trim()
                : null;
        if (switchId == null) {
            return false;
        }
        DeviceId devId = DeviceId.deviceId(switchId);

        if (profile != null && expectedRateKbps == null) {
            return false;
        }

        // Require host-specific meter IDs (explicit expectedMeterIds or bound to host's Table 0 flow rules)
        Set<String> targetMeterIds = new HashSet<>();
        if (expectedMeterIds != null && !expectedMeterIds.isEmpty()) {
            targetMeterIds.addAll(expectedMeterIds);
        } else if (flowRuleService != null) {
            targetMeterIds.addAll(resolveHostBoundMeterIds(host.getMac(), devId));
        }
        if (targetMeterIds.isEmpty()) {
            log.warn("[Stage 5 Drift/Error] No host-bound meter IDs found on {} for host {}; refusing cross-host meter verification",
                    devId, host.getMac());
            return false;
        }

        boolean passed = false;

        for (int attempt = 1; attempt <= SecurityConstants.VERIFICATION_RETRIES; attempt++) {
            java.util.List<Meter> activeMeters = new java.util.ArrayList<>();
            for (Meter meter : meterService.getMeters(devId)) {
                if (meter.appId() != null && meter.appId().equals(appId)
                        && (meter.deviceId() == null || devId.equals(meter.deviceId()))
                        && meter.state() == MeterState.ADDED) {
                    activeMeters.add(meter);
                }
            }

            boolean allMatched = true;
            for (String expectedId : targetMeterIds) {
                Meter matchedMeter = null;
                for (Meter m : activeMeters) {
                    if (MeterManagerImpl.matchesMeterId(m.meterCellId(), expectedId)) {
                        matchedMeter = m;
                        break;
                    }
                }
                if (matchedMeter == null || !meterMatchesRate(matchedMeter, expectedRateKbps)) {
                    allMatched = false;
                    break;
                }
            }
            if (allMatched) {
                passed = true;
                break;
            }
            if (attempt < SecurityConstants.VERIFICATION_RETRIES) {
                try {
                    Thread.sleep(SecurityConstants.VERIFICATION_DELAY_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }

        if (!passed) {
            log.warn("[Stage 5 Drift/Error] Meter verification failed for host {} on {}: expectedMeters={} expectedRateKbps={}",
                    host.getMac(), devId, targetMeterIds, expectedRateKbps);
        }
        return passed;
    }

    private Set<String> resolveHostBoundMeterIds(String mac, DeviceId devId) {
        if (flowRuleService == null || appId == null || mac == null) {
            return Collections.emptySet();
        }
        long expectedCookie = FlowBuilder.computeAppCookie(mac);
        String normMac = mac.trim().toUpperCase();
        Set<String> ids = new HashSet<>();
        for (FlowEntry entry : flowRuleService.getFlowEntriesById(appId)) {
            if (devId != null && !devId.equals(entry.deviceId())) {
                continue;
            }
            if (entry.table().type() == org.onosproject.net.flow.TableId.Type.INDEX
                    && ((org.onosproject.net.flow.IndexTableId) entry.table()).id() == SecurityConstants.ENFORCEMENT_TABLE_ID
                    && (entry.state() == FlowEntry.FlowEntryState.ADDED || entry.state() == FlowEntry.FlowEntryState.PENDING_ADD)
                    && isHostOwnedFlow(entry, expectedCookie, normMac)
                    && entry.treatment() != null) {
                for (Instructions.MeterInstruction mi : entry.treatment().meters()) {
                    if (mi.meterId() != null) {
                        ids.add(MeterManagerImpl.formatMeterCellId(mi.meterId()));
                    }
                }
                for (Instruction ins : entry.treatment().allInstructions()) {
                    if (ins instanceof Instructions.MeterInstruction) {
                        Instructions.MeterInstruction mi = (Instructions.MeterInstruction) ins;
                        if (mi.meterId() != null) {
                            ids.add(MeterManagerImpl.formatMeterCellId(mi.meterId()));
                        }
                    }
                }
            }
        }
        return ids;
    }

    @Override
    public boolean verifyMeters(HostSecurityRecord host, Set<String> expectedMeterIds, MeterProfile profile) {
        return verifyMeters(host, expectedMeterIds, profile, null);
    }

    private static Long resolveExpectedRateKbps(MeterProfile profile, TelemetryCarrier telemetry) {
        if (telemetry instanceof EnforcementContext) {
            EnforcementContext ctx = (EnforcementContext) telemetry;
            if (ctx.getDecision() != null && ctx.getDecision().getCustomRateKbps() != null) {
                return ctx.getDecision().getCustomRateKbps().longValue();
            }
        }
        if (profile == null) {
            return null;
        }
        switch (profile) {
            case LOW:
                return (long) SecurityConstants.RATE_LOW_KBPS;
            case HIGH:
                return (long) SecurityConstants.RATE_HIGH_KBPS;
            case MEDIUM:
            default:
                return (long) SecurityConstants.RATE_MEDIUM_KBPS;
        }
    }

    private static boolean meterMatchesRate(Meter meter, Long expectedRateKbps) {
        if (meter.unit() != Meter.Unit.KB_PER_SEC) {
            return false;
        }
        if (expectedRateKbps == null) {
            return true;
        }
        if (meter.bands() == null || meter.bands().isEmpty()) {
            return false;
        }
        for (Band band : meter.bands()) {
            if (band.type() == Band.Type.DROP && band.rate() == expectedRateKbps) {
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean verifyNoFlowsExist(String mac, String deviceId) {
        if (mac == null || mac.trim().isEmpty()) return true;
        if (flowRuleService == null || appId == null) return true;

        String normMac = mac.trim().toUpperCase();
        DeviceId expectedDevice = (deviceId != null && !deviceId.trim().isEmpty() && !"Unknown".equalsIgnoreCase(deviceId.trim()))
                ? DeviceId.deviceId(deviceId.trim())
                : null;
        try {
            Thread.sleep(SecurityConstants.VERIFICATION_DELAY_MS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }

        long expectedCookie = FlowBuilder.computeAppCookie(normMac);
        for (FlowEntry entry : flowRuleService.getFlowEntriesById(appId)) {
            if (expectedDevice != null && !expectedDevice.equals(entry.deviceId())) {
                continue;
            }
            if (entry.table().type() == org.onosproject.net.flow.TableId.Type.INDEX
                    && ((org.onosproject.net.flow.IndexTableId) entry.table()).id() == SecurityConstants.ENFORCEMENT_TABLE_ID
                    && isHostOwnedFlow(entry, expectedCookie, normMac)) {
                if (entry.state() == FlowEntry.FlowEntryState.ADDED || entry.state() == FlowEntry.FlowEntryState.PENDING_ADD) {
                    log.warn("[Stage 5 Rollback Check] Residual security flow {} actively exists in Table {} for MAC {}",
                            entry.id(), SecurityConstants.ENFORCEMENT_TABLE_ID, normMac);
                    return false;
                }
            }
        }
        log.info("[Stage 5 Rollback Check] Confirmed 0 residual security flows in Table {} for MAC {}", SecurityConstants.ENFORCEMENT_TABLE_ID, normMac);
        return true;
    }

    @Override
    public boolean verifyNoMetersExist(String mac, Set<String> expectedMeterIds, String deviceId) {
        if (expectedMeterIds == null || expectedMeterIds.isEmpty()) {
            return true;
        }
        if (meterService == null || appId == null) {
            return false; // Fail closed when MeterService unavailable
        }
        DeviceId expectedDevice = (deviceId != null && !deviceId.trim().isEmpty() && !"Unknown".equalsIgnoreCase(deviceId.trim()))
                ? DeviceId.deviceId(deviceId.trim())
                : null;
        if (expectedDevice == null) {
            return false;
        }
        for (Meter meter : meterService.getMeters(expectedDevice)) {
            if (meter.appId() != null && meter.appId().equals(appId)
                    && (meter.state() == MeterState.ADDED || meter.state() == MeterState.PENDING_ADD)) {
                for (String expected : expectedMeterIds) {
                    if (MeterManagerImpl.matchesMeterId(meter.meterCellId(), expected)) {
                        log.warn("[Stage 5 Rollback Check] Residual meter {} still active (state={}) on {} for MAC {}",
                                meter.meterCellId(), meter.state(), expectedDevice, mac);
                        return false;
                    }
                }
            }
        }
        return true;
    }

    @Override
    public boolean isDeviceReachable(String deviceId) {
        if (deviceId == null || deviceId.trim().isEmpty()) return false;
        if (deviceService == null) return true; // Offline/test mode
        return deviceService.isAvailable(DeviceId.deviceId(deviceId));
    }

    // --- Dependency Setters for Unit/Integration Tests ---
    public void setFlowRuleService(FlowRuleService flowRuleService) { this.flowRuleService = flowRuleService; }
    public void setDeviceService(DeviceService deviceService) { this.deviceService = deviceService; }
    public void setMeterService(MeterService meterService) { this.meterService = meterService; }
    public void setCoreService(CoreService coreService) {
        this.coreService = coreService;
        if (coreService != null) {
            this.appId = coreService.registerApplication(SecurityConstants.APP_ID);
        }
    }
}
