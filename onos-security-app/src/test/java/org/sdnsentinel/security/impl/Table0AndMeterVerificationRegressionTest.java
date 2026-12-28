package org.sdnsentinel.security.impl;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.onlab.packet.MacAddress;
import org.onosproject.core.ApplicationId;
import org.onosproject.core.CoreService;
import org.onosproject.core.DefaultApplicationId;
import org.onosproject.net.DefaultDevice;
import org.onosproject.net.Device;
import org.onosproject.net.DeviceId;
import org.onosproject.net.PortNumber;
import org.onosproject.net.device.DeviceService;
import org.onosproject.net.flow.DefaultFlowEntry;
import org.onosproject.net.flow.DefaultFlowRule;
import org.onosproject.net.flow.DefaultTrafficSelector;
import org.onosproject.net.flow.DefaultTrafficTreatment;
import org.onosproject.net.flow.FlowEntry;
import org.onosproject.net.flow.FlowRule;
import org.onosproject.net.flow.FlowRuleService;
import org.onosproject.net.flow.IndexTableId;
import org.onosproject.net.flow.instructions.Instruction;
import org.onosproject.net.flow.instructions.Instructions;
import org.onosproject.net.meter.Band;
import org.onosproject.net.meter.DefaultBand;
import org.onosproject.net.meter.Meter;
import org.onosproject.net.meter.MeterCellId;
import org.onosproject.net.meter.MeterId;
import org.onosproject.net.meter.MeterRequest;
import org.onosproject.net.meter.MeterService;
import org.onosproject.net.meter.MeterState;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.impl.coordinator.RecoveryCoordinatorImpl;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.service.DataplaneAdapter;
import org.sdnsentinel.security.service.VerificationConfidence;
import org.sdnsentinel.security.service.VerificationContext;
import org.sdnsentinel.security.service.verifier.ConsistencyVerifier;
import org.sdnsentinel.security.service.verifier.DriftVerifier;
import org.sdnsentinel.security.service.verifier.FlowVerifier;

import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Regression test for Gate 2 Table 0 & meter verification fixes:
 * - MeterId hex/decimal consistency (MeterId(10) "a", MeterId(16) "10")
 * - SI fallback rate & customRateKbps proportional burst
 * - Preservation of Table 0 OpenFlow installation and verification
 * - Real closed-loop VerificationServiceImpl.verifyMeters() + deviceId filtering
 * - OnosDataplaneAdapter, FlowVerifier/DriftVerifier/ConsistencyVerifier Table 0 alignment
 * - RecoveryCoordinatorImpl APP_ID and orphan meter withdrawal
 */
public class Table0AndMeterVerificationRegressionTest {

    private static final String TEST_MAC = "00:11:22:33:44:55";
    private static final DeviceId DEV_1 = DeviceId.deviceId("of:0000000000000001");
    private static final DeviceId DEV_OTHER = DeviceId.deviceId("of:0000000000000099");

    private static HostSecurityRecord makeHost(String mac, String switchId) {
        HostLocationContext loc = HostLocationContext.of(HostKey.of(mac, "None"), "10.0.0.10", switchId, "1");
        return new HostSecurityRecord(loc);
    }

    private static Meter mockMeter(ApplicationId appId, long id, DeviceId devId, MeterState state, long rateKbps) {
        Meter m = mock(Meter.class);
        when(m.appId()).thenReturn(appId);
        when(m.meterCellId()).thenReturn(MeterId.meterId(id));
        when(m.deviceId()).thenReturn(devId);
        when(m.state()).thenReturn(state);
        when(m.unit()).thenReturn(Meter.Unit.KB_PER_SEC);
        Band band = DefaultBand.builder().ofType(Band.Type.DROP).withRate(rateKbps).burstSize(rateKbps / 2).build();
        when(m.bands()).thenReturn(Collections.singletonList(band));
        return m;
    }

    @Test
    public void testMeterManagerAndFlowManagerHandleIdsAboveNineInTable0() {
        CoreService coreService = mock(CoreService.class);
        ApplicationId appId = new DefaultApplicationId(42, SecurityConstants.APP_ID);
        when(coreService.registerApplication(SecurityConstants.APP_ID)).thenReturn(appId);

        MeterService meterService = mock(MeterService.class);
        AtomicInteger submitCounter = new AtomicInteger(0);
        List<MeterRequest> capturedMeterReqs = new ArrayList<>();
        doAnswer(inv -> {
            MeterRequest req = inv.getArgument(0);
            capturedMeterReqs.add(req);
            long assignedId = submitCounter.getAndIncrement() == 0 ? 10L : 16L; // "a" and "10" in hex!
            return mockMeter(appId, assignedId, DEV_1, MeterState.ADDED, req.bands().iterator().next().rate());
        }).when(meterService).submit(any(MeterRequest.class));

        MeterManagerImpl meterManager = new MeterManagerImpl();
        meterManager.setCoreService(coreService);
        meterManager.setMeterService(meterService);

        HostSecurityRecord host = makeHost(TEST_MAC, DEV_1.toString());
        // Verify customRateKbps scales burst (= 2500/2 = 1250) and returns canonical decimal IDs ["10", "16"]
        List<String> created = meterManager.createMeters(host, null, 2500, "TX-CUSTOM");
        assertEquals(Arrays.asList("10", "16"), created);
        assertEquals(2500L, capturedMeterReqs.get(0).bands().iterator().next().rate());
        assertEquals(1250L, capturedMeterReqs.get(0).bands().iterator().next().burst());

        // Verify null profile + null customRateKbps falls back to decimal SI 1000 Kbps (not legacy 1024)
        meterManager.createMeters(makeHost("AA:BB:CC:DD:EE:FF", DEV_1.toString()), null, null, "TX-SI-DEFAULT");
        assertEquals(1000L, capturedMeterReqs.get(2).bands().iterator().next().rate());

        // Verify verifyMetersExist matches both decimal "16" and ONOS hex "a" for MeterId(10)
        Meter active10 = mockMeter(appId, 10L, DEV_1, MeterState.ADDED, 2500L);
        Meter active16 = mockMeter(appId, 16L, DEV_1, MeterState.ADDED, 2500L);
        when(meterService.getMeters(DEV_1)).thenReturn(Arrays.asList(active10, active16));
        assertTrue(meterManager.verifyMetersExist(new HashSet<>(Arrays.asList("10", "16")), DEV_1.toString()));
        assertTrue(meterManager.verifyMetersExist(new HashSet<>(Arrays.asList("a", "0x10")), DEV_1.toString()));

        // Verify FlowManagerImpl parses both decimal ("16") AND hex ("a") and installs Table 0 flows with exact MeterIds
        FlowRuleService flowRuleService = mock(FlowRuleService.class);
        FlowManagerImpl flowManager = new FlowManagerImpl();
        flowManager.setCoreService(coreService);
        flowManager.setFlowRuleService(flowRuleService);

        Set<String> installed = flowManager.installRateLimitFlows(host, ActionProfile.RATE_LIMIT_HIGH, Arrays.asList("a", "16"), "TX-RATE");
        assertEquals(2, installed.size());

        ArgumentCaptor<FlowRule> ruleCaptor = ArgumentCaptor.forClass(FlowRule.class);
        verify(flowRuleService, atLeastOnce()).applyFlowRules(ruleCaptor.capture());

        Set<Long> attachedMeterIds = new HashSet<>();
        for (FlowRule r : ruleCaptor.getAllValues()) {
            assertEquals(0, ((IndexTableId) r.table()).id(), "All enforcement rules must remain on Table 0");
            assertEquals(SecurityConstants.PRIORITY_RATE_LIMIT, r.priority());
            for (Instructions.MeterInstruction mi : r.treatment().meters()) {
                attachedMeterIds.add(mi.meterId().id());
            }
            for (Instruction ins : r.treatment().allInstructions()) {
                if (ins instanceof Instructions.MeterInstruction) {
                    attachedMeterIds.add(((Instructions.MeterInstruction) ins).meterId().id());
                }
            }
        }
        assertEquals(new HashSet<>(Arrays.asList(10L, 16L)), attachedMeterIds);
    }

    @Test
    public void testVerificationServiceChecksTable0DeviceAndMeterBandRates() {
        CoreService coreService = mock(CoreService.class);
        ApplicationId appId = new DefaultApplicationId(42, SecurityConstants.APP_ID);
        when(coreService.registerApplication(SecurityConstants.APP_ID)).thenReturn(appId);

        FlowRuleService flowRuleService = mock(FlowRuleService.class);
        MeterService meterService = mock(MeterService.class);
        DeviceService deviceService = mock(DeviceService.class);
        when(deviceService.isAvailable(DEV_1)).thenReturn(true);

        VerificationServiceImpl verifier = new VerificationServiceImpl();
        verifier.setCoreService(coreService);
        verifier.setFlowRuleService(flowRuleService);
        verifier.setMeterService(meterService);
        verifier.setDeviceService(deviceService);

        HostSecurityRecord host = makeHost(TEST_MAC, DEV_1.toString());

        FlowRule wrongTableRule = DefaultFlowRule.builder()
                .forDevice(DEV_1)
                .withSelector(DefaultTrafficSelector.builder().matchEthSrc(MacAddress.valueOf(TEST_MAC)).build())
                .withTreatment(DefaultTrafficTreatment.builder().drop().build())
                .withPriority(40000).forTable(100).fromApp(appId).makePermanent().build();
        FlowRule wrongSwitchRule = DefaultFlowRule.builder()
                .forDevice(DEV_OTHER)
                .withSelector(DefaultTrafficSelector.builder().matchEthSrc(MacAddress.valueOf(TEST_MAC)).build())
                .withTreatment(DefaultTrafficTreatment.builder().drop().build())
                .withPriority(40000).forTable(0).fromApp(appId).makePermanent().build();
        FlowRule validTable0Rule = DefaultFlowRule.builder()
                .forDevice(DEV_1)
                .withSelector(DefaultTrafficSelector.builder().matchEthSrc(MacAddress.valueOf(TEST_MAC)).build())
                .withTreatment(DefaultTrafficTreatment.builder().drop().build())
                .withPriority(40000).forTable(0).fromApp(appId).makePermanent().build();

        when(flowRuleService.getFlowEntriesById(appId)).thenReturn(Arrays.asList(
                new DefaultFlowEntry(wrongTableRule, FlowEntry.FlowEntryState.ADDED, 1, 0, 0),
                new DefaultFlowEntry(wrongSwitchRule, FlowEntry.FlowEntryState.ADDED, 1, 0, 0)
        ));
        assertFalse(verifier.verifyFlows(host, Collections.singleton(validTable0Rule.id().toString()), ActionProfile.HARD_BLOCK));

        when(flowRuleService.getFlowEntriesById(appId)).thenReturn(Collections.singletonList(
                new DefaultFlowEntry(validTable0Rule, FlowEntry.FlowEntryState.ADDED, 1, 0, 0)
        ));
        assertTrue(verifier.verifyFlows(host, Collections.singleton(validTable0Rule.id().toString()), ActionProfile.HARD_BLOCK));

        // Closed-loop verifyMeters checks state AND expected SI / custom rate
        Meter mRemove = mockMeter(appId, 16L, DEV_1, MeterState.PENDING_REMOVE, 512L);
        when(meterService.getMeters(DEV_1)).thenReturn(Collections.singletonList(mRemove));
        assertFalse(verifier.verifyMeters(host, Collections.singleton("16"), MeterProfile.LOW));

        Meter mWrongRate = mockMeter(appId, 16L, DEV_1, MeterState.ADDED, 5000L); // Stale 5000 when LOW=512 expected!
        when(meterService.getMeters(DEV_1)).thenReturn(Collections.singletonList(mWrongRate));
        assertFalse(verifier.verifyMeters(host, Collections.singleton("16"), MeterProfile.LOW));

        Meter mLow = mockMeter(appId, 16L, DEV_1, MeterState.ADDED, 512L);
        when(meterService.getMeters(DEV_1)).thenReturn(Collections.singletonList(mLow));
        assertTrue(verifier.verifyMeters(host, Collections.singleton("16"), MeterProfile.LOW));

        Meter mCustom = mockMeter(appId, 17L, DEV_1, MeterState.ADDED, 2500L);
        when(meterService.getMeters(DEV_1)).thenReturn(Collections.singletonList(mCustom));
        PolicyDecision customDecision = new PolicyDecision(TEST_MAC, "None", "POL-CUSTOM",
                SecurityState.RATE_LIMITED, ActionProfile.RATE_LIMIT_MEDIUM, MeterProfile.MEDIUM,
                "Custom", false, 1000L, 2500);
        EnforcementContext customCtx = EnforcementContext.create(host, customDecision, "COR-CUST");
        assertTrue(verifier.verifyMeters(host, Collections.singleton("17"), MeterProfile.MEDIUM, customCtx));
    }

    @Test
    public void testDataplaneAdapterModularVerifiersAndRecoveryUseTable0AndAppId() throws Exception {
        assertEquals(0, SecurityConstants.ENFORCEMENT_TABLE_ID);

        CoreService coreService = mock(CoreService.class);
        ApplicationId appId = new DefaultApplicationId(42, SecurityConstants.APP_ID);
        when(coreService.registerApplication(SecurityConstants.APP_ID)).thenReturn(appId);

        FlowRuleService flowRuleService = mock(FlowRuleService.class);
        MeterService meterService = mock(MeterService.class);
        DeviceService deviceService = mock(DeviceService.class);

        FlowRule dropDev1 = DefaultFlowRule.builder()
                .forDevice(DEV_1)
                .withSelector(DefaultTrafficSelector.builder().matchEthSrc(MacAddress.valueOf(TEST_MAC)).build())
                .withTreatment(DefaultTrafficTreatment.builder().drop().build())
                .withPriority(40000).forTable(0).fromApp(appId).makePermanent().build();
        FlowRule permitDev1 = DefaultFlowRule.builder()
                .forDevice(DEV_1)
                .withSelector(DefaultTrafficSelector.builder().matchEthSrc(MacAddress.valueOf(TEST_MAC)).build())
                .withTreatment(DefaultTrafficTreatment.builder().setOutput(PortNumber.NORMAL).build())
                .withPriority(40005).forTable(0).fromApp(appId).makePermanent().build();
        FlowRule otherDev = DefaultFlowRule.builder()
                .forDevice(DEV_OTHER)
                .withSelector(DefaultTrafficSelector.builder().matchEthSrc(MacAddress.valueOf(TEST_MAC)).build())
                .withTreatment(DefaultTrafficTreatment.builder().drop().build())
                .withPriority(40000).forTable(0).fromApp(appId).makePermanent().build();

        when(flowRuleService.getFlowEntriesById(appId)).thenReturn(Arrays.asList(
                new DefaultFlowEntry(dropDev1, FlowEntry.FlowEntryState.ADDED, 1, 0, 0),
                new DefaultFlowEntry(permitDev1, FlowEntry.FlowEntryState.ADDED, 1, 0, 0),
                new DefaultFlowEntry(otherDev, FlowEntry.FlowEntryState.ADDED, 1, 0, 0)
        ));

        Meter activeMeter = mockMeter(appId, 16L, DEV_1, MeterState.ADDED, 1000L);
        Meter staleMeter = mockMeter(appId, 17L, DEV_1, MeterState.PENDING_REMOVE, 512L);
        when(meterService.getMeters(DEV_1)).thenReturn(Arrays.asList(activeMeter, staleMeter));

        OnosDataplaneAdapter adapter = new OnosDataplaneAdapter();
        adapter.setFlowRuleService(flowRuleService);
        adapter.setMeterService(meterService);
        adapter.setDeviceService(deviceService);
        // Inject CoreService via reflection or package field
        adapter.coreService = coreService;
        adapter.activate();

        Set<String> flowIdsDev1 = adapter.readFlowIds(DEV_1.toString(), 0, TEST_MAC);
        assertEquals(2, flowIdsDev1.size(), "Must only count Table 0 flows on DEV_1 (not DEV_OTHER)");
        assertTrue(flowIdsDev1.contains(dropDev1.id().toString()));
        assertFalse(flowIdsDev1.contains(otherDev.id().toString()));

        Set<String> activeMeters = adapter.readMeterIds(DEV_1.toString());
        assertEquals(Collections.singleton("16"), activeMeters, "Must exclude PENDING_REMOVE meters and format decimal ID");

        // Modular verifiers inspect Table 0 via DataplaneAdapter and inspect treatments included by OnosDataplaneAdapter
        VerificationContext ctxNormal = VerificationContext.of("TX-VER", TEST_MAC, DEV_1.toString(),
                "NONE", ActionProfile.ALLOW_NORMAL, null, Collections.emptySet(), Collections.emptySet());
        assertEquals(VerificationConfidence.DRIFT, new DriftVerifier(adapter).verify(ctxNormal).getStatus());
        assertEquals(VerificationConfidence.DRIFT, new ConsistencyVerifier(adapter).verify(ctxNormal).getStatus());

        VerificationContext ctxBlock = VerificationContext.of("TX-BLK", TEST_MAC, DEV_1.toString(),
                "POL-BLK", ActionProfile.HARD_BLOCK, null, Collections.singleton(dropDev1.id().toString()), Collections.emptySet());
        assertEquals(VerificationConfidence.MATCH, new FlowVerifier(adapter).verify(ctxBlock).getStatus());

        // RecoveryCoordinatorImpl withdraws unreferenced orphan meter while preserving referenced meter (16)
        Device mockDev = mock(DefaultDevice.class);
        when(mockDev.id()).thenReturn(DEV_1);
        when(deviceService.getAvailableDevices()).thenReturn(Collections.singletonList(mockDev));
        FlowRule meteredFlow = DefaultFlowRule.builder()
                .forDevice(DEV_1)
                .withSelector(DefaultTrafficSelector.builder().matchEthSrc(MacAddress.valueOf(TEST_MAC)).build())
                .withTreatment(DefaultTrafficTreatment.builder().meter(MeterId.meterId(16L)).setOutput(PortNumber.NORMAL).build())
                .withPriority(22000).forTable(0).fromApp(appId).makePermanent().build();
        when(flowRuleService.getFlowEntries(DEV_1)).thenReturn(Collections.singletonList(
                new DefaultFlowEntry(meteredFlow, FlowEntry.FlowEntryState.ADDED, 1, 0, 0)));

        Meter orphanMeter = mockMeter(appId, 18L, DEV_1, MeterState.ADDED, 512L);
        when(meterService.getMeters(DEV_1)).thenReturn(Arrays.asList(activeMeter, orphanMeter));

        RecoveryCoordinatorImpl recovery = new RecoveryCoordinatorImpl();
        recovery.setDeviceService(deviceService);
        recovery.setFlowRuleService(flowRuleService);
        recovery.setMeterService(meterService);
        Method cleanup = RecoveryCoordinatorImpl.class.getDeclaredMethod("performBackgroundCleanup");
        cleanup.setAccessible(true);
        cleanup.invoke(recovery);

        verify(meterService).withdraw(any(MeterRequest.class), org.mockito.ArgumentMatchers.eq((MeterCellId) MeterId.meterId(18L)));
        verify(meterService, never()).withdraw(any(MeterRequest.class), org.mockito.ArgumentMatchers.eq((MeterCellId) MeterId.meterId(16L)));
    }
}
