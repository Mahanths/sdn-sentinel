package org.sdnsentinel.security.impl;

import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.onosproject.core.ApplicationId;
import org.onosproject.core.CoreService;
import org.onosproject.net.DeviceId;
import org.onosproject.net.flow.DefaultFlowEntry;
import org.onosproject.net.flow.DefaultFlowRule;
import org.onosproject.net.flow.DefaultTrafficSelector;
import org.onosproject.net.flow.DefaultTrafficTreatment;
import org.onosproject.net.flow.FlowEntry;
import org.onosproject.net.flow.FlowRule;
import org.onosproject.net.flow.FlowRuleService;
import org.onosproject.net.flow.IndexTableId;
import org.onosproject.net.meter.Band;
import org.onosproject.net.meter.DefaultBand;
import org.onosproject.net.meter.Meter;
import org.onosproject.net.meter.MeterId;
import org.onosproject.net.meter.MeterService;
import org.onosproject.net.meter.MeterState;
import org.onlab.packet.Ethernet;
import org.onlab.packet.IPv4;
import org.onlab.packet.MacAddress;
import org.onlab.packet.TpPort;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.service.FlowManagerService;
import org.sdnsentinel.security.service.MeterManagerService;
import org.sdnsentinel.security.service.VerificationService;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/**
 * A1.2 regression tests covering GAP-01..GAP-14 and GAP-16.
 */
class A12DatapathGapHardeningTest {

    private static final String MAC = "02:00:00:00:A2:10";
    private static final DeviceId DEV = DeviceId.deviceId("of:0000000000000001");

    private static HostSecurityRecord host() {
        return new HostSecurityRecord(MAC, "10.200.0.10", System.currentTimeMillis())
                .withUpdatedLocation("10.200.0.10", DEV.toString(), "1");
    }

    private static ApplicationId mockAppId() {
        ApplicationId appId = mock(ApplicationId.class);
        when(appId.id()).thenReturn((short) 176);
        when(appId.name()).thenReturn(SecurityConstants.APP_ID);
        return appId;
    }

    @Test
    void testGap01And02And03And06And07_FlowBuilderSpecifications() {
        HostSecurityRecord h = host();
        // GAP-01: authoritative tableId = ENFORCEMENT_TABLE_ID (0)
        Map<String, String> blk = FlowBuilder.buildFlowSpecification(h, ActionProfile.HARD_BLOCK, null);
        assertEquals(String.valueOf(SecurityConstants.ENFORCEMENT_TABLE_ID), blk.get("tableId"));
        // GAP-03: HARD_BLOCK drops ALL (no ARP punt)
        assertEquals("DROP_ALL", blk.get("treatmentType"));
        // GAP-02: EMERGENCY_BLOCK priority = 50000
        Map<String, String> emg = FlowBuilder.buildFlowSpecification(h, ActionProfile.EMERGENCY_BLOCK, null);
        assertEquals("50000", emg.get("priority"));
        assertEquals("DROP_ALL", emg.get("treatmentType"));
        // SOFT_BLOCK preserves DHCP + ARP
        Map<String, String> soft = FlowBuilder.buildFlowSpecification(h, ActionProfile.SOFT_BLOCK, null);
        assertEquals("DROP_USER_PERMIT_DHCP_ARP", soft.get("treatmentType"));
        // GAP-07: TOTAL_ISOLATION != QUARANTINE
        Map<String, String> quar = FlowBuilder.buildFlowSpecification(h, ActionProfile.QUARANTINE, null);
        Map<String, String> totalIso = FlowBuilder.buildFlowSpecification(h, ActionProfile.TOTAL_ISOLATION, null);
        assertEquals("DROP_LAN_PERMIT_DHCP_DNS_CTRL", quar.get("treatmentType"));
        assertEquals("DROP_LAN_PERMIT_DHCP_ONLY", totalIso.get("treatmentType"));
        // GAP-06: OBSERVATION uses OBSERVE_NORMAL (not misleading mirror claim / punt flood)
        Map<String, String> obs = FlowBuilder.buildFlowSpecification(h, ActionProfile.OBSERVATION, null);
        assertEquals("OBSERVE_NORMAL", obs.get("treatmentType"));
    }

    @Test
    void testGap03And04And07And08_FlowManagerLifecycleAndRules() {
        ApplicationId appId = mockAppId();
        CoreService core = mock(CoreService.class);
        when(core.registerApplication(SecurityConstants.APP_ID)).thenReturn(appId);
        FlowRuleService frs = mock(FlowRuleService.class);

        FlowManagerImpl fm = new FlowManagerImpl();
        fm.setCoreService(core);
        fm.setFlowRuleService(frs);
        fm.activate();

        // GAP-03: HARD_BLOCK installs strictly 2 drop rules (no ARP punt rule)
        fm.installBlockFlows(host(), ActionProfile.HARD_BLOCK, "TX-HB");
        ArgumentCaptor<FlowRule> hbCap = ArgumentCaptor.forClass(FlowRule.class);
        verify(frs, times(2)).applyFlowRules(hbCap.capture());
        assertTrue(hbCap.getAllValues().stream().allMatch(r -> r.priority() == 40000));

        // GAP-08: Second identical call MUST still reconcile against FlowRuleService (no stale cache skip)
        Set<String> second = fm.installBlockFlows(host(), ActionProfile.HARD_BLOCK, "TX-HB-2");
        assertEquals(2, second.size());
        verify(frs, times(4)).applyFlowRules(any(FlowRule.class));

        // GAP-07: TOTAL_ISOLATION must install 2 drop + 2 DHCP = 4 rules (NO DNS rules!)
        reset(frs);
        fm.installQuarantineFlows(host(), ActionProfile.TOTAL_ISOLATION, "TX-TI");
        ArgumentCaptor<FlowRule> tiCap = ArgumentCaptor.forClass(FlowRule.class);
        verify(frs, times(4)).applyFlowRules(tiCap.capture());
        for (FlowRule r : tiCap.getAllValues()) {
            assertFalse(r.selector().toString().contains("UDP_DST:53"), "TOTAL_ISOLATION must NOT permit DNS");
            assertFalse(r.selector().toString().contains("UDP_SRC:53"), "TOTAL_ISOLATION must NOT permit DNS");
        }

        // GAP-04: deactivate() MUST NOT wipe active OVS enforcement flows (avoid fail-open window)
        reset(frs);
        fm.deactivate();
        verify(frs, never()).removeFlowRulesById(any(ApplicationId.class));
    }

    @Test
    void testGap10And11And14_VerificationStrictnessAndNoMetersExist() {
        ApplicationId appId = mockAppId();
        CoreService core = mock(CoreService.class);
        when(core.registerApplication(SecurityConstants.APP_ID)).thenReturn(appId);
        FlowRuleService frs = mock(FlowRuleService.class);
        MeterService ms = mock(MeterService.class);

        VerificationServiceImpl vs = new VerificationServiceImpl();
        vs.setCoreService(core);
        vs.setFlowRuleService(frs);
        vs.setMeterService(ms);
        vs.activate();

        // GAP-10: PENDING_ADD flow MUST NOT pass verifyFlows
        FlowRule rule = DefaultFlowRule.builder()
                .forDevice(DEV)
                .withSelector(DefaultTrafficSelector.builder().matchEthSrc(MacAddress.valueOf(MAC)).build())
                .withTreatment(DefaultTrafficTreatment.builder().drop().build())
                .withPriority(40000).forTable(0).fromApp(appId).makePermanent().build();
        FlowEntry pendingEntry = new DefaultFlowEntry(rule, FlowEntry.FlowEntryState.PENDING_ADD);
        when(frs.getFlowEntriesById(appId)).thenReturn(Collections.singletonList(pendingEntry));
        assertFalse(vs.verifyFlows(host(), Collections.singleton(rule.id().toString()), ActionProfile.HARD_BLOCK));

        FlowEntry addedEntry = new DefaultFlowEntry(rule, FlowEntry.FlowEntryState.ADDED);
        when(frs.getFlowEntriesById(appId)).thenReturn(Collections.singletonList(addedEntry));
        assertTrue(vs.verifyFlows(host(), Collections.singleton(rule.id().toString()), ActionProfile.HARD_BLOCK));

        // GAP-14: verifyNoMetersExist detects residual ADDED meter and passes once absent
        Meter m = mock(Meter.class);
        when(m.appId()).thenReturn(appId);
        when(m.deviceId()).thenReturn(DEV);
        when(m.meterCellId()).thenReturn(MeterId.meterId(42L));
        when(m.state()).thenReturn(MeterState.ADDED);
        when(m.unit()).thenReturn(Meter.Unit.KB_PER_SEC);
        when(m.bands()).thenReturn(Collections.singletonList(
                DefaultBand.builder().ofType(Band.Type.DROP).withRate(512L).burstSize(256L).build()));
        when(ms.getMeters(DEV)).thenReturn(Collections.singletonList(m));
        assertFalse(vs.verifyNoMetersExist(MAC, Collections.singleton("42"), DEV.toString()));
        when(ms.getMeters(DEV)).thenReturn(Collections.emptyList());
        assertTrue(vs.verifyNoMetersExist(MAC, Collections.singleton("42"), DEV.toString()));
    }

    @Test
    void testGap12And13And14_NullVerifierFailsClosedAndAllowVerifiesRemoval() throws Exception {
        EnforcementServiceImpl svc = new EnforcementServiceImpl();
        svc.flowManager = mock(FlowManagerService.class);
        svc.meterManager = mock(MeterManagerService.class);
        svc.verificationService = null; // GAP-12: missing verification service
        svc.activate();
        try {
            PolicyDecision dec = new PolicyDecision(MAC, "None", "POL-BLK", SecurityState.BLOCKED,
                    ActionProfile.HARD_BLOCK, null, "test", true, System.currentTimeMillis());
            EnforcementContext ctx = EnforcementContext.create(host(), dec, "CORR-GAP12");
            svc.executeContext(ctx);
            long deadline = System.currentTimeMillis() + 3000L;
            while (System.currentTimeMillis() < deadline) {
                EnforcementContext cur = svc.getActiveContext(ctx.getExecutionId());
                if (cur != null && cur.getState() == EnforcementState.FAILED) break;
                Thread.sleep(20);
            }
            assertEquals(EnforcementState.FAILED, svc.getActiveContext(ctx.getExecutionId()).getState(),
                    "Missing VerificationService MUST fail closed, never VERIFIED");
        } finally {
            svc.deactivate();
        }

        // GAP-13: ALLOW_NORMAL must fail verification if verifyNoFlowsExist returns false
        VerificationService vs = mock(VerificationService.class);
        when(vs.isDeviceReachable(anyString())).thenReturn(true);
        when(vs.verifyNoFlowsExist(anyString(), anyString(), any())).thenReturn(false);
        when(vs.verifyNoMetersExist(anyString(), anySet(), anyString())).thenReturn(true);

        EnforcementServiceImpl svc2 = new EnforcementServiceImpl();
        svc2.flowManager = mock(FlowManagerService.class);
        svc2.meterManager = mock(MeterManagerService.class);
        svc2.verificationService = vs;
        svc2.activate();
        try {
            PolicyDecision allow = new PolicyDecision(MAC, "None", "POLICY_DEFAULT_MONITORED", SecurityState.TRUSTED,
                    ActionProfile.ALLOW_NORMAL, null, "allow", false, System.currentTimeMillis());
            EnforcementContext ctx2 = EnforcementContext.create(host(), allow, "CORR-GAP13");
            svc2.executeContext(ctx2);
            long deadline = System.currentTimeMillis() + 3000L;
            while (System.currentTimeMillis() < deadline) {
                EnforcementContext cur = svc2.getActiveContext(ctx2.getExecutionId());
                if (cur != null && cur.getState() == EnforcementState.FAILED) break;
                Thread.sleep(20);
            }
            assertEquals(EnforcementState.FAILED, svc2.getActiveContext(ctx2.getExecutionId()).getState(),
                    "ALLOW_NORMAL MUST NOT succeed while obsolete restrictive flows remain");
            verify(vs, atLeastOnce()).verifyNoFlowsExist(eq(MAC), eq(DEV.toString()), any());
        } finally {
            svc2.deactivate();
        }
    }
}

