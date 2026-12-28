package org.sdnsentinel.security.impl;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.service.FlowManagerService;
import org.sdnsentinel.security.service.MeterManagerService;
import org.sdnsentinel.security.service.VerificationService;

import java.util.Collections;
import java.util.List;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying exact 11-stage deterministic transitions in {@link EnforcementServiceImpl}.
 */
public class EnforcementServiceImplTest {

    private EnforcementServiceImpl enforcementService;
    private MockFlowManager mockFlowManager;
    private MockMeterManager mockMeterManager;
    private MockVerificationService mockVerificationService;

    private static class MockFlowManager implements FlowManagerService {
        boolean installCalled = false;
        boolean removeCalled = false;

        @Override
        public Set<String> installBlockFlows(HostSecurityRecord host, ActionProfile profile, String transactionId) {
            installCalled = true;
            return Collections.singleton("FLOW-101");
        }

        @Override
        public Set<String> installRateLimitFlows(HostSecurityRecord host, java.util.List<String> meterIds, String transactionId) {
            installCalled = true;
            return Collections.singleton("FLOW-102");
        }

        @Override
        public Set<String> installMonitorFlows(HostSecurityRecord host, String transactionId) {
            installCalled = true;
            return Collections.singleton("FLOW-103");
        }

        @Override
        public Set<String> installQuarantineFlows(HostSecurityRecord host, String transactionId) {
            installCalled = true;
            return Collections.singleton("FLOW-104");
        }

        @Override
        public int removeAllFlows(String mac, String deviceId) {
            removeCalled = true;
            return 1;
        }

        @Override
        public boolean removeFlowById(String flowId) { return true; }

        @Override
        public boolean verifyFlowsExist(Set<String> flowIds) { return true; }
    }

    private static class MockMeterManager implements MeterManagerService {
        boolean createCalled = false;
        boolean removeCalled = false;

        @Override
        public java.util.List<String> createMeters(HostSecurityRecord host, MeterProfile profile, Integer customRateKbps, String transactionId) {
            createCalled = true;
            return java.util.Arrays.asList("MTR-50", "MTR-51");
        }

        @Override
        public int removeAllMeters(String mac) {
            removeCalled = true;
            return 1;
        }

        @Override
        public boolean removeMeterById(String meterId, String deviceId) { return true; }

        @Override
        public boolean verifyMetersExist(Set<String> meterIds, String deviceId) { return true; }
    }

    private static class MockVerificationService implements VerificationService {
        boolean reachable = true;
        boolean verifySuccess = true;

        @Override
        public boolean verifyFlows(HostSecurityRecord host, Set<String> expectedFlowIds, ActionProfile profile) {
            return verifySuccess;
        }

        @Override
        public boolean verifyMeters(HostSecurityRecord host, Set<String> expectedMeterIds, MeterProfile profile) {
            return verifySuccess;
        }

        @Override
        public boolean verifyNoFlowsExist(String mac, String deviceId) { return true; }

        @Override
        public boolean isDeviceReachable(String deviceId) { return reachable; }
    }

    @Before
    public void setUp() {
        mockFlowManager = new MockFlowManager();
        mockMeterManager = new MockMeterManager();
        mockVerificationService = new MockVerificationService();

        enforcementService = new EnforcementServiceImpl();
        enforcementService.setFlowManager(mockFlowManager);
        enforcementService.setMeterManager(mockMeterManager);
        enforcementService.setVerificationService(mockVerificationService);
        enforcementService.activate();
    }

    @After
    public void tearDown() {
        enforcementService.deactivate();
    }

    private EnforcementContext createContext(String mac, ActionProfile actionProfile, MeterProfile meterProfile) {
        HostLocationContext loc = HostLocationContext.of(HostKey.of(mac, "NONE"), "10.0.0.50", "of:0000000000000001", "1");
        HostSecurityRecord host = new HostSecurityRecord(loc);
        PolicyDecision decision = new PolicyDecision(mac, "10", "POL-TEST", SecurityState.ISOLATED, actionProfile, meterProfile, "Test 11 stages", true, System.currentTimeMillis());
        return EnforcementContext.create(host, decision, "COR-E1");
    }

    @Test
    public void testSuccessfulClosedLoopEnforcement() {
        EnforcementContext context = createContext("00:11:22:33:44:55", ActionProfile.QUARANTINE, null);
        EnforcementResponse response = enforcementService.executeContext(context);

        assertNotNull(response);
        assertEquals("PASSED", response.getVerification());
        assertFalse("Rollback must be false on success", response.isRollback());
        assertTrue(mockFlowManager.installCalled);

        EnforcementContext active = enforcementService.getActiveContext(context.getExecutionId());
        assertNotNull(active);
        assertEquals(EnforcementState.VERIFIED, active.getState());

        List<EnforcementStateHistory> history = enforcementService.getStateHistory(context.getExecutionId());
        assertFalse(history.isEmpty());
        assertEquals(EnforcementState.VERIFIED, history.get(history.size() - 1).getToState());
    }

    @Test
    public void testDeviceUnreachableRollback() {
        mockVerificationService.reachable = false;
        EnforcementContext context = createContext("AA:BB:CC:DD:EE:FF", ActionProfile.HARD_BLOCK, null);

        EnforcementResponse response = enforcementService.executeContext(context);
        assertNotNull(response);
        assertEquals("FAILED", response.getVerification());
        assertTrue("Rollback must be true on unreachable device", response.isRollback());

        EnforcementContext active = enforcementService.getActiveContext(context.getExecutionId());
        assertNotNull(active);
        assertEquals(EnforcementState.FAILED, active.getState());
    }

    @Test
    public void testVerificationReadbackFailureRollback() {
        mockVerificationService.verifySuccess = false;
        EnforcementContext context = createContext("11:22:33:44:55:66", ActionProfile.RATE_LIMIT_HIGH, MeterProfile.HIGH);

        EnforcementResponse response = enforcementService.executeContext(context);
        assertNotNull(response);
        assertEquals("FAILED", response.getVerification());
        assertTrue(mockFlowManager.removeCalled);
        assertTrue(mockMeterManager.removeCalled);

        EnforcementContext active = enforcementService.getActiveContext(context.getExecutionId());
        assertNotNull(active);
        assertEquals(EnforcementState.FAILED, active.getState());
    }
}
