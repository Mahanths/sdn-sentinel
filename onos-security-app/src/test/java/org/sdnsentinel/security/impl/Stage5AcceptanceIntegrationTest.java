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
 * Stage 5 Acceptance Integration Test Suite (`Rule 13.1` & `ADR-004`).
 * Verifies the complete 11-stage closed-loop enforcement pipeline from Stage 4 policy decision
 * through command bus dispatch, plan compilation, switch data plane installation, closed-loop read-back verification,
 * and guaranteed atomic LIFO rollback.
 */
public class Stage5AcceptanceIntegrationTest {

    private EnforcementServiceImpl enforcementService;
    private EnforcementCommandBusImpl commandBus;
    private MockFlowManager flowManager;
    private MockMeterManager meterManager;
    private MockVerificationService verificationService;

    private static class MockFlowManager implements FlowManagerService {
        boolean installCalled = false;
        boolean removeCalled = false;
        String lastMacRemoved;

        @Override
        public Set<String> installBlockFlows(HostSecurityRecord host, ActionProfile profile, String transactionId) {
            installCalled = true;
            return Collections.singleton("FLOW-BLOCK-1001");
        }

        @Override
        public Set<String> installRateLimitFlows(HostSecurityRecord host, java.util.List<String> meterIds, String transactionId) {
            installCalled = true;
            return Collections.singleton("FLOW-102");
        }

        @Override
        public Set<String> installMonitorFlows(HostSecurityRecord host, String transactionId) {
            installCalled = true;
            return Collections.singleton("FLOW-MON-1003");
        }

        @Override
        public Set<String> installQuarantineFlows(HostSecurityRecord host, String transactionId) {
            installCalled = true;
            return Collections.singleton("FLOW-QUAR-1004");
        }

        @Override
        public int removeAllFlows(String mac, String deviceId) {
            removeCalled = true;
            lastMacRemoved = mac;
            return 2;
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
        boolean verifyFlowsPassed = true;
        boolean verifyMetersPassed = true;
        boolean verifyNoFlowsPassed = true;

        @Override
        public boolean verifyFlows(HostSecurityRecord host, Set<String> expectedFlowIds, ActionProfile profile) {
            return verifyFlowsPassed;
        }

        @Override
        public boolean verifyMeters(HostSecurityRecord host, Set<String> expectedMeterIds, MeterProfile profile) {
            return verifyMetersPassed;
        }

        @Override
        public boolean verifyNoFlowsExist(String mac, String deviceId) {
            return verifyNoFlowsPassed;
        }

        @Override
        public boolean isDeviceReachable(String deviceId) { return reachable; }
    }

    @Before
    public void setUp() {
        flowManager = new MockFlowManager();
        meterManager = new MockMeterManager();
        verificationService = new MockVerificationService();

        enforcementService = new EnforcementServiceImpl();
        enforcementService.setFlowManager(flowManager);
        enforcementService.setMeterManager(meterManager);
        enforcementService.setVerificationService(verificationService);
        enforcementService.activate();

        commandBus = new EnforcementCommandBusImpl();
        commandBus.setEnforcementService(enforcementService);
        commandBus.activate();
    }

    @After
    public void tearDown() {
        commandBus.deactivate();
        enforcementService.deactivate();
    }

    private HostSecurityRecord createTestHost(String mac) {
        HostLocationContext loc = HostLocationContext.of(HostKey.of(mac, "NONE"), "10.0.0.100", "of:0000000000000001", "1");
        return new HostSecurityRecord(loc);
    }

    @Test
    public void testFull11StageEnforcementAndAuditHistory() {
        HostSecurityRecord host = createTestHost("00:AA:BB:CC:DD:EE");
        PolicyDecision decision = new PolicyDecision(host.getMac(), "1", "POL-STAGE5-AUDIT", SecurityState.ISOLATED, ActionProfile.QUARANTINE, MeterProfile.MEDIUM, "Stage 5 Inspection Acceptance", true, System.currentTimeMillis());

        // Step 1: Submit through command bus
        String execId = commandBus.submitCommand(host, decision, "COR-AUDIT-001");
        assertNotNull("Command bus must allocate valid execution ID", execId);
        assertFalse("Duplicate check must return false on first submission", commandBus.isDuplicateCommand(host.getMac(), "OTHER-POL"));

        // Step 2: Verify transaction completed successfully and reached VERIFIED terminal state
        EnforcementContext active = enforcementService.getActiveContext(execId);
        assertNotNull("EnforcementService must retain active transaction context", active);
        assertEquals("Transaction must reach VERIFIED terminal state", EnforcementState.VERIFIED, active.getState());
        assertTrue("FlowManager must install quarantine flows", flowManager.installCalled);

        // Step 3: Verify audit history captured all deterministic transitions across stages 1 to 8
        List<EnforcementStateHistory> history = enforcementService.getStateHistory(execId);
        assertFalse("State machine must maintain non-empty transition ledger", history.isEmpty());

        EnforcementStateHistory first = history.get(0);
        assertEquals("Stage 1 must transition from NEW", EnforcementState.NEW, first.getToState());

        EnforcementStateHistory last = history.get(history.size() - 1);
        assertEquals("Final recorded transition must be VERIFIED", EnforcementState.VERIFIED, last.getToState());

        // Step 4: Verify atomic LIFO rollback execution across stages 9, 10, and 11
        boolean rollbackClean = enforcementService.rollbackContext(active, "MANUAL_INSPECTION_ROLLBACK");
        assertTrue("Rollback must complete cleanly when verification confirms zero residual flows", rollbackClean);
        assertTrue("FlowManager removeAllFlows must be called during rollback", flowManager.removeCalled);
        assertTrue("MeterManager removeAllMeters must be called during rollback", meterManager.removeCalled);
        assertEquals("Rollback must target exact endpoint MAC", host.getMac(), flowManager.lastMacRemoved);

        List<EnforcementStateHistory> updatedHistory = enforcementService.getStateHistory(execId);
        EnforcementStateHistory finalHistory = updatedHistory.get(updatedHistory.size() - 1);
        assertEquals("Rollback must terminate in FAILED failure state", EnforcementState.FAILED, finalHistory.getToState());
    }

    @Test
    public void testRateLimitEnforcementFlowAndMeterAllocation() {
        HostSecurityRecord host = createTestHost("11:22:33:44:55:66");
        PolicyDecision decision = new PolicyDecision(host.getMac(), "1", "POL-RATE-LIMIT", SecurityState.RATE_LIMITED, ActionProfile.RATE_LIMIT_MEDIUM, MeterProfile.MEDIUM, "Rate limit enforcement check", true, System.currentTimeMillis());

        String execId = commandBus.submitCommand(host, decision, "COR-RATE-001");
        assertNotNull(execId);

        assertTrue("MeterManager must create OpenFlow meter profile", meterManager.createCalled);
        assertTrue("FlowManager must install rate limit flows bound to meter ID", flowManager.installCalled);

        EnforcementContext active = enforcementService.getActiveContext(execId);
        assertEquals(EnforcementState.VERIFIED, active.getState());
    }

    @Test
    public void testCommandBusDuplicateSubmissionRejection() {
        HostSecurityRecord host = createTestHost("99:88:77:66:55:44");
        PolicyDecision decision = new PolicyDecision(host.getMac(), "1", "POL-IDEMP-001", SecurityState.ISOLATED, ActionProfile.HARD_BLOCK, null, "Idempotency test", true, System.currentTimeMillis());

        String execId1 = commandBus.submitCommand(host, decision, "COR-IDEMP-1");
        assertNotNull(execId1);

        String execId2 = commandBus.submitCommand(host, decision, "COR-IDEMP-2");
        assertEquals("Second submission with identical policy ID must return DUPLICATE", "DUPLICATE", execId2);
    }
}
