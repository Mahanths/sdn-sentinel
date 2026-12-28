package org.sdnsentinel.security.impl;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.model.*;
import org.sdnsentinel.security.service.FlowManagerService;
import org.sdnsentinel.security.service.MeterManagerService;
import org.sdnsentinel.security.service.VerificationService;
import org.sdnsentinel.security.service.command.ManualEnforcementCommand;

import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.*;

public class Patch2AsyncEnforcementTest {

    private EnforcementServiceImpl enforcementService;
    private EnforcementCommandBusImpl commandBus;
    private MockFlowManager mockFlowManager;
    private MockMeterManager mockMeterManager;
    private MockVerificationService mockVerificationService;

    private static class MockFlowManager implements FlowManagerService {
        public AtomicBoolean installCalled = new AtomicBoolean(false);

        @Override
        public Set<String> installBlockFlows(HostSecurityRecord host, ActionProfile profile, String transactionId) {
            installCalled.set(true);
            return Collections.singleton("FLOW-1");
        }
        @Override
        public Set<String> installRateLimitFlows(HostSecurityRecord host, java.util.List<String> meterIds, String transactionId) {
            installCalled.set(true);
            return Collections.singleton("FLOW-2");
        }
        @Override
        public Set<String> installMonitorFlows(HostSecurityRecord host, String transactionId) {
            installCalled.set(true);
            return Collections.singleton("FLOW-3");
        }
        @Override
        public Set<String> installQuarantineFlows(HostSecurityRecord host, String transactionId) {
            installCalled.set(true);
            return Collections.singleton("FLOW-4");
        }
        @Override
        public int removeAllFlows(String mac, String deviceId) { return 1; }
        @Override
        public boolean removeFlowById(String flowId) { return true; }
        @Override
        public boolean verifyFlowsExist(Set<String> flowIds) { return true; }
    }

    private static class MockMeterManager implements MeterManagerService {
        public boolean metersReady = true;

        @Override
        public java.util.List<String> createMeters(HostSecurityRecord host, MeterProfile profile, Integer customRateKbps, String transactionId) {
            return java.util.Arrays.asList("MTR-1", "MTR-2");
        }
        @Override
        public int removeAllMeters(String mac) { return 1; }
        @Override
        public boolean removeMeterById(String meterId, String deviceId) { return true; }
        @Override
        public boolean verifyMetersExist(Set<String> meterIds, String deviceId) {
            return metersReady;
        }
    }

    private static class MockVerificationService implements VerificationService {
        public boolean verifySuccess = true;
        
        public boolean verifyFlows(HostSecurityRecord host, Set<String> expectedFlowIds, ActionProfile profile, EnforcementContext context) { return verifySuccess; }
        
        public boolean verifyFlows(HostSecurityRecord host, Set<String> expectedFlowIds, ActionProfile profile) { return verifySuccess; }
        
        public boolean verifyMeters(HostSecurityRecord host, Set<String> expectedMeterIds, MeterProfile profile, EnforcementContext context) { return verifySuccess; }
        
        public boolean verifyMeters(HostSecurityRecord host, Set<String> expectedMeterIds, MeterProfile profile) { return verifySuccess; }
        
        public boolean verifyNoFlowsExist(String mac, String deviceId, EnforcementContext context) { return true; }
        
        public boolean verifyNoFlowsExist(String mac, String deviceId) { return true; }
        
        public boolean isDeviceReachable(String deviceId) { return true; }
    }

    @BeforeEach
    public void setUp() {
        mockFlowManager = new MockFlowManager();
        mockMeterManager = new MockMeterManager();
        mockVerificationService = new MockVerificationService();

        enforcementService = new EnforcementServiceImpl();
        enforcementService.setFlowManager(mockFlowManager);
        enforcementService.setMeterManager(mockMeterManager);
        enforcementService.setVerificationService(mockVerificationService);
        enforcementService.activate();

        commandBus = new EnforcementCommandBusImpl();
        commandBus.setEnforcementService(enforcementService);
        commandBus.activate();
    }

    @AfterEach
    public void tearDown() {
        enforcementService.deactivate();
        commandBus.deactivate();
    }

    private EnforcementContext createContext(String mac, ActionProfile actionProfile, MeterProfile meterProfile) {
        HostLocationContext loc = HostLocationContext.of(HostKey.of(mac, "NONE"), "10.0.0.50", "of:0000000000000001", "1");
        HostSecurityRecord host = new HostSecurityRecord(loc);
        PolicyDecision decision = new PolicyDecision(mac, "10", "POL-TEST", SecurityState.RATE_LIMITED, actionProfile, meterProfile, "Test", true, System.currentTimeMillis());
        return EnforcementContext.create(host, decision, "COR-" + System.currentTimeMillis());
    }

    private void waitForTerminalState(String execId) throws InterruptedException {
        for (int i = 0; i < 50; i++) {
            EnforcementContext ctx = enforcementService.getActiveContext(execId);
            if (ctx != null && ctx.getState().isTerminal()) {
                return;
            }
            Thread.sleep(100);
        }
    }

    @Test
    public void test1_listenerReturnsWithoutBlocking() {
        EnforcementContext context = createContext("00:11:22:33:44:55", ActionProfile.RATE_LIMIT_HIGH, MeterProfile.HIGH);
        mockMeterManager.metersReady = false; // suspend it
        
        long start = System.currentTimeMillis();
        EnforcementResponse response = enforcementService.executeContext(context);
        long elapsed = System.currentTimeMillis() - start;
        
        assertEquals("PENDING", response.getVerification());
        assertTrue(elapsed < 500, "executeContext should return immediately");
        
        EnforcementContext active = enforcementService.getActiveContext(context.getExecutionId());
        assertNotNull(active);
    }

    @Test
    public void test2_transactionSurvivesSuspension() throws InterruptedException {
        EnforcementContext context = createContext("00:11:22:33:44:02", ActionProfile.RATE_LIMIT_HIGH, MeterProfile.HIGH);
        mockMeterManager.metersReady = false;
        
        EnforcementResponse response = enforcementService.executeContext(context);
        String execId = context.getExecutionId();
        
        Thread.sleep(300);
        
        EnforcementContext suspended = enforcementService.getActiveContext(execId);
        assertEquals(EnforcementState.WAITING_FOR_METERS, suspended.getState());
        
        mockMeterManager.metersReady = true;
        waitForTerminalState(execId);
        
        EnforcementContext finalCtx = enforcementService.getActiveContext(execId);
        assertEquals(EnforcementState.VERIFIED, finalCtx.getState());
        assertTrue(mockFlowManager.installCalled.get());
    }

    @Test
    public void test3_successfulCompletion() throws InterruptedException {
        EnforcementContext context = createContext("00:11:22:33:44:03", ActionProfile.RATE_LIMIT_HIGH, MeterProfile.HIGH);
        
        EnforcementResponse response = enforcementService.executeContext(context);
        waitForTerminalState(context.getExecutionId());
        
        EnforcementContext active = enforcementService.getActiveContext(context.getExecutionId());
        assertEquals(EnforcementState.VERIFIED, active.getState());
    }

    @Test
    public void test4_meterTimeout() throws InterruptedException {
        EnforcementContext context = createContext("00:11:22:33:44:04", ActionProfile.RATE_LIMIT_HIGH, MeterProfile.HIGH);
        enforcementService.setMeterPollConfig(60, 50L, 5000L);
        mockMeterManager.metersReady = false; // Will cause timeout
        
        enforcementService.executeContext(context);
        // Wait longer for the 60 attempt limit (60 * 50ms = 3000ms)
        Thread.sleep(3500);
        
        EnforcementContext active = enforcementService.getActiveContext(context.getExecutionId());
        assertTrue(active.getState() == EnforcementState.FAILED || active.getState() == EnforcementState.FAILED_TIMEOUT, "Should be FAILED");
    }

    @Test
    public void test5_meterFailureAndVerificationDrift() throws InterruptedException {
        EnforcementContext context = createContext("00:11:22:33:44:05", ActionProfile.RATE_LIMIT_HIGH, MeterProfile.HIGH);
        mockVerificationService.verifySuccess = false;
        
        enforcementService.executeContext(context);
        waitForTerminalState(context.getExecutionId());
        
        EnforcementContext active = enforcementService.getActiveContext(context.getExecutionId());
        assertEquals(EnforcementState.FAILED, active.getState());
    }

    @Test
    public void test6_patch1RemainsIntact() {
        // A1.2 GAP-16: Only BLOCK/ISOLATE may default to a persistent override lock when manualOverride is null;
        // ALLOW_NORMAL with manualOverride=null must NOT lock override!
        ManualEnforcementCommand allowCmd = new ManualEnforcementCommand(
            "CMD-1", "IDEMP-1", "Operator", "T-1", "Allow", null, null, "00:00:00:00:00:06", "POL-TRUST", ActionProfile.ALLOW_NORMAL, null, null, null
        );
        commandBus.dispatch(allowCmd);
        assertFalse(commandBus.hasActiveManualOverride("00:00:00:00:00:06"));

        ManualEnforcementCommand blockCmd = new ManualEnforcementCommand(
            "CMD-2", "IDEMP-2", "Operator", "T-2", "Block", null, null, "00:00:00:00:00:07", "POL-BLK", ActionProfile.HARD_BLOCK, null, null, null
        );
        commandBus.dispatch(blockCmd);
        assertTrue(commandBus.hasActiveManualOverride("00:00:00:00:00:07"));
    }

    @Test
    public void test7_autonomousPath() throws InterruptedException {
        HostLocationContext loc = HostLocationContext.of(HostKey.of("AA:BB:CC:DD:EE:07", "NONE"), "10.0.0.50", "of:0000000000000001", "1");
        HostSecurityRecord host = new HostSecurityRecord(loc);
        PolicyDecision decision = new PolicyDecision(host.getMac(), "10", "POL-TEST", SecurityState.RATE_LIMITED, ActionProfile.RATE_LIMIT_HIGH, MeterProfile.HIGH, "Test", true, System.currentTimeMillis());
        
        Map<String, Object> payload = new HashMap<>();
        payload.put("decision", decision);
        SecurityEvent event = new SecurityEvent(SecurityEvent.Type.POLICY_ASSIGNED, host, System.currentTimeMillis(), "exec", "cor", payload);
        
        enforcementService.event(event);
        
        // Wait for it to process
        Thread.sleep(1000);
        assertTrue(mockFlowManager.installCalled.get());
    }
    
    @Test
    public void test8_restPath() throws InterruptedException {
        ManualEnforcementCommand mec = new ManualEnforcementCommand(
            "CMD-2", "IDEMP-2", "Operator", "T-1", "Override", null, null, "00:00:00:00:00:08", "POL-TRUST", ActionProfile.RATE_LIMIT_HIGH, MeterProfile.HIGH, null, null
        );
        long start = System.currentTimeMillis();
        commandBus.dispatch(mec);
        long elapsed = System.currentTimeMillis() - start;
        
        assertTrue(elapsed < 500, "REST command bus dispatch should return immediately");
    }
}
