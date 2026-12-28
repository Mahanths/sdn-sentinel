package org.sdnsentinel.security.impl;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.ExecutionPlan;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.model.SimulationReport;
import org.sdnsentinel.security.service.EnforcementService;

import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying SLA timer lifecycle and rollback triggering in {@link EnforcementWatchdog}.
 */
public class EnforcementWatchdogTest {

    private EnforcementWatchdog watchdog;
    private MockEnforcementService mockEnforcementService;

    private static class MockEnforcementService implements EnforcementService {
        final AtomicBoolean rollbackCalled = new AtomicBoolean(false);
        String lastReason;

        @Override
        public SimulationReport simulate(ExecutionPlan plan, HostSecurityRecord host) { return null; }

        @Override
        public EnforcementResponse executePlan(ExecutionPlan plan, HostSecurityRecord host) { return new EnforcementResponse(); }

        @Override
        public boolean verifyHostEnforcement(HostSecurityRecord host) { return true; }

        @Override
        public boolean rollbackPlan(ExecutionPlan plan, HostSecurityRecord host, String reason) { return true; }

        @Override
        public EnforcementResponse executeContext(EnforcementContext context) { return new EnforcementResponse(); }

        @Override
        public boolean rollbackContext(EnforcementContext context) {
            return rollbackContext(context, "MOCK");
        }

        @Override
        public boolean rollbackContext(EnforcementContext context, String reason) {
            rollbackCalled.set(true);
            lastReason = reason;
            return true;
        }
    }

    @Before
    public void setUp() {
        mockEnforcementService = new MockEnforcementService();
        watchdog = new EnforcementWatchdog(mockEnforcementService);
    }

    @After
    public void tearDown() {
        watchdog.shutdown();
    }

    private EnforcementContext createContext(String mac) {
        HostLocationContext loc = HostLocationContext.of(HostKey.of(mac, "NONE"), "10.0.0.50", "of:0000000000000001", "1");
        HostSecurityRecord host = new HostSecurityRecord(loc);
        PolicyDecision decision = new PolicyDecision(mac, "10", "POL-TEST", SecurityState.ISOLATED, ActionProfile.HARD_BLOCK, null, "Test SLA", true, System.currentTimeMillis());
        return EnforcementContext.create(host, decision, "COR-W1");
    }

    @Test
    public void testTimerStartAndStopBeforeTimeout() throws InterruptedException {
        EnforcementContext context = createContext("00:11:22:33:44:55");
        watchdog.startTimer(context);
        Thread.sleep(100); // Short delay well below 5000ms SLA
        watchdog.stopTimer(context.getExecutionId());

        assertFalse("Rollback must not be triggered when timer is stopped cleanly", mockEnforcementService.rollbackCalled.get());
    }

    @Test
    public void testWatchdogShutdownCleanly() {
        EnforcementContext context = createContext("AA:BB:CC:DD:EE:FF");
        watchdog.startTimer(context);
        watchdog.shutdown();
        assertFalse(mockEnforcementService.rollbackCalled.get());
    }
}
