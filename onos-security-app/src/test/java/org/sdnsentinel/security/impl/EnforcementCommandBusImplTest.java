package org.sdnsentinel.security.impl;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.impl.coordinator.EnforcementTransactionCoordinator;
import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandAuditRecord;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.service.EnforcementService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.model.CommandStatus;
import org.sdnsentinel.security.service.command.CancelTransactionCommand;
import org.sdnsentinel.security.service.command.CommandDispatchResult;
import org.sdnsentinel.security.service.command.ManualEnforcementCommand;
import org.sdnsentinel.security.service.command.RunDemoScenarioCommand;

import org.sdnsentinel.security.model.CommandContext;
import org.sdnsentinel.security.model.OperatorRole;
import org.sdnsentinel.security.validation.CommandValidator;

import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests for {@link EnforcementCommandBusImpl} covering Stage 5+ Slice 6 command dispatch and idempotency.
 */
public class EnforcementCommandBusImplTest {

    private EnforcementCommandBusImpl commandBus;
    private AuditServiceImpl auditService;
    private MockCoordinator mockCoordinator;

    @Before
    public void setUp() {
        commandBus = new EnforcementCommandBusImpl();
        auditService = new AuditServiceImpl();
        auditService.activate();

        mockCoordinator = new MockCoordinator();
        commandBus.setAuditService(auditService);
        commandBus.setCoordinator(mockCoordinator);
        commandBus.setEnforcementService(new MockEnforcementService());
        commandBus.activate();
    }

    @After
    public void tearDown() {
        commandBus.deactivate();
        auditService.deactivate();
    }

    @Test
    public void testDispatchManualEnforcementSuccess() {
        ManualEnforcementCommand cmd = new ManualEnforcementCommand(
                "CMD-1001", "IDEMP-ABC", "admin", "INC-99", "Suspicious traffic anomaly",
                null, null, "00:11:22:33:44:55", "POL-QUARANTINE", null, null, 0.0, null
        );

        CommandDispatchResult result = commandBus.dispatch(cmd);
        assertNotNull(result);
        assertEquals(CommandStatus.DISPATCHED, result.getStatus());
        assertEquals("IDEMP-ABC", result.getIdempotencyKey());
        assertNotNull(result.getExecutionId());

        List<CommandAuditRecord> trail = auditService.getAuditTrail("CMD-1001");
        assertEquals(1, trail.size());
        assertEquals(AuditType.MANUAL_REQUEST, trail.get(0).getAuditType());
        assertEquals(CommandStatus.DISPATCHED, trail.get(0).getStatus());
    }

    @Test
    public void testIdempotencyDeduplication() {
        ManualEnforcementCommand cmd1 = new ManualEnforcementCommand(
                "CMD-2001", "IDEMP-DUPE-123", "admin", "INC-100", "Initial request",
                null, null, "00:AA:BB:CC:DD:EE", "POL-ISOLATE", null, null, 0.0, null
        );
        ManualEnforcementCommand cmd2 = new ManualEnforcementCommand(
                "CMD-2002", "IDEMP-DUPE-123", "admin", "INC-100", "Replayed duplicate request",
                null, null, "00:AA:BB:CC:DD:EE", "POL-ISOLATE", null, null, 0.0, null
        );

        CommandDispatchResult res1 = commandBus.dispatch(cmd1);
        assertEquals(CommandStatus.DISPATCHED, res1.getStatus());
        assertTrue(commandBus.isDuplicate("IDEMP-DUPE-123"));

        CommandDispatchResult res2 = commandBus.dispatch(cmd2);
        assertEquals(CommandStatus.DUPLICATE, res2.getStatus());
        assertEquals(res1.getExecutionId(), res2.getExecutionId());
    }

    @Test
    public void testValidationFailureRejected() {
        // Empty target MAC makes !validate()
        ManualEnforcementCommand invalidCmd = new ManualEnforcementCommand(
                "CMD-3001", "IDEMP-BAD", "admin", "INC-101", "Missing target MAC",
                null, null, "", "POL-BLOCK", null, null, 0.0, null
        );

        CommandDispatchResult result = commandBus.dispatch(invalidCmd);
        assertEquals(CommandStatus.REJECTED, result.getStatus());
        assertFalse(commandBus.isDuplicate("IDEMP-BAD")); // rejected commands shouldn't cache as duplicate or wait, they just reject

        List<CommandAuditRecord> trail = auditService.getAuditTrail("CMD-3001");
        assertEquals(1, trail.size());
        assertEquals(CommandStatus.REJECTED, trail.get(0).getStatus());
    }

    @Test
    public void testDispatchCancelCommand() {
        CancelTransactionCommand cancelCmd = new CancelTransactionCommand(
                "CMD-4001", "IDEMP-CANCEL-1", "admin", "INC-88", "False alarm",
                null, null, "TX-12345"
        );

        CommandDispatchResult result = commandBus.dispatch(cancelCmd);
        assertEquals(CommandStatus.COMPLETED, result.getStatus());
        assertTrue(mockCoordinator.cancelCalled);
        assertEquals("TX-12345", mockCoordinator.lastCancelledTx);
    }

    @Test
    public void testDispatchDemoScenarioCommand() {
        RunDemoScenarioCommand demoCmd = new RunDemoScenarioCommand(
                "CMD-5001", "IDEMP-DEMO-1", "admin", "DEMO-1", "Demo Run",
                null, null, "PORT_SCAN_QUARANTINE"
        );

        CommandDispatchResult result = commandBus.dispatch(demoCmd);
        assertEquals(CommandStatus.DISPATCHED, result.getStatus());
        assertTrue(result.getExecutionId().startsWith("DEMO-PORT_SCAN_QUARANTINE"));

        List<CommandAuditRecord> trail = auditService.getAuditTrail("CMD-5001");
        assertEquals(1, trail.size());
        assertEquals(AuditType.DEMO_STARTED, trail.get(0).getAuditType());
    }

    // --- Mocks ---
    @Test
    public void testDispatchWithContextChecksumReplayProtection() {
        ManualEnforcementCommand cmd = new ManualEnforcementCommand(
                "CMD-3001", "IDEMP-CTX", "admin", "INC-300", "Tampered or replayed command test",
                null, null, "AA:BB:CC:DD:EE:FF", "POL-BLOCK", null, null, 0.0, null
        );

        // 1. Dispatch with valid context matching checksum
        String validChecksum = CommandValidator.computeChecksum(cmd);
        CommandContext validContext = CommandContext.of("admin", "TICKET-1", OperatorRole.SECURITY_ADMIN, "10.0.0.1", validChecksum);
        CommandDispatchResult resultValid = commandBus.dispatchWithContext(cmd, validContext);
        assertTrue("Valid checksum must dispatch successfully", resultValid.isAccepted());

        // 2. Dispatch a different command with the same old/tampered context (Replay/Tamper attempt)
        ManualEnforcementCommand replayedCmd = new ManualEnforcementCommand(
                "CMD-3002", "IDEMP-CTX-2", "admin", "INC-301", "Unauthorized payload mutation",
                null, null, "11:22:33:44:55:66", "POL-BLOCK", null, null, 0.0, null
        );
        CommandDispatchResult resultReplayed = commandBus.dispatchWithContext(replayedCmd, validContext);
        assertFalse("Mismatched checksum must reject command dispatch", resultReplayed.isAccepted());
        assertEquals("REJECTED", resultReplayed.getStatus().name());
        assertTrue(resultReplayed.getMessage().contains("checksum mismatch or replay detected"));
    }

    @Test
    public void testTelemetryPropagation() {
        ManualEnforcementCommand cmd = new ManualEnforcementCommand(
                "CMD-TELEMETRY", "IDEMP-TEL", "admin", "INC-TEL", "Telemetry test",
                null, null, "11:22:33:44:55:66", "POL-BLOCK", null, null, 0.0, null
        );

        String validChecksum = CommandValidator.computeChecksum(cmd);
        CommandContext validContext = CommandContext.of("admin", "TICKET-1", OperatorRole.SECURITY_ADMIN, "10.0.0.1", validChecksum);
        
        org.sdnsentinel.security.model.telemetry.TransactionTimingMetrics.Builder builder = org.sdnsentinel.security.model.telemetry.TransactionTimingMetrics.builder();
        validContext = validContext.withTelemetry(builder);

        MockEnforcementService mockEnforcement = new MockEnforcementService();
        commandBus.setEnforcementService(mockEnforcement);
        
        CommandDispatchResult result = commandBus.dispatchWithContext(cmd, validContext);
        assertTrue(result.isAccepted());
        
        assertNotNull("EnforcementService should have been invoked", mockEnforcement.lastContext);
        assertNotNull("Telemetry builder MUST propagate to EnforcementService", mockEnforcement.lastContext.getTimingBuilder());
        assertEquals(builder, mockEnforcement.lastContext.getTimingBuilder());
    }

    private static class MockCoordinator implements EnforcementTransactionCoordinator {
        boolean cancelCalled = false;
        String lastCancelledTx;

        @Override
        public boolean cancelTransaction(String executionId, String reason) {
            cancelCalled = true;
            lastCancelledTx = executionId;
            return true;
        }

        @Override
        public org.sdnsentinel.security.model.EnforcementTransactionRecord submit(org.sdnsentinel.security.model.EnforcementTransactionRecord record) { return record; }
        @Override
        public org.sdnsentinel.security.model.EnforcementTransactionRecord submitManual(org.sdnsentinel.security.model.EnforcementTransactionRecord record) { return record; }
        @Override
        public List<org.sdnsentinel.security.model.EnforcementTransactionRecord> runBootReconciliation() { return java.util.Collections.emptyList(); }
        @Override
        public org.sdnsentinel.security.impl.coordinator.EnforcementTimeoutConfig getTimeoutConfig() { return null; }
        @Override
        public org.sdnsentinel.security.impl.coordinator.EnforcementTransactionLockManager getLockManager() { return null; }
    }

    private static class MockEnforcementService implements EnforcementService {
        EnforcementContext lastContext;

        @Override
        public org.sdnsentinel.security.model.SimulationReport simulate(org.sdnsentinel.security.model.ExecutionPlan plan, HostSecurityRecord host) { return null; }
        @Override
        public org.sdnsentinel.security.model.EnforcementResponse executePlan(org.sdnsentinel.security.model.ExecutionPlan plan, HostSecurityRecord host) { return null; }
        @Override
        public boolean verifyHostEnforcement(HostSecurityRecord host) { return true; }
        @Override
        public boolean rollbackPlan(org.sdnsentinel.security.model.ExecutionPlan plan, HostSecurityRecord host, String reason) { return true; }
        @Override
        public org.sdnsentinel.security.model.EnforcementResponse executeContext(EnforcementContext context) {
            this.lastContext = context;
            return null;
        }
        @Override
        public boolean rollbackContext(EnforcementContext context) { return true; }
        @Override
        public boolean rollbackContext(EnforcementContext context, String reason) { return true; }
    }
}
