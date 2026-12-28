package org.sdnsentinel.security.impl.demo;

import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.impl.coordinator.EnforcementTransactionCoordinator;
import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandAuditRecord;
import org.sdnsentinel.security.model.DemoEvidence;
import org.sdnsentinel.security.model.DemoResult;
import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.ExecutionPlan;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.SimulationReport;
import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.EnforcementService;
import org.sdnsentinel.security.service.VerificationService;
import org.sdnsentinel.security.service.demo.DemoExecutionContext;
import org.sdnsentinel.security.service.demo.DemoScenario;
import org.sdnsentinel.security.service.demo.ScenarioMetadata;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.*;

public class DemoExecutionEngineImplTest {

    private DemoExecutionEngineImpl engine;
    private DemoScenarioRegistryImpl registry;
    private MockCoordinator mockCoordinator;
    private MockEnforcementService mockEnforcementService;
    private MockVerificationService mockVerificationService;
    private MockAuditService mockAuditService;

    @Before
    public void setUp() {
        registry = new DemoScenarioRegistryImpl();
        registry.activate();

        mockCoordinator = new MockCoordinator();
        mockEnforcementService = new MockEnforcementService();
        mockVerificationService = new MockVerificationService();
        mockAuditService = new MockAuditService();

        engine = new DemoExecutionEngineImpl();
        engine.setRegistry(registry);
        engine.setCoordinator(mockCoordinator);
        engine.setEnforcementService(mockEnforcementService);
        engine.setVerificationService(mockVerificationService);
        engine.setAuditService(mockAuditService);
        engine.activate();
    }

    @Test
    public void testExecuteRegisteredScenarioSuccessfully() {
        MockScenario scenario = new MockScenario("PORT_SCAN", true, null);
        registry.bindScenario(scenario);

        DemoResult result = engine.executeScenario("PORT_SCAN", "admin", "IDEMP-001");

        assertNotNull(result);
        assertTrue(result.isSuccess());
        assertEquals("PORT_SCAN", result.getScenarioId());
        assertEquals("Execution successful", result.getMessage());
        assertNotNull(result.getEvidence());
        assertEquals(EnforcementState.VERIFIED, result.getEvidence().getExpectedState());
        assertTrue(result.getDurationMs() >= 0);
    }

    @Test
    public void testExecuteUnknownScenarioReturnsFailure() {
        DemoResult result = engine.executeScenario("UNKNOWN_SCENARIO", "admin", "IDEMP-002");

        assertNotNull(result);
        assertFalse(result.isSuccess());
        assertEquals("UNKNOWN_SCENARIO", result.getScenarioId());
        assertTrue(result.getMessage().contains("Scenario plugin not found"));
    }

    @Test
    public void testExecuteNullOrEmptyScenarioId() {
        DemoResult resultNull = engine.executeScenario(null, "admin", "IDEMP-003");
        assertFalse(resultNull.isSuccess());
        assertTrue(resultNull.getMessage().contains("cannot be null or empty"));

        DemoResult resultEmpty = engine.executeScenario("   ", "admin", "IDEMP-004");
        assertFalse(resultEmpty.isSuccess());
        assertTrue(resultEmpty.getMessage().contains("cannot be null or empty"));
    }

    @Test
    public void testExecuteScenarioThrowingExceptionTrappedCleanly() {
        MockScenario faultyScenario = new MockScenario("FAULTY_DEMO", false, new RuntimeException("Simulated hardware exception"));
        registry.bindScenario(faultyScenario);

        DemoResult result = engine.executeScenario("FAULTY_DEMO", "admin", "IDEMP-005");

        assertNotNull(result);
        assertFalse(result.isSuccess());
        assertEquals("FAULTY_DEMO", result.getScenarioId());
        assertTrue(result.getMessage().contains("Scenario execution failed: Simulated hardware exception"));
        assertNotNull(result.getEvidence());
    }

    @Test
    public void testDeactivate() {
        engine.deactivate();
    }

    private static class MockScenario implements DemoScenario {
        private final String id;
        private final boolean success;
        private final RuntimeException exceptionToThrow;

        MockScenario(String id, boolean success, RuntimeException exceptionToThrow) {
            this.id = id;
            this.success = success;
            this.exceptionToThrow = exceptionToThrow;
        }

        @Override
        public String getId() {
            return id;
        }

        @Override
        public ScenarioMetadata getMetadata() {
            return ScenarioMetadata.builder().id(id).name("Mock Scenario").build();
        }

        @Override
        public DemoEvidence getExpectedEvidence() {
            return DemoEvidence.builder().expectedState(EnforcementState.VERIFIED).build();
        }

        @Override
        public DemoResult execute(DemoExecutionContext context) {
            if (exceptionToThrow != null) {
                throw exceptionToThrow;
            }
            return DemoResult.builder()
                    .executionId(context.getIdempotencyKey())
                    .scenarioId(id)
                    .success(success)
                    .evidence(getExpectedEvidence())
                    .message(success ? "Execution successful" : "Execution failed")
                    .durationMs(5)
                    .build();
        }
    }

    private static class MockCoordinator implements EnforcementTransactionCoordinator {
        @Override
        public org.sdnsentinel.security.model.EnforcementTransactionRecord submit(org.sdnsentinel.security.model.EnforcementTransactionRecord record) { return record; }
        @Override
        public org.sdnsentinel.security.model.EnforcementTransactionRecord submitManual(org.sdnsentinel.security.model.EnforcementTransactionRecord record) { return record; }
        @Override
        public List<org.sdnsentinel.security.model.EnforcementTransactionRecord> runBootReconciliation() { return new ArrayList<>(); }
        @Override
        public org.sdnsentinel.security.impl.coordinator.EnforcementTimeoutConfig getTimeoutConfig() { return null; }
        @Override
        public org.sdnsentinel.security.impl.coordinator.EnforcementTransactionLockManager getLockManager() { return null; }
        @Override
        public boolean cancelTransaction(String executionId, String reason) { return true; }
    }

    private static class MockEnforcementService implements EnforcementService {
        @Override
        public SimulationReport simulate(ExecutionPlan plan, HostSecurityRecord host) { return null; }
        @Override
        public EnforcementResponse executePlan(ExecutionPlan plan, HostSecurityRecord host) { return null; }
        @Override
        public boolean verifyHostEnforcement(HostSecurityRecord host) { return true; }
        @Override
        public boolean rollbackPlan(ExecutionPlan plan, HostSecurityRecord host, String reason) { return true; }
        @Override
        public EnforcementResponse executeContext(org.sdnsentinel.security.model.EnforcementContext context) { return null; }
        @Override
        public boolean rollbackContext(org.sdnsentinel.security.model.EnforcementContext context) { return true; }
        @Override
        public boolean rollbackContext(org.sdnsentinel.security.model.EnforcementContext context, String reason) { return true; }
    }

    private static class MockVerificationService implements VerificationService {
        @Override
        public boolean verifyFlows(HostSecurityRecord host, java.util.Set<String> expectedFlowIds, org.sdnsentinel.security.model.ActionProfile profile) { return true; }
        @Override
        public boolean verifyMeters(HostSecurityRecord host, java.util.Set<String> expectedMeterIds, org.sdnsentinel.security.model.MeterProfile profile) { return true; }
        @Override
        public boolean verifyNoFlowsExist(String mac, String deviceId) { return true; }
        @Override
        public boolean isDeviceReachable(String deviceId) { return true; }
    }

    private static class MockAuditService implements AuditService {
        private final List<CommandAuditRecord> records = new ArrayList<>();
        @Override
        public boolean recordAudit(CommandAuditRecord record) { records.add(record); return true; }
        @Override
        public List<CommandAuditRecord> getAuditTrail(String commandOrExecutionId) { return new ArrayList<>(records); }
        @Override
        public List<CommandAuditRecord> getAllAuditRecords() { return new ArrayList<>(records); }
    }
}
