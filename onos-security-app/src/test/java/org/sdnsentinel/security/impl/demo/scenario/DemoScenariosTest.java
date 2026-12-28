package org.sdnsentinel.security.impl.demo.scenario;

import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.impl.coordinator.EnforcementTransactionCoordinator;
import org.sdnsentinel.security.impl.demo.DemoExecutionEngineImpl;
import org.sdnsentinel.security.impl.demo.DemoScenarioRegistryImpl;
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
import org.sdnsentinel.security.service.demo.DemoScenario;
import org.sdnsentinel.security.service.demo.ScenarioMetadata;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.junit.Assert.*;

public class DemoScenariosTest {

    private DemoScenarioRegistryImpl registry;
    private DemoExecutionEngineImpl engine;
    private MockAuditService auditService;
    private List<DemoScenario> allScenarios;

    @Before
    public void setUp() {
        registry = new DemoScenarioRegistryImpl();
        registry.activate();

        auditService = new MockAuditService();

        NormalHostDemoScenario s1 = new NormalHostDemoScenario();
        PortScanDemoScenario s2 = new PortScanDemoScenario();
        MacSpoofDemoScenario s3 = new MacSpoofDemoScenario();
        ArpPoisonDemoScenario s4 = new ArpPoisonDemoScenario();
        SynFloodDemoScenario s5 = new SynFloodDemoScenario();
        DdosDemoScenario s6 = new DdosDemoScenario();
        QuarantineRecoveryDemoScenario s7 = new QuarantineRecoveryDemoScenario();

        allScenarios = Arrays.asList(s1, s2, s3, s4, s5, s6, s7);
        for (DemoScenario s : allScenarios) {
            registry.bindScenario(s);
        }

        engine = new DemoExecutionEngineImpl();
        engine.setRegistry(registry);
        engine.setAuditService(auditService);
        engine.setCoordinator(new MockCoordinator());
        engine.setEnforcementService(new MockEnforcementService());
        engine.setVerificationService(new MockVerificationService());
        engine.activate();
    }

    @Test
    public void testAllSevenScenariosRegistered() {
        assertEquals(7, registry.getAllScenarios().size());

        List<String> expectedIds = Arrays.asList(
                "NORMAL_HOST", "PORT_SCAN", "MAC_SPOOF", "ARP_POISON",
                "SYN_FLOOD", "DDOS", "QUARANTINE_RECOVERY"
        );

        for (String id : expectedIds) {
            assertTrue("Scenario missing: " + id, registry.getScenario(id).isPresent());
        }
    }

    @Test
    public void testScenarioMetadataBaselines() {
        for (DemoScenario scenario : allScenarios) {
            ScenarioMetadata meta = scenario.getMetadata();
            assertNotNull(meta);
            assertEquals(scenario.getId(), meta.getId());
            assertNotNull(meta.getName());
            assertNotNull(meta.getDescription());
            assertTrue(meta.getExpectedDurationMs() > 0);
            assertEquals(100, meta.getExpectedScore());
            assertEquals(8, meta.getExpectedEvents());
            assertEquals("Mininet Leaf-Spine / Dual-Switch", meta.getSupportedTopology());
        }
    }

    @Test
    public void testScenarioEvidenceBaselines() {
        for (DemoScenario scenario : allScenarios) {
            DemoEvidence evidence = scenario.getExpectedEvidence();
            assertNotNull(evidence);
            assertEquals(EnforcementState.VERIFIED, evidence.getExpectedState());
            assertNotNull(evidence.getExpectedPolicy());
            assertEquals(100, evidence.getExpectedScore());
            assertEquals(8, evidence.getExpectedEventCount());
            assertEquals(1L, evidence.getExpectedSuccessIncrement());
            assertEquals("green", evidence.getExpectedUiColor());
            assertEquals("check", evidence.getExpectedUiIcon());
            assertEquals(100, evidence.getExpectedProgressPercentage());
        }
    }

    @Test
    public void testDeterministicExecutionAndAuditLogging() {
        for (DemoScenario scenario : allScenarios) {
            String idempKey = "EXEC-" + scenario.getId();
            DemoResult result = engine.executeScenario(scenario.getId(), "security_admin", idempKey);

            assertNotNull(result);
            assertTrue("Scenario failed: " + scenario.getId(), result.isSuccess());
            assertEquals(scenario.getId(), result.getScenarioId());
            assertEquals(idempKey, result.getExecutionId());
            assertNotNull(result.getEvidence());
            assertEquals(EnforcementState.VERIFIED, result.getEvidence().getExpectedState());
            assertTrue(result.getDurationMs() >= 0);

            List<CommandAuditRecord> logs = auditService.getAllAuditRecords();
            boolean startedFound = false;
            boolean completedFound = false;

            for (CommandAuditRecord rec : logs) {
                if (idempKey.equals(rec.getCommandId())) {
                    if (rec.getAuditType() == AuditType.DEMO_STARTED) startedFound = true;
                    if (rec.getAuditType() == AuditType.DEMO_COMPLETED) completedFound = true;
                }
            }

            assertTrue("DEMO_STARTED audit missing for " + scenario.getId(), startedFound);
            assertTrue("DEMO_COMPLETED audit missing for " + scenario.getId(), completedFound);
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
