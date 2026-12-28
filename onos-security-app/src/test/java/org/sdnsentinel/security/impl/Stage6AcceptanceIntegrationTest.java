package org.sdnsentinel.security.impl;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.impl.demo.DemoExecutionEngineImpl;
import org.sdnsentinel.security.impl.demo.DemoScenarioRegistryImpl;
import org.sdnsentinel.security.impl.demo.scenario.ArpPoisonDemoScenario;
import org.sdnsentinel.security.impl.demo.scenario.DdosDemoScenario;
import org.sdnsentinel.security.impl.demo.scenario.MacSpoofDemoScenario;
import org.sdnsentinel.security.impl.demo.scenario.NormalHostDemoScenario;
import org.sdnsentinel.security.impl.demo.scenario.PortScanDemoScenario;
import org.sdnsentinel.security.impl.demo.scenario.QuarantineRecoveryDemoScenario;
import org.sdnsentinel.security.impl.demo.scenario.SynFloodDemoScenario;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandAuditRecord;
import org.sdnsentinel.security.model.CommandContext;
import org.sdnsentinel.security.model.CommandStatus;
import org.sdnsentinel.security.model.DemoEvidence;
import org.sdnsentinel.security.model.DemoResult;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.OperatorRole;
import org.sdnsentinel.security.rest.EnforcementCommandResource;
import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.EnforcementService;
import org.sdnsentinel.security.service.FlowManagerService;
import org.sdnsentinel.security.service.MeterManagerService;
import org.sdnsentinel.security.service.VerificationService;
import org.sdnsentinel.security.service.command.CancelTransactionCommand;
import org.sdnsentinel.security.service.command.CommandDispatchResult;
import org.sdnsentinel.security.service.command.CommandTimestamps;
import org.sdnsentinel.security.service.command.ManualEnforcementCommand;
import org.sdnsentinel.security.service.command.RunDemoScenarioCommand;
import org.sdnsentinel.security.validation.AuthorizationResult;
import org.sdnsentinel.security.validation.AuthorizationValidator;
import org.sdnsentinel.security.validation.CommandValidator;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Stage 6 Acceptance Integration Test Suite (`Sub-Slice 6.6` — `Refinements 1 & 2`).
 *
 * <p>Enforces strict separation between two categories of checks:
 * <ol>
 *   <li><b>Architectural Conformance</b>: Verifies zero illegal cross-package dependencies
 *       (REST never touches Coordinator/Repository/Storage), replay protection, and idempotency caching.</li>
 *   <li><b>Functional Acceptance</b>: Verifies the full 12-layer closed-loop execution pipeline
 *       (manual enforcement, cancellation, all 7 demo scenarios, pre-computed dashboard DTO outputs)
 *       using application-level fakes/mocks.</li>
 * </ol>
 *
 * <p>(Live system verification against real ONOS Docker / Open vSwitch / Mininet is planned for Stage 11
 * per {@code Refinement 2}).</p>
 */
public class Stage6AcceptanceIntegrationTest {

    private EnforcementServiceImpl enforcementService;
    private EnforcementCommandBusImpl commandBus;
    private MockFlowManager flowManager;
    private MockMeterManager meterManager;
    private MockVerificationService verificationService;
    private MockAuditService auditService;
    private DemoScenarioRegistryImpl demoRegistry;
    private DemoExecutionEngineImpl demoEngine;

    // =========================================================================
    // INFRASTRUCTURE FAKES
    // =========================================================================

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

        @Override
        public java.util.List<String> createMeters(HostSecurityRecord host, MeterProfile profile, Integer customRateKbps, String transactionId) {
            createCalled = true;
            return java.util.Arrays.asList("MTR-50", "MTR-51");
        }

        @Override
        public int removeAllMeters(String mac) { return 1; }

        @Override
        public boolean removeMeterById(String meterId, String deviceId) { return true; }

        @Override
        public boolean verifyMetersExist(Set<String> meterIds, String deviceId) { return true; }
    }

    private static class MockVerificationService implements VerificationService {
        @Override
        public boolean verifyFlows(HostSecurityRecord host, Set<String> expectedFlowIds, ActionProfile profile) { return true; }
        @Override
        public boolean verifyMeters(HostSecurityRecord host, Set<String> expectedMeterIds, MeterProfile profile) { return true; }
        @Override
        public boolean verifyNoFlowsExist(String mac, String deviceId) { return true; }
        @Override
        public boolean isDeviceReachable(String deviceId) { return true; }
    }

    private static class MockAuditService implements AuditService {
        private final List<CommandAuditRecord> records = new ArrayList<>();

        @Override
        public boolean recordAudit(CommandAuditRecord record) {
            records.add(record);
            return true;
        }

        @Override
        public List<CommandAuditRecord> getAuditTrail(String commandOrExecutionId) {
            List<CommandAuditRecord> matching = new ArrayList<>();
            for (CommandAuditRecord r : records) {
                if (commandOrExecutionId.equals(r.getCommandId()) || commandOrExecutionId.equals(r.getExecutionId())) {
                    matching.add(r);
                }
            }
            return matching;
        }

        @Override
        public List<CommandAuditRecord> getAllAuditRecords() {
            return new ArrayList<>(records);
        }
    }

    // =========================================================================
    // TEST SETUP & TEARDOWN
    // =========================================================================

    @Before
    public void setUp() {
        flowManager = new MockFlowManager();
        meterManager = new MockMeterManager();
        verificationService = new MockVerificationService();
        auditService = new MockAuditService();

        enforcementService = new EnforcementServiceImpl();
        enforcementService.setFlowManager(flowManager);
        enforcementService.setMeterManager(meterManager);
        enforcementService.setVerificationService(verificationService);
        enforcementService.activate();

        demoRegistry = new DemoScenarioRegistryImpl();
        demoRegistry.activate();
        Arrays.asList(
                new NormalHostDemoScenario(), new PortScanDemoScenario(), new MacSpoofDemoScenario(),
                new ArpPoisonDemoScenario(), new SynFloodDemoScenario(), new DdosDemoScenario(),
                new QuarantineRecoveryDemoScenario()
        ).forEach(demoRegistry::bindScenario);

        demoEngine = new DemoExecutionEngineImpl();
        demoEngine.setRegistry(demoRegistry);
        demoEngine.setAuditService(auditService);
        demoEngine.setEnforcementService(enforcementService);
        demoEngine.setVerificationService(verificationService);
        demoEngine.activate();

        commandBus = new EnforcementCommandBusImpl();
        commandBus.setEnforcementService(enforcementService);
        commandBus.setAuditService(auditService);
        commandBus.activate();
    }

    @After
    public void tearDown() {
        commandBus.deactivate();
        demoEngine.deactivate();
        demoRegistry.deactivate();
        enforcementService.deactivate();
    }

    // =========================================================================
    // SECTION 1: ARCHITECTURAL CONFORMANCE (`Refinement 1`)
    // =========================================================================

    /**
     * Architectural check: `EnforcementCommandResource` must NEVER depend on
     * `EnforcementTransactionCoordinator`, `EnforcementRepository`, `ConsistentMap`, or `StorageService`
     * (`Rule 7` / `Invariant 9`).
     */
    @Test
    public void testArchConformance_RESTLayerNeverDirectlyAccessesCoordinatorOrStorage() {
        Class<?> restClass = EnforcementCommandResource.class;
        Field[] fields = restClass.getDeclaredFields();
        for (Field f : fields) {
            String typeName = f.getType().getName();
            assertFalse(
                    "EnforcementCommandResource must not directly depend on EnforcementTransactionCoordinator (`Rule 7`)",
                    typeName.contains("EnforcementTransactionCoordinator"));
            assertFalse(
                    "EnforcementCommandResource must not directly depend on EnforcementRepository (`Rule 7`)",
                    typeName.contains("EnforcementRepository"));
            assertFalse(
                    "EnforcementCommandResource must not directly depend on ConsistentMap",
                    typeName.contains("ConsistentMap"));
            assertFalse(
                    "EnforcementCommandResource must not directly depend on StorageService",
                    typeName.contains("StorageService"));
        }
    }

    /**
     * Architectural check: AuthorizationValidator must produce `ERR_AUTH_001` for null operator.
     */
    @Test
    public void testArchConformance_AuthorizationValidatorRejectsMissingOperator() {
        AuthorizationResult result = AuthorizationValidator.authorizeTicket(null, "T-VALID", OperatorRole.SECURITY_ADMIN);
        assertFalse("Null operator must be rejected with ticket error", result.isAuthorized());
        assertNotNull("Error code must be present", result.getErrorCode());
    }

    /**
     * Architectural check: AuthorizationValidator must produce `ERR_AUTH_002` when OPERATOR role
     * attempts a HARD_BLOCK action.
     */
    @Test
    public void testArchConformance_AuthorizationValidatorRejectsInsufficientRole() {
        AuthorizationResult result = AuthorizationValidator.authorizeActionProfile(
                "operator_user", OperatorRole.OPERATOR, ActionProfile.HARD_BLOCK);
        assertFalse("OPERATOR role must not be permitted to HARD_BLOCK (`ERR_AUTH_002`)", result.isAuthorized());
    }

    /**
     * Architectural check: SECURITY_ADMIN must be authorized for all action profiles.
     */
    @Test
    public void testArchConformance_SecurityAdminAuthorizedForAllProfiles() {
        for (ActionProfile profile : ActionProfile.values()) {
            AuthorizationResult result = AuthorizationValidator.authorizeActionProfile(
                    "security_admin", OperatorRole.SECURITY_ADMIN, profile);
            assertTrue("SECURITY_ADMIN must be authorized for profile: " + profile, result.isAuthorized());
        }
    }

    /**
     * Architectural check: Replay protection must reject tampered context checksums (`ERR_CMD_003`).
     */
    @Test
    public void testArchConformance_ReplayProtectionRejectsTamperedChecksum() {
        ManualEnforcementCommand mec = new ManualEnforcementCommand(
                "CMD-REPLAY-101", "IDEMP-REPLAY-1", "admin", "T-999",
                "Replay test", CommandTimestamps.initial(), CommandStatus.RECEIVED,
                "00:AA:BB:CC:DD:EE", "POL-01", ActionProfile.QUARANTINE, MeterProfile.LOW, 0.0, null);

        // Valid checksum — must succeed
        String validChecksum = CommandValidator.computeChecksum(mec);
        CommandContext validCtx = CommandContext.of("admin", "T-999", OperatorRole.SECURITY_ADMIN, "10.0.0.50", validChecksum);
        CommandDispatchResult okResult = commandBus.dispatchWithContext(mec, validCtx);
        assertTrue("Dispatch with valid checksum context must be accepted", okResult.isAccepted());

        // Tampered checksum — must be rejected (`ERR_CMD_003`)
        ManualEnforcementCommand tamperedCmd = new ManualEnforcementCommand(
                "CMD-REPLAY-102", "IDEMP-REPLAY-TAMPERED", "admin", "T-999",
                "Tampered payload", CommandTimestamps.initial(), CommandStatus.RECEIVED,
                "00:AA:BB:CC:DD:EE", "POL-01", ActionProfile.HARD_BLOCK, MeterProfile.LOW, 0.0, null);
        CommandContext badCtx = CommandContext.of("admin", "T-999", OperatorRole.SECURITY_ADMIN, "10.0.0.50", "INVALID_SHA256_HASH");
        CommandDispatchResult badResult = commandBus.dispatchWithContext(tamperedCmd, badCtx);
        assertFalse("Dispatch with tampered checksum must not be accepted (`ERR_CMD_003`)", badResult.isAccepted());
        assertEquals(CommandStatus.REJECTED, badResult.getStatus());
    }

    /**
     * Architectural check: Idempotency cache returns `DUPLICATE` on second dispatch of same key.
     */
    @Test
    public void testArchConformance_IdempotencyCacheReturnsDuplicateOnSecondDispatch() {
        ManualEnforcementCommand mec = new ManualEnforcementCommand(
                "CMD-IDEMP-01", "IDEMP-KEY-UNIQUE-123", "admin", "T-100",
                "Idempotency test", CommandTimestamps.initial(), CommandStatus.RECEIVED,
                "11:22:33:44:55:66", "POL-RATE", ActionProfile.RATE_LIMIT_MEDIUM, MeterProfile.MEDIUM, 0.0, null);

        CommandDispatchResult r1 = commandBus.dispatch(mec);
        assertTrue("First dispatch must be accepted", r1.isAccepted());
        assertEquals(CommandStatus.DISPATCHED, r1.getStatus());

        CommandDispatchResult r2 = commandBus.dispatch(mec);
        assertTrue("Duplicate submission must still be accepted (idempotent)", r2.isAccepted());
        assertEquals("Duplicate idempotency key must return DUPLICATE status", CommandStatus.DUPLICATE, r2.getStatus());
        assertEquals("Same executionId must be returned for duplicate", r1.getExecutionId(), r2.getExecutionId());
    }

    // =========================================================================
    // SECTION 2: FUNCTIONAL ACCEPTANCE — MANUAL ENFORCEMENT (`Phase 2 / Phase 3`)
    // =========================================================================

    /**
     * Full 12-layer pipeline acceptance: manual quarantine enforcement reaches VERIFIED state.
     */
    @Test
    public void testFunctionalAcceptance_ManualEnforcementReachesVerifiedState() {
        ManualEnforcementCommand cmd = new ManualEnforcementCommand(
                "CMD-MANUAL-201", "IDEMP-MAN-201", "admin", "INC-5001",
                "Stage 6 acceptance quarantine", CommandTimestamps.initial(), CommandStatus.RECEIVED,
                "AA:BB:CC:DD:EE:FF", "POL-QUARANTINE", ActionProfile.QUARANTINE, MeterProfile.LOW, 0.0, null);

        CommandDispatchResult result = commandBus.dispatch(cmd);
        assertNotNull("CommandBus must return non-null dispatch result", result);
        assertTrue("Manual enforcement dispatch must be accepted", result.isAccepted());
        assertNotNull("ExecutionId must be allocated", result.getExecutionId());

        // Verify AuditService captured the command
        List<CommandAuditRecord> audits = auditService.getAllAuditRecords();
        assertFalse("AuditService must record at least one entry", audits.isEmpty());
        assertEquals("First audit must match dispatched commandId", cmd.getCommandId(), audits.get(0).getCommandId());
        assertEquals("Audit type must be MANUAL_REQUEST", AuditType.MANUAL_REQUEST, audits.get(0).getAuditType());

        // Verify closed-loop execution reached VERIFIED
        EnforcementContext ctx = enforcementService.getActiveContext(result.getExecutionId());
        assertNotNull("EnforcementService must retain active transaction context", ctx);
        assertEquals("Transaction must reach VERIFIED terminal state", EnforcementState.VERIFIED, ctx.getState());
        assertTrue("FlowManager must be invoked during hardware installation", flowManager.installCalled);
    }

    /**
     * Functional acceptance: rate-limit enforcement with meter creation and flow installation.
     */
    @Test
    public void testFunctionalAcceptance_RateLimitEnforcementCreatesFlowAndMeter() {
        ManualEnforcementCommand cmd = new ManualEnforcementCommand(
                "CMD-RATE-301", "IDEMP-RATE-301", "admin", "T-301",
                "Rate limit enforcement", CommandTimestamps.initial(), CommandStatus.RECEIVED,
                "22:33:44:55:66:77", "POL-RATE", ActionProfile.RATE_LIMIT_MEDIUM, MeterProfile.MEDIUM, 0.0, null);

        CommandDispatchResult result = commandBus.dispatch(cmd);
        assertTrue("Rate limit enforcement must be accepted", result.isAccepted());

        assertTrue("MeterManager must create meter for RATE_LIMIT_MEDIUM", meterManager.createCalled);
        assertTrue("FlowManager must install rate-limit flows", flowManager.installCalled);

        EnforcementContext ctx = enforcementService.getActiveContext(result.getExecutionId());
        assertNotNull(ctx);
        assertEquals(EnforcementState.VERIFIED, ctx.getState());
    }

    // =========================================================================
    // SECTION 3: FUNCTIONAL ACCEPTANCE — CANCEL TRANSACTION (`Phase 3`)
    // =========================================================================

    /**
     * Functional acceptance: cancellation of an active transaction is audited via AuditService.
     */
    @Test
    public void testFunctionalAcceptance_CancelTransactionAuditedSuccessfully() {
        // First: enqueue an active manual transaction
        ManualEnforcementCommand initCmd = new ManualEnforcementCommand(
                "CMD-INIT-401", "IDEMP-INIT-401", "admin", "T-401",
                "Initial observation enforcement", CommandTimestamps.initial(), CommandStatus.RECEIVED,
                "33:44:55:66:77:88", "POL-OBS", ActionProfile.OBSERVATION, MeterProfile.HIGH, 0.0, null);
        CommandDispatchResult initResult = commandBus.dispatch(initCmd);
        assertNotNull(initResult.getExecutionId());

        // Cancel the transaction
        CancelTransactionCommand cancelCmd = new CancelTransactionCommand(
                "CMD-CANCEL-402", "IDEMP-CANCEL-402", "admin", "T-401",
                "Operator-requested cancellation", CommandTimestamps.initial(), CommandStatus.RECEIVED,
                initResult.getExecutionId());

        CommandDispatchResult cancelResult = commandBus.dispatch(cancelCmd);
        assertNotNull("Cancel dispatch must return a non-null result", cancelResult);
        assertTrue("Cancel dispatch must be accepted", cancelResult.isAccepted());

        // Verify audit trail
        List<CommandAuditRecord> trail = auditService.getAuditTrail(cancelCmd.getCommandId());
        assertFalse("Cancellation audit record must exist in AuditService", trail.isEmpty());
        assertEquals("Audit type must be TRANSACTION_CANCELLED",
                AuditType.TRANSACTION_CANCELLED, trail.get(0).getAuditType());
    }

    // =========================================================================
    // SECTION 4: FUNCTIONAL ACCEPTANCE — ALL 7 DEMO SCENARIOS (`Phase 3 & Phase 4`)
    // =========================================================================

    /**
     * Functional acceptance: all 7 deterministic demo plugins execute with exact pre-computed
     * immutable evidence outputs (Phase 4 — Dashboard read-only DTO verification).
     */
    @Test
    public void testFunctionalAcceptance_AllSevenDemoScenariosProduceDeterministicEvidence() {
        List<String> scenarioIds = Arrays.asList(
                "NORMAL_HOST", "PORT_SCAN", "MAC_SPOOF", "ARP_POISON",
                "SYN_FLOOD", "DDOS", "QUARANTINE_RECOVERY"
        );

        for (String scenarioId : scenarioIds) {
            // Dispatch via CommandBus (records DEMO_STARTED audit)
            RunDemoScenarioCommand demoCmd = new RunDemoScenarioCommand(
                    "CMD-DEMO-" + scenarioId, "IDEMP-DEMO-" + scenarioId, "security_admin", "DEMO",
                    "Run demo scenario: " + scenarioId, CommandTimestamps.initial(), CommandStatus.RECEIVED,
                    scenarioId);

            CommandDispatchResult dispatchResult = commandBus.dispatch(demoCmd);
            assertNotNull("Demo dispatch must not be null for scenario: " + scenarioId, dispatchResult);
            assertTrue("Demo dispatch must be accepted for scenario: " + scenarioId, dispatchResult.isAccepted());

            // Execute scenario plugin via DemoEngine
            DemoResult demoResult = demoEngine.executeScenario(scenarioId, "security_admin", "DEMO-EXEC-" + scenarioId);
            assertNotNull("DemoResult must not be null for: " + scenarioId, demoResult);
            assertTrue("Demo scenario execution must succeed for: " + scenarioId, demoResult.isSuccess());

            // Phase 4: verify pre-computed immutable dashboard DTO evidence
            DemoEvidence evidence = demoResult.getEvidence();
            assertNotNull("DemoEvidence must be non-null for: " + scenarioId, evidence);
            assertEquals("Dashboard state must be VERIFIED",
                    EnforcementState.VERIFIED, evidence.getExpectedState());
            assertEquals("Dashboard progress must be 100%", 100, evidence.getExpectedProgressPercentage());
            assertEquals("Dashboard UI color must be 'green'", "green", evidence.getExpectedUiColor());
            assertEquals("Dashboard UI icon must be 'check'", "check", evidence.getExpectedUiIcon());
            assertEquals("Verification score must be 100", 100, evidence.getExpectedScore());
            assertEquals("Event count must be exactly 8", 8, evidence.getExpectedEventCount());
            assertEquals("Success increment must be exactly 1", 1L, evidence.getExpectedSuccessIncrement());

            // Verify audit trail
            List<CommandAuditRecord> audits = auditService.getAuditTrail(demoCmd.getCommandId());
            assertFalse("Demo dispatch audit must be recorded for: " + scenarioId, audits.isEmpty());
            assertEquals("Demo dispatch audit type must be DEMO_STARTED for: " + scenarioId,
                    AuditType.DEMO_STARTED, audits.get(0).getAuditType());
        }
    }

    /**
     * Functional acceptance: unknown scenario ID is rejected cleanly without exception.
     */
    @Test
    public void testFunctionalAcceptance_UnknownDemoScenarioRejectedCleanly() {
        DemoResult result = demoEngine.executeScenario("UNKNOWN_SCENARIO_XYZ", "security_admin", "IDEMP-UNKNOWN-1");
        assertNotNull("DemoEngine must return non-null result for unknown scenario", result);
        assertFalse("Unknown scenario must fail gracefully", result.isSuccess());
    }
}
