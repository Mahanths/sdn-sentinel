package org.sdnsentinel.security.impl;

import org.junit.jupiter.api.Test;
import org.onosproject.cluster.ClusterService;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.DistributedPrimitive;
import org.onosproject.store.service.MapEventListener;
import org.onosproject.store.service.Versioned;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.impl.policy.AttackSeverityPolicyImpl;
import org.sdnsentinel.security.impl.policy.PredictionEvaluationPolicyImpl;
import org.sdnsentinel.security.impl.policy.TrustRecoveryPolicyImpl;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AssetType;
import org.sdnsentinel.security.model.AuditEntry;
import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandAuditRecord;
import org.sdnsentinel.security.model.CommandContext;
import org.sdnsentinel.security.model.CommandStatus;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.ExecutionPlan;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.OperatorRole;
import org.sdnsentinel.security.model.OperatorRole;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.PredictionClaimLease;
import org.sdnsentinel.security.model.PredictionRecord;
import org.sdnsentinel.security.model.PredictionStatus;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.RegistryState;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.model.SimulationReport;
import org.sdnsentinel.security.rest.EnforcementCommandResource;
import org.sdnsentinel.security.rest.ValidationWebResource;
import org.sdnsentinel.security.rest.dto.PredictionRequestDto;
import org.sdnsentinel.security.rest.dto.ProtectedAssetResponseDto;
import org.sdnsentinel.security.rest.filter.AuthenticationFilter;
import org.sdnsentinel.security.rest.filter.AuthorizationFilter;
import org.sdnsentinel.security.rest.mapper.DtoMapper;
import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.EnforcementCommandBus;
import org.sdnsentinel.security.service.EnforcementService;
import org.sdnsentinel.security.service.FlowManagerService;
import org.sdnsentinel.security.service.MeterManagerService;
import org.sdnsentinel.security.service.PredictionHistoryRepository;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.service.TrustRecoveryPolicy;
import org.sdnsentinel.security.service.VerificationService;
import org.sdnsentinel.security.service.command.CommandDispatchResult;
import org.sdnsentinel.security.service.command.ManualEnforcementCommand;
import org.sdnsentinel.security.validation.AuthorizationValidator;
import org.sdnsentinel.security.validation.CommandValidator;
import org.sdnsentinel.security.validation.PredictionValidatorImpl;
import org.sdnsentinel.security.validation.ShadowValidatorService;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.ws.rs.container.ContainerRequestContext;
import javax.ws.rs.core.Response;
import javax.ws.rs.core.SecurityContext;
import javax.ws.rs.core.UriInfo;
import java.io.ByteArrayInputStream;
import java.lang.reflect.Field;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.util.Base64;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Offline JUnit 5 regression tests for Phase 2 submission-critical Java remediation:
 *   - P2: Manual ALLOW / RATE_LIMIT / Release non-locking vs hard BLOCK / ISOLATE overrides & AuditType separation
 *   - P3: Distributed benign trust recovery emits TRUST_SCORE_UPDATED and drives PolicyEngine re-evaluation
 *   - P4: PredictionValidatorImpl & PredictionEvaluationPolicyImpl finite bounds & low-confidence attack gating
 */
public class Phase2RemediationRegressionTest {

    // ------------------------------------------------------------------
    // P2: CommandBus / REST manualOverride & AuditType separation
    // ------------------------------------------------------------------
    @Test
    public void testManualAllowRateLimitReleaseVsHardOverrideLocking() throws Exception {
        EnforcementCommandBusImpl commandBus = new EnforcementCommandBusImpl();
        AuditServiceImpl auditService = new AuditServiceImpl();
        auditService.activate();

        InMemoryConsistentMap<HostKey, HostSecurityRecord> hostMap = new InMemoryConsistentMap<>();
        SecurityStoreImpl store = new SecurityStoreImpl();
        store.setHostMapV2(hostMap);
        store.setHostMapV3(new InMemoryConsistentMap<>());
        store.setPolicyMap(new InMemoryConsistentMap<>());
        store.setAssetMap(new InMemoryConsistentMap<>());

        String mac = "AA:BB:CC:33:00:01";
        store.putHost(HostKey.of(mac), new HostSecurityRecord(mac, "10.10.10.90", System.currentTimeMillis()));

        commandBus.setAuditService(auditService);
        commandBus.setSecurityStore(store);
        commandBus.setEnforcementService(new NoOpEnforcementService());
        commandBus.activate();

        EnforcementCommandResource resource = createAuthenticatedCommandResource(commandBus, "admin", OperatorRole.SECURITY_ADMIN);

        try {
            // 1. REST manual ALLOW (manualOverride=false) must NOT lock override
            String allowJson = "{"
                    + "\"commandId\":\"CMD-ALLOW-1\",\"idempotencyKey\":\"IDEMP-ALLOW-1\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-1\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Manual allow\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_ADVISORY_NORMAL-1\",\"manualOverride\":false"
                    + "}";
            Response rAllow = resource.submitManualCommand(new ByteArrayInputStream(allowJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, rAllow.getStatus());
            assertFalse(commandBus.hasActiveManualOverride(mac), "Manual ALLOW must NOT lock manualOverrideActive");

            // 2. REST manual RATE_LIMIT (manualOverride=false) must NOT lock override
            String rateJson = "{"
                    + "\"commandId\":\"CMD-RATE-1\",\"idempotencyKey\":\"IDEMP-RATE-1\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-2\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Manual rate limit\",\"actionProfile\":\"RATE_LIMIT_LOW\",\"meterProfile\":\"LOW\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_ADVISORY_RATE_LIMIT-2\",\"rateKbps\":512,\"manualOverride\":false"
                    + "}";
            Response rRate = resource.submitManualCommand(new ByteArrayInputStream(rateJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, rRate.getStatus());
            assertFalse(commandBus.hasActiveManualOverride(mac), "Manual RATE_LIMIT must NOT lock manualOverrideActive");

            // 3. Autonomous backend push (POLICY-...) with manualOverride=false logs AUTONOMOUS_ENFORCEMENT
            EnforcementCommandResource systemResource = createAuthenticatedCommandResource(commandBus, "sentinel-backend", OperatorRole.SYSTEM);
            String autoJson = "{"
                    + "\"commandId\":\"CMD-AUTO-1\",\"idempotencyKey\":\"IDEMP-AUTO-1\","
                    + "\"operator\":\"sentinel-backend\",\"ticket\":\"SYS-ML-3\",\"operatorRole\":\"SYSTEM\","
                    + "\"reason\":\"Auto block\",\"actionProfile\":\"HARD_BLOCK\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY-BLOCKED-3\",\"manualOverride\":false"
                    + "}";
            Response rAuto = systemResource.submitManualCommand(new ByteArrayInputStream(autoJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, rAuto.getStatus());
            assertFalse(commandBus.hasActiveManualOverride(mac));
            assertEquals(AuditType.AUTONOMOUS_ENFORCEMENT, auditService.getAuditTrail("CMD-AUTO-1").get(0).getAuditType());

            // 4. Hard manual BLOCK (manualOverride=true) MUST lock override
            String blockJson = "{"
                    + "\"commandId\":\"CMD-BLK-1\",\"idempotencyKey\":\"IDEMP-BLK-1\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-4\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Incident block\",\"actionProfile\":\"HARD_BLOCK\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_BLOCKED\",\"manualOverride\":true"
                    + "}";
            Response rBlk = resource.submitManualCommand(new ByteArrayInputStream(blockJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, rBlk.getStatus());
            assertTrue(commandBus.hasActiveManualOverride(mac), "Manual HARD_BLOCK must activate override");
            assertEquals(AuditType.MANUAL_REQUEST, auditService.getAuditTrail("CMD-BLK-1").get(0).getAuditType());

            // 5. Explicit release (ALLOW_NORMAL + manualOverride=false) clears lock & logs MANUAL_OVERRIDE_RELEASED
            String releaseJson = "{"
                    + "\"commandId\":\"CMD-REL-1\",\"idempotencyKey\":\"IDEMP-REL-1\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-5\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Release override\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_ADVISORY_NORMAL-5\",\"manualOverride\":false"
                    + "}";
            Response rRel = resource.submitManualCommand(new ByteArrayInputStream(releaseJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, rRel.getStatus());
            assertFalse(commandBus.hasActiveManualOverride(mac), "Explicit release must clear manualOverrideActive");
            assertEquals(AuditType.MANUAL_OVERRIDE_RELEASED, auditService.getAuditTrail("CMD-REL-1").get(0).getAuditType());

            // 6. Invalid explicit commandChecksum still rejected with 409 ERR_CMD_003 replay protection
            String badChecksumJson = "{"
                    + "\"commandId\":\"CMD-BAD-CHK\",\"idempotencyKey\":\"IDEMP-BAD-CHK\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-6\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Tampered\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY-1\",\"commandChecksum\":\"tampered-000\","
                    + "\"manualOverride\":false"
                    + "}";
            Response rBad = resource.submitManualCommand(new ByteArrayInputStream(badChecksumJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(409, rBad.getStatus());
        } finally {
            commandBus.deactivate();
            auditService.deactivate();
        }
    }

    // ------------------------------------------------------------------
    // Reviewer Invariant: Hard Manual BLOCK / ISOLATE Must Survive Autonomous Updates
    // ------------------------------------------------------------------
    @Test
    public void testHardManualBlockAndIsolateSurviveAutonomousUpdatesInCommandBusAndStore() throws Exception {
        String[] profiles = {"HARD_BLOCK", "QUARANTINE"};
        String[] policyIds = {"POLICY_MANUAL_BLOCKED", "POLICY_MANUAL_ISOLATED"};
        SecurityState[] lockedStates = {SecurityState.BLOCKED, SecurityState.ISOLATED};

        for (int idx = 0; idx < profiles.length; idx++) {
            EnforcementCommandBusImpl commandBus = new EnforcementCommandBusImpl();
            AuditServiceImpl auditService = new AuditServiceImpl();
            auditService.activate();

            InMemoryConsistentMap<HostKey, HostSecurityRecord> hostMap = new InMemoryConsistentMap<>();
            SecurityStoreImpl store = new SecurityStoreImpl();
            store.setHostMapV2(hostMap);
            store.setHostMapV3(new InMemoryConsistentMap<>());
            store.setPolicyMap(new InMemoryConsistentMap<>());
            store.setAssetMap(new InMemoryConsistentMap<>());

            EventBusSecurityService securityService = new EventBusSecurityService();
            String mac = String.format("AA:BB:CC:44:00:%02X", idx + 1);
            HostSecurityRecord rec = new HostSecurityRecord(mac, "10.10.10." + (95 + idx), System.currentTimeMillis());
            store.putHost(HostKey.of(mac), rec);

            commandBus.setAuditService(auditService);
            commandBus.setSecurityStore(store);
            commandBus.setEnforcementService(new NoOpEnforcementService() {
                @Override
                public EnforcementResponse executeContext(EnforcementContext context) {
                    if (context != null && context.getDecision() != null) {
                        store.applyPolicy(context.getDecision());
                    }
                    return null;
                }
            });
            commandBus.activate();

            PolicyEngineImpl policyEngine = new PolicyEngineImpl();
            policyEngine.securityStoreService = store;
            policyEngine.securityService = securityService;
            policyEngine.commandBus = commandBus;
            policyEngine.protectedAssetsRegistry = new EmptyProtectedRegistry();
            policyEngine.activate();

            EnforcementCommandResource resource = createAuthenticatedCommandResource(commandBus, "admin", OperatorRole.SECURITY_ADMIN);

            try {
                // 1. Admin locks host under HARD_BLOCK / QUARANTINE
                String lockJson = "{"
                        + "\"commandId\":\"CMD-HARD-" + idx + "\",\"idempotencyKey\":\"IDEMP-HARD-" + idx + "\","
                        + "\"operator\":\"admin\",\"ticket\":\"T-HARD\",\"operatorRole\":\"SECURITY_ADMIN\","
                        + "\"reason\":\"Hard override\",\"actionProfile\":\"" + profiles[idx] + "\",\"meterProfile\":\"NONE\","
                        + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + policyIds[idx] + "\",\"manualOverride\":true"
                        + "}";
                Response lockResp = resource.submitManualCommand(new ByteArrayInputStream(lockJson.getBytes(StandardCharsets.UTF_8)));
                assertEquals(202, lockResp.getStatus());
                assertTrue(commandBus.hasActiveManualOverride(mac));
                assertEquals(lockedStates[idx], store.getHostByMac(mac).getCurrentState());
                assertEquals(policyIds[idx], store.getHostByMac(mac).getAssignedPolicyId());

                // 2. Autonomous ALLOW_NORMAL & RATE_LIMIT_HIGH arriving via REST/CommandBus MUST NOT clear hard lock
                EnforcementCommandResource systemResource = createAuthenticatedCommandResource(commandBus, "sentinel-backend", OperatorRole.SYSTEM);
                for (String[] autoCase : new String[][]{
                        {"CMD-AUTO-ALLOW-" + idx, "ALLOW_NORMAL", "NONE", "POLICY-NORMAL-AUTO-" + idx},
                        {"CMD-AUTO-RATE-" + idx, "RATE_LIMIT_HIGH", "HIGH", "POLICY-RATE_LIMIT-AUTO-" + idx}
                }) {
                    String autoJson = "{"
                            + "\"commandId\":\"" + autoCase[0] + "\",\"idempotencyKey\":\"IDEMP-" + autoCase[0] + "\","
                            + "\"operator\":\"sentinel-backend\",\"ticket\":\"SYS-ML-1\",\"operatorRole\":\"SYSTEM\","
                            + "\"reason\":\"Auto update\",\"actionProfile\":\"" + autoCase[1] + "\",\"meterProfile\":\"" + autoCase[2] + "\","
                            + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + autoCase[3] + "\",\"manualOverride\":false"
                            + "}";
                    Response autoResp = systemResource.submitManualCommand(new ByteArrayInputStream(autoJson.getBytes(StandardCharsets.UTF_8)));
                    assertEquals(400, autoResp.getStatus(), "Autonomous " + autoCase[1] + " must be rejected while hard manual lock active");
                    assertTrue(commandBus.hasActiveManualOverride(mac), "manualOverrideActive must stay locked after autonomous " + autoCase[1]);
                    assertEquals(lockedStates[idx], store.getHostByMac(mac).getCurrentState());
                    assertEquals(policyIds[idx], store.getHostByMac(mac).getAssignedPolicyId());
                }

                // 3. PolicyEngineImpl & direct SecurityStoreImpl.applyPolicy cannot clear hard manual lock
                HostSecurityRecord highTrustCopy = store.getHostByMac(mac).withUpdatedScores(95.0f, 100.0f, 0.0f);
                assertFalse(policyEngine.evaluateAndApply(highTrustCopy));
                assertFalse(store.applyPolicy(new PolicyDecision(
                        mac, "None", PolicyCatalog.DEFAULT_MONITORED_ID, SecurityState.TRUSTED,
                        ActionProfile.ALLOW_NORMAL, null, "Auto eval", false, System.currentTimeMillis()
                )));
                assertEquals(lockedStates[idx], store.getHostByMac(mac).getCurrentState());
                assertEquals(policyIds[idx], store.getHostByMac(mac).getAssignedPolicyId());

                // 4. Non-release manual RATE_LIMIT also cannot break active hard lock
                String rlJson = "{"
                        + "\"commandId\":\"CMD-MAN-RL-DENY-" + idx + "\",\"idempotencyKey\":\"IDEMP-MAN-RL-DENY-" + idx + "\","
                        + "\"operator\":\"admin\",\"ticket\":\"T-RL\",\"operatorRole\":\"SECURITY_ADMIN\","
                        + "\"reason\":\"Try rate limit\",\"actionProfile\":\"RATE_LIMIT_MEDIUM\",\"meterProfile\":\"MEDIUM\","
                        + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_ADVISORY_RATE_LIMIT-1\",\"manualOverride\":false"
                        + "}";
                Response rlResp = resource.submitManualCommand(new ByteArrayInputStream(rlJson.getBytes(StandardCharsets.UTF_8)));
                assertEquals(400, rlResp.getStatus());
                assertTrue(commandBus.hasActiveManualOverride(mac));

                // 5. Explicit authorized release clears manualOverrideActive, logs MANUAL_OVERRIDE_RELEASED,
                //    preserves underlying trust (50.0f -> RATE_LIMITED @ 512 Kbps), and never inflates trust.
                float preReleaseTrust = store.getHostByMac(mac).getTrustScore();
                assertEquals(50.0f, preReleaseTrust, 0.01f);
                String relJson = "{"
                        + "\"commandId\":\"CMD-EXP-REL-" + idx + "\",\"idempotencyKey\":\"IDEMP-EXP-REL-" + idx + "\","
                        + "\"operator\":\"admin\",\"ticket\":\"T-REL\",\"operatorRole\":\"SECURITY_ADMIN\","
                        + "\"reason\":\"Explicit release\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                        + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_ADVISORY_NORMAL-REL-" + idx + "\",\"manualOverride\":false"
                        + "}";
                Response relResp = resource.submitManualCommand(new ByteArrayInputStream(relJson.getBytes(StandardCharsets.UTF_8)));
                assertEquals(202, relResp.getStatus());
                assertFalse(commandBus.hasActiveManualOverride(mac));
                assertEquals(50.0f, store.getHostByMac(mac).getTrustScore(), 0.01f, "RESTORE must never raise underlying trust score");
                assertEquals(SecurityState.RATE_LIMITED, store.getHostByMac(mac).getCurrentState());
                assertEquals(PolicyCatalog.RATE_LIMIT_512KBPS_ID, store.getHostByMac(mac).getAssignedPolicyId());
                assertEquals(AuditType.MANUAL_OVERRIDE_RELEASED,
                        auditService.getAuditTrail("CMD-EXP-REL-" + idx).get(0).getAuditType());

                // 6. When underlying stored trust is >= 80 (85.0f), re-locking and releasing restores TRUSTED
                store.updateTrust(HostKey.of(mac), 85.0f, 85.0f, 15.0f);
                String relockJson = "{"
                        + "\"commandId\":\"CMD-RELOCK-" + idx + "\",\"idempotencyKey\":\"IDEMP-RELOCK-" + idx + "\","
                        + "\"operator\":\"admin\",\"ticket\":\"T-RELOCK\",\"operatorRole\":\"SECURITY_ADMIN\","
                        + "\"reason\":\"Re-lock high trust host\",\"actionProfile\":\"" + profiles[idx] + "\",\"meterProfile\":\"NONE\","
                        + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + policyIds[idx] + "\",\"manualOverride\":true"
                        + "}";
                assertEquals(202, resource.submitManualCommand(new ByteArrayInputStream(relockJson.getBytes(StandardCharsets.UTF_8))).getStatus());
                assertEquals(lockedStates[idx], store.getHostByMac(mac).getCurrentState());

                String relHighJson = "{"
                        + "\"commandId\":\"CMD-EXP-REL-HIGH-" + idx + "\",\"idempotencyKey\":\"IDEMP-EXP-REL-HIGH-" + idx + "\","
                        + "\"operator\":\"admin\",\"ticket\":\"T-REL2\",\"operatorRole\":\"SECURITY_ADMIN\","
                        + "\"reason\":\"Release high trust host\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                        + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_ADVISORY_NORMAL-REL2-" + idx + "\",\"manualOverride\":false"
                        + "}";
                assertEquals(202, resource.submitManualCommand(new ByteArrayInputStream(relHighJson.getBytes(StandardCharsets.UTF_8))).getStatus());
                assertFalse(commandBus.hasActiveManualOverride(mac));
                assertEquals(85.0f, store.getHostByMac(mac).getTrustScore(), 0.01f);
                assertEquals(SecurityState.TRUSTED, store.getHostByMac(mac).getCurrentState());
                assertEquals(PolicyCatalog.DEFAULT_MONITORED_ID, store.getHostByMac(mac).getAssignedPolicyId());
            } finally {
                policyEngine.deactivate();
                commandBus.deactivate();
                auditService.deactivate();
            }
        }
    }

    // ------------------------------------------------------------------
    // P3: Distributed Benign Trust Recovery -> TRUST_SCORE_UPDATED -> PolicyEngine
    // ------------------------------------------------------------------
    @Test
    public void testDistributedBenignRecoveryEmitsTrustUpdatedAndTriggersPolicyEvaluation() throws Exception {
        SecurityStoreImpl store = new SecurityStoreImpl();
        store.setHostMapV2(new InMemoryConsistentMap<>());
        store.setHostMapV3(new InMemoryConsistentMap<>());
        store.setPolicyMap(new InMemoryConsistentMap<>());
        store.setAssetMap(new InMemoryConsistentMap<>());

        EventBusSecurityService securityService = new EventBusSecurityService();
        InMemoryAuditService auditService = new InMemoryAuditService();
        DistributedRepoStub repo = new DistributedRepoStub();
        AttackSeverityPolicyImpl severityPolicy = new AttackSeverityPolicyImpl();
        PredictionEvaluationPolicyImpl evaluationPolicy = new PredictionEvaluationPolicyImpl();
        setField(evaluationPolicy, "severityPolicy", severityPolicy);

        // Host initialized 3 minutes ago (at default 50.0f trust -> POLICY_RATE_LIMIT_512KBPS)
        String mac = "AA:BB:CC:33:00:02";
        HostSecurityRecord initialHost = new HostSecurityRecord(mac, "10.10.10.91", System.currentTimeMillis() - 180_000L);
        setField(initialHost, "lastTrustUpdate", System.currentTimeMillis() - 180_000L);
        store.putHost(HostKey.of(mac), initialHost);

        TrustManagerImpl trustManager = new TrustManagerImpl();
        trustManager.storageService = store;
        trustManager.auditService = auditService;
        trustManager.securityService = securityService;
        trustManager.evaluationPolicy = evaluationPolicy;
        trustManager.recoveryPolicy = new TrustRecoveryPolicyImpl();
        trustManager.predictionHistoryRepo = repo;
        trustManager.protectedAssetsRegistry = new EmptyProtectedRegistry();
        trustManager.attackSeverityPolicy = severityPolicy;

        PolicyEngineImpl policyEngine = new PolicyEngineImpl();
        policyEngine.securityStoreService = store;
        policyEngine.securityService = securityService;
        policyEngine.protectedAssetsRegistry = trustManager.protectedAssetsRegistry;
        policyEngine.trustManagerService = trustManager;
        policyEngine.predictionHistoryRepo = repo;
        policyEngine.activate();

        // Real TrustRecoveryPolicyImpl awards +6.0 after 180s without attacks (50 -> 56)
        PredictionRequestDto benignDto = new PredictionRequestDto();
        benignDto.setPredictionId("pred-dist-rec-1");
        benignDto.setFlowId("10.10.10.91:1234-10.10.10.1:80-6");
        benignDto.setMac(mac);
        benignDto.setCollectorId("col-rec");
        benignDto.setSequenceNumber(1L);
        benignDto.setPredictionSchema("v3");
        benignDto.setPrediction("Benign");
        benignDto.setPredictedClass(0);
        benignDto.setConfidence(0.05);
        benignDto.setAnomalyScore(0.1);
        benignDto.setTimestamp(System.currentTimeMillis());
        benignDto.setFinal(true);

        PredictionRecord recWrapper = new PredictionRecord(benignDto);
        HostSecurityRecord updated = trustManager.evaluatePredictionAndUpdateTrust(recWrapper);
        assertNotNull(updated);
        assertEquals(56.0f, updated.getTrustScore(), 0.01f);
        assertTrue(
                securityService.events.stream().anyMatch(e -> e.type() == SecurityEvent.Type.TRUST_SCORE_UPDATED),
                "Distributed recovery MUST publish TRUST_SCORE_UPDATED"
        );
        assertTrue(
                policyEngine.getEvaluationCount() >= 1,
                "PolicyEngineImpl must be triggered by distributed TRUST_SCORE_UPDATED"
        );

        // Now drive trust across >= 82.0 sustained hysteresis (3 consecutive samples > 82.0)
        // via controlled recovery step (56 -> 66 -> 76 -> 86 -> 92 -> 98) and verify PolicyEngine
        // upgrades policy to POLICY_DEFAULT_MONITORED (TRUSTED).
        trustManager.recoveryPolicy = new TrustRecoveryPolicy() {
            @Override
            public double calculateRecovery(HostSecurityRecord record) {
                double step = record.getTrustScore() < 80.0f ? 10.0 : 6.0;
                return Math.min(step, Math.max(0.0, 100.0 - record.getTrustScore()));
            }
        };
        for (int i = 2; i <= 6; i++) {
            PredictionRequestDto stepDto = new PredictionRequestDto();
            stepDto.setPredictionId("pred-dist-rec-" + i);
            stepDto.setFlowId("10.10.10.91:1234-10.10.10.1:80-6");
            stepDto.setMac(mac);
            stepDto.setCollectorId("col-rec");
            stepDto.setSequenceNumber((long) i);
            stepDto.setPredictionSchema("v3");
            stepDto.setPrediction("Benign");
            stepDto.setPredictedClass(0);
            stepDto.setConfidence(0.05);
            stepDto.setAnomalyScore(0.1);
            stepDto.setTimestamp(System.currentTimeMillis());
            stepDto.setFinal(true);
            trustManager.evaluatePredictionAndUpdateTrust(new PredictionRecord(stepDto));
        }

        HostSecurityRecord finalHost = store.getHostByMac(mac);
        assertEquals(98.0f, finalHost.getTrustScore(), 0.01f);
        assertEquals(SecurityState.TRUSTED, finalHost.getCurrentState(),
                "PolicyEngineImpl must upgrade recovered host from RATE_LIMITED to TRUSTED");
        assertEquals(PolicyCatalog.DEFAULT_MONITORED_ID, finalHost.getAssignedPolicyId());
    }

    // ------------------------------------------------------------------
    // P4: Non-finite Confidence / AnomalyScore & Low-Confidence Gating
    // ------------------------------------------------------------------
    @Test
    public void testPredictionValidatorRejectsNonFiniteInputsAndPolicyGatesLowConfidenceAttack() throws Exception {
        SecurityStoreImpl store = new SecurityStoreImpl();
        store.setHostMapV2(new InMemoryConsistentMap<>());
        store.setHostMapV3(new InMemoryConsistentMap<>());
        store.setPolicyMap(new InMemoryConsistentMap<>());
        store.setAssetMap(new InMemoryConsistentMap<>());

        String mac = "AA:BB:CC:33:00:03";
        store.putHost(HostKey.of(mac), new HostSecurityRecord(mac, "10.10.10.92", System.currentTimeMillis()));

        EventBusSecurityService securityService = new EventBusSecurityService();
        InMemoryAuditService auditService = new InMemoryAuditService();
        AttackSeverityPolicyImpl severityPolicy = new AttackSeverityPolicyImpl();
        PredictionEvaluationPolicyImpl evaluationPolicy = new PredictionEvaluationPolicyImpl();
        setField(evaluationPolicy, "severityPolicy", severityPolicy);

        TrustManagerImpl trustManager = new TrustManagerImpl();
        trustManager.storageService = store;
        trustManager.auditService = auditService;
        trustManager.securityService = securityService;
        trustManager.evaluationPolicy = evaluationPolicy;
        trustManager.recoveryPolicy = new TrustRecoveryPolicyImpl();
        trustManager.predictionHistoryRepo = new DistributedRepoStub();
        trustManager.protectedAssetsRegistry = new EmptyProtectedRegistry();
        trustManager.attackSeverityPolicy = severityPolicy;

        PredictionValidatorImpl validator = new PredictionValidatorImpl();
        setField(validator, "repository", trustManager.predictionHistoryRepo);
        setField(validator, "trustManager", trustManager);

        // 1. PredictionValidatorImpl rejects NaN/Inf confidence and anomalyScore (both final and rolling)
        double[][] invalidPairs = {
                {Double.NaN, 0.0},
                {Double.POSITIVE_INFINITY, 0.0},
                {0.9, Double.NaN},
                {0.9, Double.NEGATIVE_INFINITY},
                {1.5, 0.0},
                {-0.1, 0.0}
        };
        int idx = 0;
        for (double[] pair : invalidPairs) {
            for (boolean isFinal : new boolean[]{true, false}) {
                PredictionRequestDto bad = new PredictionRequestDto();
                bad.setPredictionId("pred-invalid-" + (++idx));
                bad.setFlowId("f-invalid-" + idx);
                bad.setMac(mac);
                bad.setCollectorId("col-val");
                bad.setSequenceNumber((long) idx);
                bad.setPredictionSchema("v3");
                bad.setPrediction("DDoS");
                bad.setPredictedClass(3);
                bad.setConfidence(pair[0]);
                bad.setAnomalyScore(pair[1]);
                bad.setTimestamp(System.currentTimeMillis());
                bad.setFinal(isFinal);

                PredictionRecord rec = new PredictionRecord(bad);
                assertFalse(validator.validate(rec), "Expected validation failure for conf=" + pair[0] + ", anom=" + pair[1] + ", final=" + isFinal);
                assertEquals(PredictionStatus.REJECTED, rec.getStatus());
            }
        }

        // 2. PredictionEvaluationPolicyImpl returns 0.0 on NaN / low-confidence (<0.70) attacks while preserving >=0.70
        PredictionRequestDto lowConfAttack = new PredictionRequestDto();
        lowConfAttack.setPredictionId("pred-low-conf-1");
        lowConfAttack.setFlowId("f-low-conf");
        lowConfAttack.setMac(mac);
        lowConfAttack.setCollectorId("col-val");
        lowConfAttack.setSequenceNumber(100L);
        lowConfAttack.setPredictionSchema("v3");
        lowConfAttack.setPrediction("DDoS");
        lowConfAttack.setPredictedClass(3);
        lowConfAttack.setConfidence(0.45);
        lowConfAttack.setAnomalyScore(-0.5);
        lowConfAttack.setTimestamp(System.currentTimeMillis());
        lowConfAttack.setFinal(true);

        assertEquals(0.0, evaluationPolicy.evaluateTrustDelta(lowConfAttack), 1e-9);
        assertEquals(0.0f, store.getHostByMac(mac).getTrustScore() - 50.0f, 1e-5f);

        PredictionRecord lowRec = new PredictionRecord(lowConfAttack);
        HostSecurityRecord afterLow = trustManager.evaluatePredictionAndUpdateTrust(lowRec);
        assertNotNull(afterLow);
        assertEquals(50.0f, afterLow.getTrustScore(), 0.001f, "Low-confidence attack (<0.70) must NOT deduct trust");
        assertTrue(afterLow.getHistoricalAttacks().isEmpty(), "Gated low-confidence attack must not add AttackRecord");
        assertTrue(securityService.events.stream().noneMatch(e -> e.type() == SecurityEvent.Type.VIOLATION_DETECTED),
                "Gated low-confidence attack must not emit VIOLATION_DETECTED");

        // High-confidence attack (0.74) still applies expected penalty
        PredictionRequestDto borderAttack = new PredictionRequestDto();
        borderAttack.setPredictionId("pred-high-conf-1");
        borderAttack.setFlowId("f-high-conf");
        borderAttack.setMac(mac);
        borderAttack.setCollectorId("col-val");
        borderAttack.setSequenceNumber(101L);
        borderAttack.setPredictionSchema("v3");
        borderAttack.setPrediction("PortScan");
        borderAttack.setPredictedClass(1);
        borderAttack.setConfidence(0.74);
        borderAttack.setAnomalyScore(0.0);
        borderAttack.setTimestamp(System.currentTimeMillis());
        borderAttack.setFinal(true);

        assertTrue(evaluationPolicy.evaluateTrustDelta(borderAttack) < 0.0);
        HostSecurityRecord afterBorder = trustManager.evaluatePredictionAndUpdateTrust(new PredictionRecord(borderAttack));
        assertTrue(afterBorder.getTrustScore() < 50.0f);
    }

    // ------------------------------------------------------------------
    // P5: Protected Gateway Registry & Cross-VLAN Resolution
    // ------------------------------------------------------------------
    @Test
    public void testProtectedGatewayRegistryAndCrossVlanResolution() {
        SecurityStoreImpl store = new SecurityStoreImpl();
        store.setHostMapV2(new InMemoryConsistentMap<>());
        store.setHostMapV3(new InMemoryConsistentMap<>());
        store.setPolicyMap(new InMemoryConsistentMap<>());
        store.setAssetMap(new InMemoryConsistentMap<>());

        ProtectedAssetsRegistryImpl registry = new ProtectedAssetsRegistryImpl();
        registry.securityStoreService = store;
        registry.clusterService = (ClusterService) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[]{ClusterService.class},
                (proxy, method, args) -> "getNodes".equals(method.getName()) ? Collections.singleton(null) : null
        );
        registry.activate();

        assertEquals(RegistryState.READY, registry.getRegistryState());
        ProtectedAsset gw = registry.getAsset("GATEWAY-01");
        assertNotNull(gw);
        assertEquals("6E:8C:20:2A:6F:11", gw.getMacAddress());
        assertEquals("10.10.10.1", gw.getIpAddress());
        assertTrue(registry.isProtected("6e:8c:20:2a:6f:11", "None"));
        assertTrue(registry.isProtected("6E:8C:20:2A:6F:11", "VLAN-1"));
        assertTrue(registry.isProtectedIp("10.10.10.1"));

        ProtectedAssetResponseDto gwDto = DtoMapper.toDto(gw);
        assertNotNull(gwDto);
        assertEquals("10.10.10.1", gwDto.getIpAddress());
        assertEquals("6E:8C:20:2A:6F:11", gwDto.getMacAddress());
    }

    // ------------------------------------------------------------------
    // P6: Gateway Permanent Immunity Across Store, Trust, Policy, Bus & Dataplane
    // ------------------------------------------------------------------
    @Test
    public void testGatewayPermanentImmunityAcrossStoreTrustPolicyCommandBusAndDataplane() throws Exception {
        SecurityStoreImpl store = new SecurityStoreImpl();
        store.setHostMapV2(new InMemoryConsistentMap<>());
        store.setHostMapV3(new InMemoryConsistentMap<>());
        store.setPolicyMap(new InMemoryConsistentMap<>());
        store.setAssetMap(new InMemoryConsistentMap<>());

        ProtectedAssetsRegistryImpl registry = new ProtectedAssetsRegistryImpl();
        registry.securityStoreService = store;
        registry.clusterService = (ClusterService) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[]{ClusterService.class},
                (proxy, method, args) -> "getNodes".equals(method.getName()) ? Collections.singleton(null) : null
        );
        registry.activate();
        store.protectedAssetsRegistry = registry;

        // 1. Store bootstrap + HOST_ADDED("Unknown") -> HOST_UPDATED("10.10.10.1") race normalization
        String gwMac = "6E:8C:20:2A:6F:11";
        HostSecurityRecord gwInit = store.registerOrUpdateLocation(
                HostLocationContext.of(HostKey.of(gwMac, "None"), "10.10.10.1", "of:0000000000000001", "1"));
        assertNotNull(gwInit);
        assertEquals(100.0f, gwInit.getTrustScore(), 0.01f);
        assertEquals(SecurityState.TRUSTED, gwInit.getCurrentState());
        assertEquals(PolicyCatalog.INFRA_TRUSTED_ID, gwInit.getAssignedPolicyId());

        String raceMac = "AA:BB:CC:99:00:01";
        HostSecurityRecord raceAdded = store.registerOrUpdateLocation(
                HostLocationContext.of(HostKey.of(raceMac, "None"), "Unknown", "of:0000000000000001", "1"));
        assertEquals(50.0f, raceAdded.getTrustScore(), 0.01f);
        HostSecurityRecord raceHealed = store.registerOrUpdateLocation(
                HostLocationContext.of(HostKey.of(raceMac, "None"), "10.10.10.1", "of:0000000000000001", "1"));
        assertEquals(100.0f, raceHealed.getTrustScore(), 0.01f);
        assertEquals(SecurityState.TRUSTED, raceHealed.getCurrentState());
        assertEquals(PolicyCatalog.INFRA_TRUSTED_ID, raceHealed.getAssignedPolicyId());

        // 2. TrustManager refuses attack decay and pins gateway at 100.0
        EventBusSecurityService securityService = new EventBusSecurityService();
        InMemoryAuditService auditService = new InMemoryAuditService();
        DistributedRepoStub repo = new DistributedRepoStub();
        AttackSeverityPolicyImpl severityPolicy = new AttackSeverityPolicyImpl();
        PredictionEvaluationPolicyImpl evaluationPolicy = new PredictionEvaluationPolicyImpl();
        setField(evaluationPolicy, "severityPolicy", severityPolicy);

        TrustManagerImpl trustManager = new TrustManagerImpl();
        trustManager.storageService = store;
        trustManager.auditService = auditService;
        trustManager.securityService = securityService;
        trustManager.evaluationPolicy = evaluationPolicy;
        trustManager.recoveryPolicy = new TrustRecoveryPolicyImpl();
        trustManager.predictionHistoryRepo = repo;
        trustManager.protectedAssetsRegistry = registry;
        trustManager.attackSeverityPolicy = severityPolicy;

        PredictionRequestDto gwAttack = new PredictionRequestDto();
        gwAttack.setPredictionId("pred-gw-atk-1");
        gwAttack.setFlowId("10.10.10.1:443-10.10.10.50:5555-6");
        gwAttack.setMac(gwMac);
        gwAttack.setCollectorId("col-gw");
        gwAttack.setSequenceNumber(1L);
        gwAttack.setPredictionSchema("v3");
        gwAttack.setPrediction("DDoS");
        gwAttack.setPredictedClass(1);
        gwAttack.setConfidence(0.99);
        gwAttack.setAnomalyScore(0.95);
        gwAttack.setTimestamp(System.currentTimeMillis());
        gwAttack.setFinal(true);

        PredictionRecord gwPredRecord = new PredictionRecord(gwAttack);
        HostSecurityRecord gwAfterAtk = trustManager.evaluatePredictionAndUpdateTrust(gwPredRecord);
        assertNotNull(gwAfterAtk);
        assertEquals(100.0f, gwAfterAtk.getTrustScore(), 0.01f);
        assertEquals(PredictionStatus.REJECTED, gwPredRecord.getStatus());

        // 3. PolicyEngine & SecurityStore refuse restrictive policies on gateway
        EnforcementCommandBusImpl commandBus = new EnforcementCommandBusImpl();
        commandBus.setAuditService(auditService);
        commandBus.setSecurityStore(store);
        commandBus.protectedAssetsRegistry = registry;
        commandBus.setEnforcementService(new NoOpEnforcementService());
        commandBus.activate();

        PolicyEngineImpl policyEngine = new PolicyEngineImpl();
        policyEngine.securityStoreService = store;
        policyEngine.securityService = securityService;
        policyEngine.commandBus = commandBus;
        policyEngine.protectedAssetsRegistry = registry;
        policyEngine.activate();

        try {
            assertFalse(store.applyPolicy(new PolicyDecision(
                    gwMac, "None", PolicyCatalog.BLOCKED_ID, SecurityState.BLOCKED,
                    ActionProfile.HARD_BLOCK, null, "Malicious test block", true, System.currentTimeMillis()
            )));
            HostSecurityRecord lowCopy = store.getHostByMac(gwMac).withUpdatedScores(10.0f, 10.0f, 90.0f);
            assertFalse(policyEngine.evaluateAndApply(lowCopy));
            assertEquals(100.0f, store.getHostByMac(gwMac).getTrustScore(), 0.01f);
            assertEquals(PolicyCatalog.INFRA_TRUSTED_ID, store.getHostByMac(gwMac).getAssignedPolicyId());

            // 4. CommandBus & EnforcementCommandResource return HTTP 403 ERR_PROTECTED_ASSET for manual actions
            EnforcementCommandResource resource = createAuthenticatedCommandResource(commandBus, "admin", OperatorRole.SECURITY_ADMIN);
            String[][] manualCases = {
                    {"CMD-GW-BLK", "HARD_BLOCK", "NONE", PolicyCatalog.BLOCKED_ID, "true"},
                    {"CMD-GW-ISO", "QUARANTINE", "NONE", PolicyCatalog.QUARANTINE_ID, "true"},
                    {"CMD-GW-RL", "RATE_LIMIT_LOW", "LOW", PolicyCatalog.RATE_LIMIT_512KBPS_ID, "false"},
                    {"CMD-GW-REL", "ALLOW_NORMAL", "NONE", PolicyCatalog.DEFAULT_MONITORED_ID, "false"}
            };
            for (String[] mc : manualCases) {
                String json = "{"
                        + "\"commandId\":\"" + mc[0] + "\",\"idempotencyKey\":\"IDEMP-" + mc[0] + "\","
                        + "\"operator\":\"admin\",\"ticket\":\"T-GW\",\"operatorRole\":\"SECURITY_ADMIN\","
                        + "\"reason\":\"Attempt gateway mutation\",\"actionProfile\":\"" + mc[1] + "\",\"meterProfile\":\"" + mc[2] + "\","
                        + "\"hostMac\":\"" + gwMac + "\",\"policyId\":\"" + mc[3] + "\",\"manualOverride\":" + mc[4]
                        + "}";
                Response resp = resource.submitManualCommand(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)));
                assertEquals(403, resp.getStatus(), "Gateway action " + mc[1] + " must be rejected with HTTP 403");
                assertTrue(String.valueOf(resp.getEntity()).contains("ERR_PROTECTED_ASSET"));
            }

            // 5. FlowManager & MeterManager dataplane fail-closed guards
            FlowManagerImpl flowManager = new FlowManagerImpl();
            flowManager.setProtectedAssetsRegistry(registry);
            MeterManagerImpl meterManager = new MeterManagerImpl();
            meterManager.setProtectedAssetsRegistry(registry);

            HostSecurityRecord gwRecord = store.getHostByMac(gwMac);
            assertThrows(SecurityException.class, () -> flowManager.installBlockFlows(gwRecord, ActionProfile.HARD_BLOCK, "tx-gw-1"));
            assertThrows(SecurityException.class, () -> flowManager.installQuarantineFlows(gwRecord, "tx-gw-2"));
            assertThrows(SecurityException.class, () -> flowManager.installRateLimitFlows(gwRecord, ActionProfile.RATE_LIMIT_LOW, Collections.emptyList(), "tx-gw-3"));
            assertThrows(SecurityException.class, () -> meterManager.createMeters(gwRecord, MeterProfile.LOW, 512, "tx-gw-4"));
        } finally {
            policyEngine.deactivate();
            commandBus.deactivate();
        }
    }

    // ------------------------------------------------------------------
    // P7: Manual Policy Trust Synchronization & Verification Rollback
    // ------------------------------------------------------------------
    @Test
    public void testManualPolicyTrustSynchronizationAndVerificationRollback() throws Exception {
        SecurityStoreImpl store = new SecurityStoreImpl();
        store.setHostMapV2(new InMemoryConsistentMap<>());
        store.setHostMapV3(new InMemoryConsistentMap<>());
        store.setPolicyMap(new InMemoryConsistentMap<>());
        store.setAssetMap(new InMemoryConsistentMap<>());

        String mac = "AA:BB:CC:77:00:01";
        store.registerOrUpdateLocation(
                HostLocationContext.of(HostKey.of(mac, "None"), "10.10.10.77", "of:0000000000000001", "2"));

        AtomicBoolean verifyShouldPass = new AtomicBoolean(true);
        java.util.concurrent.atomic.AtomicInteger completedCount = new java.util.concurrent.atomic.AtomicInteger(0);

        EventBusSecurityService securityService = new EventBusSecurityService();
        securityService.addListener(ev -> {
            if (ev != null && (ev.type() == SecurityEvent.Type.ENFORCEMENT_APPLIED
                    || ev.type() == SecurityEvent.Type.ENFORCEMENT_FAILED)) {
                completedCount.incrementAndGet();
            }
        });
        InMemoryAuditService auditService = new InMemoryAuditService();

        FlowManagerService flowStub = new FlowManagerService() {
            @Override public Set<String> installBlockFlows(HostSecurityRecord host, ActionProfile profile, String tx) { return Collections.singleton("flow-b-" + tx); }
            @Override public Set<String> installRateLimitFlows(HostSecurityRecord host, java.util.List<String> meterIds, String tx) { return Collections.singleton("flow-rl-" + tx); }
            @Override public Set<String> installMonitorFlows(HostSecurityRecord host, String tx) { return Collections.singleton("flow-m-" + tx); }
            @Override public Set<String> installQuarantineFlows(HostSecurityRecord host, String tx) { return Collections.singleton("flow-q-" + tx); }
            @Override public int removeAllFlows(String m, String d) { return 1; }
            @Override public boolean removeFlowById(String flowId) { return true; }
            @Override public boolean verifyFlowsExist(Set<String> flowIds) { return true; }
        };
        MeterManagerService meterStub = new MeterManagerService() {
            @Override public java.util.List<String> createMeters(HostSecurityRecord host, MeterProfile profile, Integer customRateKbps, String tx) { return Collections.singletonList("1"); }
            @Override public int removeAllMeters(String m) { return 1; }
            @Override public boolean removeMeterById(String meterId, String deviceId) { return true; }
            @Override public boolean verifyMetersExist(Set<String> meterIds, String deviceId) { return true; }
        };
        VerificationService verificationStub = new VerificationService() {
            @Override public boolean verifyFlows(HostSecurityRecord host, Set<String> expectedFlowIds, ActionProfile profile) { return verifyShouldPass.get(); }
            @Override public boolean verifyMeters(HostSecurityRecord host, Set<String> expectedMeterIds, MeterProfile profile) { return verifyShouldPass.get(); }
            @Override public boolean verifyNoFlowsExist(String m, String d) { return verifyShouldPass.get(); }
            @Override public boolean verifyNoMetersExist(String m, Set<String> meterIds, String d) { return verifyShouldPass.get(); }
            @Override public boolean isDeviceReachable(String deviceId) { return true; }
        };

        EnforcementServiceImpl enforcementService = new EnforcementServiceImpl();
        enforcementService.flowManager = flowStub;
        enforcementService.meterManager = meterStub;
        enforcementService.verificationService = verificationStub;
        enforcementService.securityStoreService = store;
        enforcementService.protectedAssetsRegistry = new EmptyProtectedRegistry();
        enforcementService.bindSecurityService(securityService);
        enforcementService.activate();

        EnforcementCommandBusImpl commandBus = new EnforcementCommandBusImpl();
        commandBus.setAuditService(auditService);
        commandBus.setSecurityStore(store);
        commandBus.setEnforcementService(enforcementService);
        commandBus.protectedAssetsRegistry = new EmptyProtectedRegistry();
        commandBus.activate();

        EnforcementCommandResource resource = createAuthenticatedCommandResource(commandBus, "admin", OperatorRole.SECURITY_ADMIN);

        try {
            // Explicit manual enforcement-trust contract: ALLOW/VERIFY sets 80.0, preset RATE_LIMIT sets 75/65/55,
            // deriving policy from the synchronized trust score with manualOverrideActive=false.
            Object[][] syncCases = {
                    {"CMD-SYNC-VERIFY", "ALLOW_NORMAL", "NONE", PolicyCatalog.DEFAULT_MONITORED_ID, 80.0f, null, SecurityState.TRUSTED, 80.0f},
                    {"CMD-SYNC-5M", "RATE_LIMIT_HIGH", "HIGH", PolicyCatalog.RATE_LIMIT_5MBPS_ID, 75.0f, 5000, SecurityState.RATE_LIMITED, 75.0f},
                    {"CMD-SYNC-1M", "RATE_LIMIT_MEDIUM", "MEDIUM", PolicyCatalog.RATE_LIMIT_1MBPS_ID, 65.0f, 1000, SecurityState.RATE_LIMITED, 65.0f},
                    {"CMD-SYNC-512K", "RATE_LIMIT_LOW", "LOW", PolicyCatalog.RATE_LIMIT_512KBPS_ID, 55.0f, 512, SecurityState.RATE_LIMITED, 55.0f}
            };
            int expectedDone = 0;
            for (Object[] sc : syncCases) {
                String json = "{"
                        + "\"commandId\":\"" + sc[0] + "\",\"idempotencyKey\":\"IDEMP-" + sc[0] + "\","
                        + "\"operator\":\"admin\",\"ticket\":\"T-SYNC\",\"operatorRole\":\"SECURITY_ADMIN\","
                        + "\"reason\":\"Manual sync test\",\"actionProfile\":\"" + sc[1] + "\",\"meterProfile\":\"" + sc[2] + "\","
                        + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + sc[3] + "\",\"manualOverride\":false,"
                        + "\"trustScore\":" + sc[7]
                        + (sc[5] != null ? ",\"rateKbps\":" + sc[5] : "")
                        + "}";
                Response resp = resource.submitManualCommand(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)));
                assertEquals(202, resp.getStatus());
                expectedDone++;
                long deadline = System.currentTimeMillis() + 5000L;
                while (completedCount.get() < expectedDone && System.currentTimeMillis() < deadline) {
                    Thread.sleep(20);
                }
                assertTrue(completedCount.get() >= expectedDone, "Enforcement did not complete in time for " + sc[0]);
                HostSecurityRecord updated = store.getHostByMac(mac);
                assertEquals((Float) sc[4], updated.getTrustScore(), 0.01f);
                assertEquals((SecurityState) sc[6], updated.getCurrentState());
                assertEquals((String) sc[3], updated.getAssignedPolicyId());
                assertFalse(commandBus.hasActiveManualOverride(mac), "VERIFY and THROTTLE presets must leave manualOverrideActive=false");
            }

            // Invalid/custom rate limit (777 kbps) must be rejected with HTTP 400
            String badRateJson = "{"
                    + "\"commandId\":\"CMD-BAD-RATE\",\"idempotencyKey\":\"IDEMP-BAD-RATE\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-BAD\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Bad rate\",\"actionProfile\":\"RATE_LIMIT_MEDIUM\",\"meterProfile\":\"MEDIUM\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + PolicyCatalog.RATE_LIMIT_1MBPS_ID + "\",\"manualOverride\":false,"
                    + "\"rateKbps\":777,\"trustScore\":65.0"
                    + "}";
            Response badResp = resource.submitManualCommand(new ByteArrayInputStream(badRateJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(400, badResp.getStatus());
            assertTrue(String.valueOf(badResp.getEntity()).contains("ERR_INVALID_RATE"));
            assertEquals(55.0f, store.getHostByMac(mac).getTrustScore(), 0.01f);

            // Verification failure must rollback hardware and leave trust/state unchanged at 55.0 / RATE_LIMITED
            verifyShouldPass.set(false);
            String failVerifyJson = "{"
                    + "\"commandId\":\"CMD-FAIL-VERIFY\",\"idempotencyKey\":\"IDEMP-FAIL-VERIFY\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-FAILV\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Failed verify rollback test\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + PolicyCatalog.DEFAULT_MONITORED_ID + "\",\"manualOverride\":false,"
                    + "\"trustScore\":80.0"
                    + "}";
            Response failVResp = resource.submitManualCommand(new ByteArrayInputStream(failVerifyJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, failVResp.getStatus());
            expectedDone++;
            long deadline = System.currentTimeMillis() + 5000L;
            while (completedCount.get() < expectedDone && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(completedCount.get() >= expectedDone);
            HostSecurityRecord afterFail = store.getHostByMac(mac);
            assertEquals(55.0f, afterFail.getTrustScore(), 0.01f, "Trust score must NOT commit when verification fails");
            assertEquals(SecurityState.RATE_LIMITED, afterFail.getCurrentState());
            assertEquals(PolicyCatalog.RATE_LIMIT_512KBPS_ID, afterFail.getAssignedPolicyId());

            // Manual ISOLATE (40.0) and BLOCK (20.0) must sync trust while keeping persistent override lock=true
            // 1. Verification failure on ISOLATE must NOT change trust (55.0) or lock override
            String failIsoJson = "{"
                    + "\"commandId\":\"CMD-FAIL-ISO\",\"idempotencyKey\":\"IDEMP-FAIL-ISO\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-FAILI\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Failed isolate rollback test\",\"actionProfile\":\"QUARANTINE\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_ISOLATED\",\"manualOverride\":true,"
                    + "\"trustScore\":40.0"
                    + "}";
            assertEquals(202, resource.submitManualCommand(new ByteArrayInputStream(failIsoJson.getBytes(StandardCharsets.UTF_8))).getStatus());
            expectedDone++;
            deadline = System.currentTimeMillis() + 5000L;
            while (completedCount.get() < expectedDone && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(completedCount.get() >= expectedDone);
            HostSecurityRecord afterFailIso = store.getHostByMac(mac);
            assertEquals(55.0f, afterFailIso.getTrustScore(), 0.01f, "ISOLATE trust must NOT commit when verification fails");
            assertFalse(commandBus.hasActiveManualOverride(mac));

            // 2. Verified manual ISOLATE sets 40.0, ISOLATED, POLICY_MANUAL_ISOLATED, override=true
            verifyShouldPass.set(true);
            String isoJson = "{"
                    + "\"commandId\":\"CMD-SYNC-ISO\",\"idempotencyKey\":\"IDEMP-SYNC-ISO\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-ISO\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Manual isolate sync\",\"actionProfile\":\"QUARANTINE\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_ISOLATED\",\"manualOverride\":true,"
                    + "\"trustScore\":40.0"
                    + "}";
            Response isoResp = resource.submitManualCommand(new ByteArrayInputStream(isoJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, isoResp.getStatus());
            assertTrue(String.valueOf(isoResp.getEntity()).contains("\"resolvedTrustScore\":40.0"),
                    "Response must expose resolvedTrustScore=40.0: " + isoResp.getEntity());
            expectedDone++;
            deadline = System.currentTimeMillis() + 5000L;
            while (completedCount.get() < expectedDone && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(completedCount.get() >= expectedDone);
            HostSecurityRecord afterIso = store.getHostByMac(mac);
            assertEquals(40.0f, afterIso.getTrustScore(), 0.01f);
            assertEquals(SecurityState.ISOLATED, afterIso.getCurrentState());
            assertEquals("POLICY_MANUAL_ISOLATED", afterIso.getAssignedPolicyId());
            assertTrue(commandBus.hasActiveManualOverride(mac));
            assertTrue(afterIso.hasDurableManualOverride());

            // 3. Autonomous benign update must be rejected while ISOLATE lock is active
            String autoWhileLockedJson = "{"
                    + "\"commandId\":\"CMD-AUTO-LOCKED\",\"idempotencyKey\":\"IDEMP-AUTO-LOCKED\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-AUTOLOCK\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Autonomous benign update\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY-ALLOW-BENIGN\",\"manualOverride\":false,"
                    + "\"trustScore\":95.0"
                    + "}";
            assertEquals(400, resource.submitManualCommand(new ByteArrayInputStream(autoWhileLockedJson.getBytes(StandardCharsets.UTF_8))).getStatus());
            assertEquals(40.0f, store.getHostByMac(mac).getTrustScore(), 0.01f);
            assertEquals(SecurityState.ISOLATED, store.getHostByMac(mac).getCurrentState());
            assertTrue(commandBus.hasActiveManualOverride(mac));

            // 4. Verified manual BLOCK sets 20.0, BLOCKED, POLICY_MANUAL_BLOCKED, override=true
            String blkJson = "{"
                    + "\"commandId\":\"CMD-SYNC-BLK\",\"idempotencyKey\":\"IDEMP-SYNC-BLK\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-BLK\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Manual block sync\",\"actionProfile\":\"HARD_BLOCK\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_BLOCKED\",\"manualOverride\":true,"
                    + "\"trustScore\":20.0"
                    + "}";
            Response blkResp = resource.submitManualCommand(new ByteArrayInputStream(blkJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, blkResp.getStatus());
            assertTrue(String.valueOf(blkResp.getEntity()).contains("\"resolvedTrustScore\":20.0"),
                    "Response must expose resolvedTrustScore=20.0: " + blkResp.getEntity());
            expectedDone++;
            deadline = System.currentTimeMillis() + 5000L;
            while (completedCount.get() < expectedDone && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(completedCount.get() >= expectedDone);
            HostSecurityRecord afterBlk = store.getHostByMac(mac);
            assertEquals(20.0f, afterBlk.getTrustScore(), 0.01f);
            assertEquals(SecurityState.BLOCKED, afterBlk.getCurrentState());
            assertEquals("POLICY_MANUAL_BLOCKED", afterBlk.getAssignedPolicyId());
            assertTrue(commandBus.hasActiveManualOverride(mac));
            assertTrue(afterBlk.hasDurableManualOverride());

            // 5. Same-policy BLOCK with stale trust (80.0 -> 20.0) must bypass duplicate check and sync to 20.0
            store.putHost(HostKey.of(mac), afterBlk.withUpdatedScores(80.0f, 80.0f, 20.0f));
            String blkResyncJson = "{"
                    + "\"commandId\":\"CMD-RESYNC-BLK\",\"idempotencyKey\":\"IDEMP-RESYNC-BLK\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-RBLK\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Resync stale block trust\",\"actionProfile\":\"HARD_BLOCK\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_BLOCKED\",\"manualOverride\":true,"
                    + "\"trustScore\":20.0"
                    + "}";
            Response blkResyncResp = resource.submitManualCommand(new ByteArrayInputStream(blkResyncJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, blkResyncResp.getStatus());
            assertFalse(String.valueOf(blkResyncResp.getEntity()).contains("DUPLICATE"),
                    "Stale trust resync must not be suppressed as DUPLICATE: " + blkResyncResp.getEntity());
            expectedDone++;
            deadline = System.currentTimeMillis() + 5000L;
            while (completedCount.get() < expectedDone && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(completedCount.get() >= expectedDone);
            HostSecurityRecord afterResync = store.getHostByMac(mac);
            assertEquals(20.0f, afterResync.getTrustScore(), 0.01f);
            assertEquals(SecurityState.BLOCKED, afterResync.getCurrentState());
            assertTrue(commandBus.hasActiveManualOverride(mac));

            // 6. RESTORE after manual BLOCK preserves 20.0 -> BLOCKED with manualOverrideActive=false
            String restoreBlkJson = "{"
                    + "\"commandId\":\"CMD-RESTORE-BLK\",\"idempotencyKey\":\"IDEMP-RESTORE-BLK\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-RELB\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Restore after block\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_RELEASE-BLK\",\"manualOverride\":false"
                    + "}";
            assertEquals(202, resource.submitManualCommand(new ByteArrayInputStream(restoreBlkJson.getBytes(StandardCharsets.UTF_8))).getStatus());
            expectedDone++;
            deadline = System.currentTimeMillis() + 5000L;
            while (completedCount.get() < expectedDone && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            assertTrue(completedCount.get() >= expectedDone);
            HostSecurityRecord afterRestore = store.getHostByMac(mac);
            assertEquals(20.0f, afterRestore.getTrustScore(), 0.01f);
            assertEquals(SecurityState.BLOCKED, afterRestore.getCurrentState());
            assertEquals(PolicyCatalog.BLOCKED_ID, afterRestore.getAssignedPolicyId());
            assertFalse(commandBus.hasActiveManualOverride(mac));

            // 7. R21: While manual ISOLATE (40.0) or BLOCK (20.0) is active, TrustManagerImpl must freeze
            // both positive recovery and negative ML attack penalties while still recording attack evidence.
            AttackSeverityPolicyImpl r21Severity = new AttackSeverityPolicyImpl();
            PredictionEvaluationPolicyImpl r21EvalPolicy = new PredictionEvaluationPolicyImpl();
            setField(r21EvalPolicy, "severityPolicy", r21Severity);
            DistributedRepoStub r21Repo = new DistributedRepoStub();
            TrustManagerImpl r21Tm = new TrustManagerImpl();
            r21Tm.storageService = store;
            r21Tm.auditService = auditService;
            r21Tm.securityService = securityService;
            r21Tm.commandBus = commandBus;
            r21Tm.evaluationPolicy = r21EvalPolicy;
            r21Tm.recoveryPolicy = new TrustRecoveryPolicyImpl();
            r21Tm.attackSeverityPolicy = r21Severity;
            r21Tm.predictionHistoryRepo = r21Repo;
            r21Tm.protectedAssetsRegistry = new EmptyProtectedRegistry();

            // Lock manual ISOLATE at 40.0
            String r21IsoJson = "{"
                    + "\"commandId\":\"CMD-R21-ISO\",\"idempotencyKey\":\"IDEMP-R21-ISO\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-R21-I\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"R21 isolate pin\",\"actionProfile\":\"QUARANTINE\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_ISOLATED\",\"manualOverride\":true,"
                    + "\"trustScore\":40.0"
                    + "}";
            assertEquals(202, resource.submitManualCommand(new ByteArrayInputStream(r21IsoJson.getBytes(StandardCharsets.UTF_8))).getStatus());
            expectedDone++;
            deadline = System.currentTimeMillis() + 5000L;
            while (completedCount.get() < expectedDone && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            HostSecurityRecord isoPinned = store.getHostByMac(mac);
            assertEquals(40.0f, isoPinned.getTrustScore(), 0.01f);
            assertTrue(isoPinned.hasDurableManualOverride());
            setField(isoPinned, "lastTrustUpdate", System.currentTimeMillis() - 180_000L);
            store.putHost(HostKey.of(mac), isoPinned);
            int attacksBeforeIso = isoPinned.getHistoricalAttacks().size();
            float behBeforeIso = isoPinned.getBehaviourScore();
            float riskBeforeIso = isoPinned.getRiskScore();

            // Benign recovery during ISOLATE must stay at 40.0
            PredictionRequestDto benignIso = new PredictionRequestDto();
            benignIso.setPredictionId("R21-BEN-ISO");
            benignIso.setFlowId("10.10.10.99:1000-8.8.8.8:443-6");
            benignIso.setMac(mac);
            benignIso.setSourceIp("10.10.10.99");
            benignIso.setCollectorId("col-r21");
            benignIso.setSequenceNumber(1L);
            benignIso.setPredictionSchema("v3");
            benignIso.setPrediction("Benign");
            benignIso.setPredictedClass(0);
            benignIso.setConfidence(0.05);
            benignIso.setAnomalyScore(0.02);
            benignIso.setTimestamp(System.currentTimeMillis());
            benignIso.setFinal(true);
            HostSecurityRecord afterBenIso = r21Tm.evaluatePredictionAndUpdateTrust(new PredictionRecord(benignIso));
            assertEquals(40.0f, afterBenIso.getTrustScore(), 0.01f);
            assertEquals(behBeforeIso, afterBenIso.getBehaviourScore(), 0.01f);
            assertEquals(riskBeforeIso, afterBenIso.getRiskScore(), 0.01f);

            // Attack prediction during ISOLATE (distributed CAS path) must pin trust/behaviour/risk at 40.0 AND record evidence
            PredictionRequestDto atkIso = new PredictionRequestDto();
            atkIso.setPredictionId("R21-ATK-ISO");
            atkIso.setFlowId("10.10.10.99:1001-8.8.8.8:443-6");
            atkIso.setMac(mac);
            atkIso.setSourceIp("10.10.10.99");
            atkIso.setCollectorId("col-r21");
            atkIso.setSequenceNumber(2L);
            atkIso.setPredictionSchema("v3");
            atkIso.setPrediction("DDOS");
            atkIso.setPredictedClass(1);
            atkIso.setConfidence(0.98);
            atkIso.setAnomalyScore(-0.55);
            atkIso.setTimestamp(System.currentTimeMillis());
            atkIso.setFinal(true);
            PredictionRecord atkIsoRec = new PredictionRecord(atkIso);
            HostSecurityRecord afterAtkIso = r21Tm.evaluatePredictionAndUpdateTrust(atkIsoRec);
            assertEquals(40.0f, afterAtkIso.getTrustScore(), 0.01f, "Manual ISOLATE must pin trust during attack");
            assertEquals(behBeforeIso, afterAtkIso.getBehaviourScore(), 0.01f);
            assertEquals(riskBeforeIso, afterAtkIso.getRiskScore(), 0.01f);
            assertEquals(0.0f, atkIsoRec.getTrustPenalty(), 0.001f);
            assertTrue(afterAtkIso.getHistoricalAttacks().size() > attacksBeforeIso,
                    "Security attack evidence must still be recorded while locked");
            assertFalse(afterAtkIso.getViolations().isEmpty());

            // Lock manual BLOCK at 20.0 -> repeated attack predictions must keep trust pinned at 20.0
            String r21BlkJson = "{"
                    + "\"commandId\":\"CMD-R21-BLK\",\"idempotencyKey\":\"IDEMP-R21-BLK\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-R21-B\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"R21 block pin\",\"actionProfile\":\"HARD_BLOCK\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_BLOCKED\",\"manualOverride\":true,"
                    + "\"trustScore\":20.0"
                    + "}";
            assertEquals(202, resource.submitManualCommand(new ByteArrayInputStream(r21BlkJson.getBytes(StandardCharsets.UTF_8))).getStatus());
            expectedDone++;
            deadline = System.currentTimeMillis() + 5000L;
            while (completedCount.get() < expectedDone && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            int attacksBeforeBlk = store.getHostByMac(mac).getHistoricalAttacks().size();
            for (int k = 0; k < 4; k++) {
                PredictionRequestDto atkBlk = new PredictionRequestDto();
                atkBlk.setPredictionId("R21-ATK-BLK-" + k);
                atkBlk.setFlowId("10.10.10.99:200" + k + "-8.8.8.8:443-6");
                atkBlk.setMac(mac);
                atkBlk.setSourceIp("10.10.10.99");
                atkBlk.setCollectorId("col-r21");
                atkBlk.setSequenceNumber(3L + k);
                atkBlk.setPredictionSchema("v3");
                atkBlk.setPrediction("PORT_SCAN");
                atkBlk.setPredictedClass(2);
                atkBlk.setConfidence(0.99);
                atkBlk.setAnomalyScore(-0.60);
                atkBlk.setTimestamp(System.currentTimeMillis());
                atkBlk.setFinal(true);
                HostSecurityRecord r = r21Tm.evaluatePredictionAndUpdateTrust(new PredictionRecord(atkBlk));
                assertEquals(20.0f, r.getTrustScore(), 0.01f, "Manual BLOCK must pin trust at 20.0");
            }
            assertTrue(store.getHostByMac(mac).getHistoricalAttacks().size() >= attacksBeforeBlk + 4,
                    "All attack evidence must be recorded under manual BLOCK");

            // Manual BLOCK + legacy fallback path (no predictionHistoryRepo) must also pin at 20.0 & record evidence
            TrustManagerImpl r21LegacyTm = new TrustManagerImpl();
            r21LegacyTm.storageService = store;
            r21LegacyTm.auditService = auditService;
            r21LegacyTm.securityService = securityService;
            r21LegacyTm.commandBus = commandBus;
            r21LegacyTm.evaluationPolicy = r21EvalPolicy;
            r21LegacyTm.recoveryPolicy = new TrustRecoveryPolicyImpl();
            r21LegacyTm.attackSeverityPolicy = r21Severity;
            r21LegacyTm.protectedAssetsRegistry = new EmptyProtectedRegistry();
            int attacksBeforeLeg = store.getHostByMac(mac).getHistoricalAttacks().size();
            PredictionRequestDto atkLeg = new PredictionRequestDto();
            atkLeg.setPredictionId("R21-ATK-LEG");
            atkLeg.setFlowId("10.10.10.99:2500-8.8.8.8:443-6");
            atkLeg.setMac(mac);
            atkLeg.setSourceIp("10.10.10.99");
            atkLeg.setPrediction("DDOS");
            atkLeg.setPredictedClass(1);
            atkLeg.setConfidence(0.99);
            atkLeg.setAnomalyScore(-0.65);
            atkLeg.setTimestamp(System.currentTimeMillis());
            atkLeg.setFinal(true);
            HostSecurityRecord afterLegAtk = r21LegacyTm.evaluatePredictionAndUpdateTrust(new PredictionRecord(atkLeg));
            assertEquals(20.0f, afterLegAtk.getTrustScore(), 0.01f, "Legacy path under manual BLOCK must pin trust at 20.0");
            assertTrue(afterLegAtk.getHistoricalAttacks().size() > attacksBeforeLeg,
                    "Legacy path must still record attack evidence while locked");

            // Manual ALLOW clears override and sets 80.0 -> subsequent attack lowers trust normally
            String r21AllowJson = "{"
                    + "\"commandId\":\"CMD-R21-ALLOW\",\"idempotencyKey\":\"IDEMP-R21-ALLOW\","
                    + "\"operator\":\"admin\",\"ticket\":\"T-R21-A\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"R21 unlock allow\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + PolicyCatalog.DEFAULT_MONITORED_ID + "\",\"manualOverride\":false,"
                    + "\"trustScore\":80.0"
                    + "}";
            assertEquals(202, resource.submitManualCommand(new ByteArrayInputStream(r21AllowJson.getBytes(StandardCharsets.UTF_8))).getStatus());
            expectedDone++;
            deadline = System.currentTimeMillis() + 5000L;
            while (completedCount.get() < expectedDone && System.currentTimeMillis() < deadline) {
                Thread.sleep(20);
            }
            assertEquals(80.0f, store.getHostByMac(mac).getTrustScore(), 0.01f);
            assertFalse(commandBus.hasActiveManualOverride(mac));
            PredictionRequestDto atkAfterAllow = new PredictionRequestDto();
            atkAfterAllow.setPredictionId("R21-ATK-POST-ALLOW");
            atkAfterAllow.setFlowId("10.10.10.99:3001-8.8.8.8:443-6");
            atkAfterAllow.setMac(mac);
            atkAfterAllow.setSourceIp("10.10.10.99");
            atkAfterAllow.setCollectorId("col-r21");
            atkAfterAllow.setSequenceNumber(10L);
            atkAfterAllow.setPredictionSchema("v3");
            atkAfterAllow.setPrediction("DDOS");
            atkAfterAllow.setPredictedClass(1);
            atkAfterAllow.setConfidence(0.99);
            atkAfterAllow.setAnomalyScore(-0.70);
            atkAfterAllow.setTimestamp(System.currentTimeMillis());
            atkAfterAllow.setFinal(true);
            HostSecurityRecord afterPostAllowAtk = r21Tm.evaluatePredictionAndUpdateTrust(new PredictionRecord(atkAfterAllow));
            assertTrue(afterPostAllowAtk.getTrustScore() < 80.0f,
                    "After manual ALLOW unlocks override, automatic attack trust evaluation must resume");
        } finally {
            commandBus.deactivate();
            enforcementService.deactivate();
        }
    }

    // ------------------------------------------------------------------
    // P8: RESTORE Re-evaluates All Trust Bands Without Raising Trust
    // ------------------------------------------------------------------
    @Test
    public void testRestoreReevaluatesAllTrustBandsWithoutRaisingTrust() throws Exception {
        Object[][] bandCases = {
                {25.0f, SecurityState.BLOCKED, PolicyCatalog.BLOCKED_ID},
                {40.0f, SecurityState.ISOLATED, PolicyCatalog.QUARANTINE_ID},
                {55.0f, SecurityState.RATE_LIMITED, PolicyCatalog.RATE_LIMIT_512KBPS_ID},
                {65.0f, SecurityState.RATE_LIMITED, PolicyCatalog.RATE_LIMIT_1MBPS_ID},
                {75.0f, SecurityState.RATE_LIMITED, PolicyCatalog.RATE_LIMIT_5MBPS_ID},
                {80.0f, SecurityState.TRUSTED, PolicyCatalog.DEFAULT_MONITORED_ID}
        };

        for (int i = 0; i < bandCases.length; i++) {
            float trust = (Float) bandCases[i][0];
            SecurityState expectedState = (SecurityState) bandCases[i][1];
            String expectedPolicy = (String) bandCases[i][2];

            SecurityStoreImpl store = new SecurityStoreImpl();
            store.setHostMapV2(new InMemoryConsistentMap<>());
            store.setHostMapV3(new InMemoryConsistentMap<>());
            store.setPolicyMap(new InMemoryConsistentMap<>());
            store.setAssetMap(new InMemoryConsistentMap<>());

            InMemoryAuditService auditService = new InMemoryAuditService();
            EnforcementCommandBusImpl commandBus = new EnforcementCommandBusImpl();
            commandBus.setAuditService(auditService);
            commandBus.setSecurityStore(store);
            commandBus.protectedAssetsRegistry = new EmptyProtectedRegistry();
            commandBus.setEnforcementService(new NoOpEnforcementService() {
                @Override
                public EnforcementResponse executeContext(EnforcementContext context) {
                    if (context != null && context.getDecision() != null) {
                        store.applyPolicy(context.getDecision());
                    }
                    return null;
                }
            });
            commandBus.activate();

            try {
                String mac = String.format("AA:BB:CC:88:00:%02X", i + 1);
                HostSecurityRecord rec = new HostSecurityRecord(mac, "10.10.10." + (120 + i), System.currentTimeMillis())
                        .withUpdatedScores(trust, trust, 100.0f - trust);
                store.putHost(HostKey.of(mac), rec);

                EnforcementCommandResource resource = createAuthenticatedCommandResource(commandBus, "admin", OperatorRole.SECURITY_ADMIN);

                String lockJson = "{"
                        + "\"commandId\":\"CMD-BAND-LOCK-" + i + "\",\"idempotencyKey\":\"IDEMP-BL-" + i + "\","
                        + "\"operator\":\"admin\",\"ticket\":\"T-BL\",\"operatorRole\":\"SECURITY_ADMIN\","
                        + "\"reason\":\"Lock before restore\",\"actionProfile\":\"HARD_BLOCK\",\"meterProfile\":\"NONE\","
                        + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + PolicyCatalog.BLOCKED_ID + "\",\"manualOverride\":true"
                        + "}";
                assertEquals(202, resource.submitManualCommand(new ByteArrayInputStream(lockJson.getBytes(StandardCharsets.UTF_8))).getStatus());
                assertEquals(SecurityState.BLOCKED, store.getHostByMac(mac).getCurrentState());

                String restoreJson = "{"
                        + "\"commandId\":\"CMD-BAND-REL-" + i + "\",\"idempotencyKey\":\"IDEMP-BR-" + i + "\","
                        + "\"operator\":\"admin\",\"ticket\":\"T-BR\",\"operatorRole\":\"SECURITY_ADMIN\","
                        + "\"reason\":\"Restore test\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                        + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + PolicyCatalog.DEFAULT_MONITORED_ID + "\",\"manualOverride\":false"
                        + "}";
                Response relResp = resource.submitManualCommand(new ByteArrayInputStream(restoreJson.getBytes(StandardCharsets.UTF_8)));
                assertEquals(202, relResp.getStatus());

                HostSecurityRecord restored = store.getHostByMac(mac);
                assertFalse(commandBus.hasActiveManualOverride(mac));
                assertEquals(trust, restored.getTrustScore(), 0.01f, "RESTORE must never raise underlying trust");
                assertEquals(expectedState, restored.getCurrentState(), "Band mismatch for trust=" + trust);
                assertEquals(expectedPolicy, restored.getAssignedPolicyId(), "Policy mismatch for trust=" + trust);
            } finally {
                commandBus.deactivate();
            }
        }
    }

    // ------------------------------------------------------------------
    // Phase 1.1 P1-P4 Regression Tests
    // ------------------------------------------------------------------
    @Test
    public void testPhase11RestoreFailClosedMissingHostAndBandPreservation() throws Exception {
        SecurityStoreImpl store = new SecurityStoreImpl();
        store.setHostMapV2(new InMemoryConsistentMap<>());
        store.setHostMapV3(new InMemoryConsistentMap<>());
        store.setPolicyMap(new InMemoryConsistentMap<>());
        store.setAssetMap(new InMemoryConsistentMap<>());

        EnforcementCommandBusImpl commandBus = new EnforcementCommandBusImpl();
        commandBus.setSecurityStore(store);
        commandBus.setEnforcementService(new NoOpEnforcementService() {
            @Override
            public EnforcementResponse executeContext(EnforcementContext context) {
                if (context != null && context.getDecision() != null) {
                    store.applyPolicy(context.getDecision());
                }
                return null;
            }
        });
        commandBus.activate();
        EnforcementCommandResource resource = createAuthenticatedCommandResource(commandBus, "admin", OperatorRole.SECURITY_ADMIN);

        try {
            // 1. Unknown host RESTORE must fail closed (ERR_UNKNOWN_HOST_TRUST), never synthesize 50.0f host
            String unknownMac = "AA:BB:CC:DD:77:01";
            String restoreUnknownJson = "{"
                    + "\"commandId\":\"CMD-UNK-1\",\"idempotencyKey\":\"IDEMP-UNK-1\","
                    + "\"operator\":\"admin\",\"ticket\":\"INC-P11-10\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Restore missing host\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + unknownMac + "\",\"policyId\":\"POLICY_MANUAL_RELEASE-1\",\"manualOverride\":false"
                    + "}";
            Response unkResp = resource.submitManualCommand(new ByteArrayInputStream(restoreUnknownJson.getBytes(StandardCharsets.UTF_8)));
            assertEquals(400, unkResp.getStatus());
            assertTrue(String.valueOf(unkResp.getEntity()).contains("ERR_UNKNOWN_HOST_TRUST"));
            assertNull(store.getHostByMac(unknownMac), "Fail-closed RESTORE must not fabricate a synthetic host record");

            // 2. Python->Java RESTORE contract (POLICY_MANUAL_RELEASE-*, trustScore omitted) preserves 6 bands
            float[] scores = {15.0f, 40.0f, 55.0f, 65.0f, 75.0f, 85.0f};
            SecurityState[] expectedStates = {
                    SecurityState.BLOCKED, SecurityState.ISOLATED, SecurityState.RATE_LIMITED,
                    SecurityState.RATE_LIMITED, SecurityState.RATE_LIMITED, SecurityState.TRUSTED
            };
            String[] expectedPolicies = {
                    PolicyCatalog.BLOCKED_ID, PolicyCatalog.QUARANTINE_ID, PolicyCatalog.RATE_LIMIT_512KBPS_ID,
                    PolicyCatalog.RATE_LIMIT_1MBPS_ID, PolicyCatalog.RATE_LIMIT_5MBPS_ID, PolicyCatalog.DEFAULT_MONITORED_ID
            };
            for (int i = 0; i < scores.length; i++) {
                String mac = "AA:BB:CC:DD:77:1" + i;
                HostSecurityRecord rec = new HostSecurityRecord(mac, "10.10.10.21" + i, System.currentTimeMillis())
                        .withUpdatedScores(scores[i], scores[i], 100.0f - scores[i]);
                store.putHost(HostKey.of(mac), rec);

                String lockJson = "{"
                        + "\"commandId\":\"CMD-L11-" + i + "\",\"idempotencyKey\":\"IDEMP-L11-" + i + "\","
                        + "\"operator\":\"admin\",\"ticket\":\"INC-L11\",\"operatorRole\":\"SECURITY_ADMIN\","
                        + "\"reason\":\"Hard block\",\"actionProfile\":\"HARD_BLOCK\",\"meterProfile\":\"NONE\","
                        + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + PolicyCatalog.BLOCKED_ID + "\",\"manualOverride\":true"
                        + "}";
                assertEquals(202, resource.submitManualCommand(new ByteArrayInputStream(lockJson.getBytes(StandardCharsets.UTF_8))).getStatus());

                // Omitted trustScore + POLICY_MANUAL_RELEASE-* simulates Python RESTORE payload
                String relJson = "{"
                        + "\"commandId\":\"CMD-R11-" + i + "\",\"idempotencyKey\":\"IDEMP-R11-" + i + "\","
                        + "\"operator\":\"admin\",\"ticket\":\"INC-R11\",\"operatorRole\":\"SECURITY_ADMIN\","
                        + "\"reason\":\"Manual restore\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                        + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_RELEASE-" + i + "\",\"manualOverride\":false"
                        + "}";
                assertEquals(202, resource.submitManualCommand(new ByteArrayInputStream(relJson.getBytes(StandardCharsets.UTF_8))).getStatus());
                HostSecurityRecord after = store.getHostByMac(mac);
                assertEquals(scores[i], after.getTrustScore(), 0.01f);
                assertEquals(expectedStates[i], after.getCurrentState());
                assertEquals(expectedPolicies[i], after.getAssignedPolicyId());
                assertFalse(commandBus.hasActiveManualOverride(mac));
            }
        } finally {
            commandBus.deactivate();
        }
    }

    @Test
    public void testPhase11AsyncBusMapRollbackOnVerificationFailure() throws Exception {
        SecurityStoreImpl store = new SecurityStoreImpl();
        store.setHostMapV2(new InMemoryConsistentMap<>());
        store.setHostMapV3(new InMemoryConsistentMap<>());
        store.setPolicyMap(new InMemoryConsistentMap<>());
        store.setAssetMap(new InMemoryConsistentMap<>());

        AtomicBoolean verifyOk = new AtomicBoolean(false);
        FlowManagerService mockFlows = new FlowManagerService() {
            @Override public Set<String> installBlockFlows(HostSecurityRecord host, ActionProfile profile, String tx) { return Collections.singleton("FLOW-1"); }
            @Override public Set<String> installRateLimitFlows(HostSecurityRecord host, java.util.List<String> meterIds, String tx) { return Collections.singleton("FLOW-RL"); }
            @Override public Set<String> installMonitorFlows(HostSecurityRecord host, String tx) { return Collections.singleton("FLOW-M"); }
            @Override public Set<String> installQuarantineFlows(HostSecurityRecord host, String tx) { return Collections.singleton("FLOW-Q"); }
            @Override public int removeAllFlows(String m, String d) { return 1; }
            @Override public boolean removeFlowById(String flowId) { return true; }
            @Override public boolean verifyFlowsExist(Set<String> flowIds) { return true; }
        };
        MeterManagerService mockMeters = new MeterManagerService() {
            @Override public java.util.List<String> createMeters(HostSecurityRecord host, MeterProfile profile, Integer customRateKbps, String tx) { return Collections.singletonList("1"); }
            @Override public int removeAllMeters(String m) { return 1; }
            @Override public boolean removeMeterById(String meterId, String deviceId) { return true; }
            @Override public boolean verifyMetersExist(Set<String> meterIds, String deviceId) { return true; }
        };
        VerificationService mockVerify = new VerificationService() {
            @Override public boolean verifyFlows(HostSecurityRecord host, Set<String> expectedFlowIds, ActionProfile profile) { return verifyOk.get(); }
            @Override public boolean verifyMeters(HostSecurityRecord host, Set<String> expectedMeterIds, MeterProfile profile) { return verifyOk.get(); }
            @Override public boolean verifyNoFlowsExist(String m, String d) { return verifyOk.get(); }
            @Override public boolean isDeviceReachable(String deviceId) { return true; }
        };

        EnforcementServiceImpl enfService = new EnforcementServiceImpl();
        enfService.flowManager = mockFlows;
        enfService.meterManager = mockMeters;
        enfService.verificationService = mockVerify;
        enfService.securityStoreService = store;
        enfService.protectedAssetsRegistry = new EmptyProtectedRegistry();
        enfService.activate();

        EnforcementCommandBusImpl bus = new EnforcementCommandBusImpl();
        bus.setSecurityStore(store);
        bus.setEnforcementService(enfService);
        bus.protectedAssetsRegistry = new EmptyProtectedRegistry();
        bus.activate();
        EnforcementCommandResource res = createAuthenticatedCommandResource(bus, "admin", OperatorRole.SECURITY_ADMIN);

        try {
            String mac = "AA:BB:CC:DD:77:21";
            store.registerOrUpdateLocation(
                    org.sdnsentinel.security.model.HostLocationContext.of(HostKey.of(mac, "None"), "10.10.10.221", "of:0000000000000001", "3"));
            HostSecurityRecord rec = store.getHostByMac(mac).withUpdatedScores(82.0f, 82.0f, 18.0f);
            store.putHost(HostKey.of(mac), rec);
            store.applyPolicy(new PolicyDecision(
                    mac, "None", PolicyCatalog.DEFAULT_MONITORED_ID, SecurityState.TRUSTED,
                    ActionProfile.ALLOW_NORMAL, null, "baseline trusted", false, System.currentTimeMillis()
            ));

            // 1. Failed verification during HARD_BLOCK must revert manualOverrideActive AND activePoliciesByMac
            String blk1 = "{"
                    + "\"commandId\":\"CMD-RB-1\",\"idempotencyKey\":\"IDEMP-RB-1\","
                    + "\"operator\":\"admin\",\"ticket\":\"INC-RB-1\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Test rollback\",\"actionProfile\":\"HARD_BLOCK\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + PolicyCatalog.BLOCKED_ID + "\",\"manualOverride\":true"
                    + "}";
            Response r1 = res.submitManualCommand(new ByteArrayInputStream(blk1.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, r1.getStatus());
            String tx1 = new com.fasterxml.jackson.databind.ObjectMapper().readTree(r1.getEntity().toString()).path("executionId").asText();
            long deadline1 = System.currentTimeMillis() + 5000L;
            while (System.currentTimeMillis() < deadline1) {
                org.sdnsentinel.security.model.EnforcementContext ctx = enfService.getActiveContext(tx1);
                if (ctx != null && (ctx.getState().isTerminal() || ctx.getState() == org.sdnsentinel.security.model.EnforcementState.FAILED)) break;
                Thread.sleep(25);
            }
            org.sdnsentinel.security.model.EnforcementContext finalCtx1 = enfService.getActiveContext(tx1);
            assertNotNull(finalCtx1);
            assertTrue(finalCtx1.getState().isTerminal() || finalCtx1.getState() == org.sdnsentinel.security.model.EnforcementState.FAILED,
                    "Timed out waiting for async HARD_BLOCK rollback; state=" + finalCtx1.getState());
            assertFalse(bus.hasActiveManualOverride(mac), "Failed HARD_BLOCK must revert manualOverrideActive");
            assertEquals(SecurityState.TRUSTED, store.getHostByMac(mac).getCurrentState());

            // Immediate retry (new idempotencyKey) must return 202 (NOT DUPLICATE because activePoliciesByMac cleared)
            verifyOk.set(true);
            String blk2 = "{"
                    + "\"commandId\":\"CMD-RB-2\",\"idempotencyKey\":\"IDEMP-RB-2\","
                    + "\"operator\":\"admin\",\"ticket\":\"INC-RB-2\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Retry after rollback\",\"actionProfile\":\"HARD_BLOCK\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"" + PolicyCatalog.BLOCKED_ID + "\",\"manualOverride\":true"
                    + "}";
            Response r2 = res.submitManualCommand(new ByteArrayInputStream(blk2.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, r2.getStatus(), "Immediate retry after rollback must not be deduplicated");
            String tx2 = new com.fasterxml.jackson.databind.ObjectMapper().readTree(r2.getEntity().toString()).path("executionId").asText();
            for (int i = 0; i < 60; i++) {
                Thread.sleep(25);
                EnforcementContext ctx2 = enfService.getActiveContext(tx2);
                if (ctx2 != null && (ctx2.getState().isTerminal() || ctx2.getState() == org.sdnsentinel.security.model.EnforcementState.FAILED)) break;
            }
            assertTrue(bus.hasActiveManualOverride(mac));
            assertEquals(SecurityState.BLOCKED, store.getHostByMac(mac).getCurrentState());

            // 2. Failed verification during RESTORE must preserve HARD_BLOCK override & BLOCKED store state
            verifyOk.set(false);
            String relFail = "{"
                    + "\"commandId\":\"CMD-RB-3\",\"idempotencyKey\":\"IDEMP-RB-3\","
                    + "\"operator\":\"admin\",\"ticket\":\"INC-RB-3\",\"operatorRole\":\"SECURITY_ADMIN\","
                    + "\"reason\":\"Failing restore\",\"actionProfile\":\"ALLOW_NORMAL\",\"meterProfile\":\"NONE\","
                    + "\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_RELEASE-3\",\"manualOverride\":false"
                    + "}";
            Response r3 = res.submitManualCommand(new ByteArrayInputStream(relFail.getBytes(StandardCharsets.UTF_8)));
            assertEquals(202, r3.getStatus());
            String tx3 = new com.fasterxml.jackson.databind.ObjectMapper().readTree(r3.getEntity().toString()).path("executionId").asText();
            for (int i = 0; i < 60; i++) {
                Thread.sleep(25);
                EnforcementContext ctx3 = enfService.getActiveContext(tx3);
                if (ctx3 != null && (ctx3.getState().isTerminal() || ctx3.getState() == org.sdnsentinel.security.model.EnforcementState.FAILED)) break;
            }
            assertTrue(bus.hasActiveManualOverride(mac), "Failed RESTORE must preserve prior manual override lock");
            assertEquals(SecurityState.BLOCKED, store.getHostByMac(mac).getCurrentState());
        } finally {
            bus.deactivate();
            enfService.deactivate();
        }
    }

    @Test
    public void testPhase11GatewayImmunityInstallMonitorAndAutonomous() throws Exception {
        FlowManagerImpl fm = new FlowManagerImpl();
        HostSecurityRecord gw = new HostSecurityRecord("6E:8C:20:2A:6F:11", "10.10.10.1", System.currentTimeMillis());
        SecurityException se = assertThrows(SecurityException.class, () -> fm.installMonitorFlows(gw, "TX-GW-MON"));
        assertTrue(se.getMessage().contains("ERR_PROTECTED_ASSET"));

        EnforcementCommandBusImpl bus = new EnforcementCommandBusImpl();
        bus.activate();
        try {
            ManualEnforcementCommand autoGwBlock = new ManualEnforcementCommand(
                    "CMD-AUTOGW", "IDEMP-AUTOGW", "sentinel-trust-engine", "SYS-ML-1",
                    "Autonomous block against gateway", null, null, "6E:8C:20:2A:6F:11",
                    "POLICY-BLOCKED-1", ActionProfile.HARD_BLOCK, null, 10.0, null, false
            );
            CommandDispatchResult res = bus.dispatch(autoGwBlock);
            assertFalse(res.isAccepted());
            assertTrue(res.getMessage().contains("ERR_PROTECTED_ASSET"));
        } finally {
            bus.deactivate();
        }
    }

    @Test
    public void testPhase11RestFiltersRoleSpoofingAndHardenedTickets() throws Exception {
        // 1. AuthorizationValidator rejects AUTO-, none, SYS-ML outside SYSTEM
        assertFalse(AuthorizationValidator.authorizeTicket("alice", "AUTO-1", OperatorRole.OPERATOR).isAuthorized());
        assertFalse(AuthorizationValidator.authorizeTicket("alice", "none", OperatorRole.OPERATOR).isAuthorized());
        assertFalse(AuthorizationValidator.authorizeTicket("alice", "SYS-ML-1", OperatorRole.OPERATOR).isAuthorized());
        assertTrue(AuthorizationValidator.authorizeTicket("svc", "SYS-ML-1", OperatorRole.SYSTEM).isAuthorized());

        // 2. AuthenticationFilter & AuthorizationFilter enforce 401/403 on JAX-RS requests
        AuthenticationFilter authnFilter = new AuthenticationFilter();
        AuthorizationFilter authzFilter = new AuthorizationFilter();
        Map<String, String> headers = new HashMap<>();
        Map<String, Object> props = new HashMap<>();
        AtomicReference<Response> aborted = new AtomicReference<>();
        UriInfo uriInfo = (UriInfo) Proxy.newProxyInstance(UriInfo.class.getClassLoader(), new Class<?>[]{UriInfo.class},
                (p, m, a) -> m.getName().equals("getPath") ? "command/cancel/TX-1" : null);
        ContainerRequestContext reqCtx = (ContainerRequestContext) Proxy.newProxyInstance(
                ContainerRequestContext.class.getClassLoader(), new Class<?>[]{ContainerRequestContext.class},
                (p, m, a) -> {
                    switch (m.getName()) {
                        case "getMethod": return "POST";
                        case "getUriInfo": return uriInfo;
                        case "getHeaderString": return headers.get((String) a[0]);
                        case "getProperty": return props.get((String) a[0]);
                        case "setProperty": props.put((String) a[0], a[1]); return null;
                        case "abortWith": aborted.set((Response) a[0]); return null;
                        default: return null;
                    }
                });

        // Unauthenticated POST -> 401
        authnFilter.filter(reqCtx);
        assertNotNull(aborted.get());
        assertEquals(401, aborted.get().getStatus());

        // Forged X-Operator-Role against valid SYSTEM property token -> 403
        String secret = "p11-test-bridge-secret";
        System.setProperty("SENTINEL_ONOS_BRIDGE_SECRET", secret);
        try {
            String tokPayload = Base64.getUrlEncoder().encodeToString(
                    ("{\"sub\":\"op1\",\"role\":\"OPERATOR\",\"exp\":" + (System.currentTimeMillis() / 1000L + 300) + "}")
                            .getBytes(StandardCharsets.UTF_8));
            Mac hmac = Mac.getInstance("HmacSHA256");
            hmac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            String tok = tokPayload + "." + Base64.getUrlEncoder().encodeToString(hmac.doFinal(tokPayload.getBytes(StandardCharsets.US_ASCII)));

            // Mismatched claimed role -> 403 ERR_AUTH_002
            aborted.set(null);
            headers.put(AuthenticationFilter.HEADER_BRIDGE_TOKEN, tok);
            headers.put(AuthenticationFilter.HEADER_CLAIMED_ROLE, "SECURITY_ADMIN");
            authnFilter.filter(reqCtx);
            assertEquals(403, aborted.get().getStatus());

            // Valid OPERATOR token on admin-only command/cancel -> passes Authn, blocked by Authz 403
            aborted.set(null);
            headers.remove(AuthenticationFilter.HEADER_CLAIMED_ROLE);
            authnFilter.filter(reqCtx);
            assertNull(aborted.get());
            authzFilter.filter(reqCtx);
            assertEquals(403, aborted.get().getStatus());
        } finally {
            System.clearProperty("SENTINEL_ONOS_BRIDGE_SECRET");
        }

        // 3. EnforcementCommandResource rejects JSON operatorRole escalation & AUTO- ticket
        EnforcementCommandBusImpl bus = new EnforcementCommandBusImpl();
        EnforcementCommandResource opResource = createAuthenticatedCommandResource(bus, "alice", OperatorRole.OPERATOR);
        String escalateJson = "{"
                + "\"commandId\":\"CMD-ESC\",\"idempotencyKey\":\"IDEMP-ESC\","
                + "\"operator\":\"alice\",\"ticket\":\"INC-77\",\"operatorRole\":\"SECURITY_ADMIN\","
                + "\"actionProfile\":\"HARD_BLOCK\",\"hostMac\":\"AA:BB:CC:DD:77:99\""
                + "}";
        Response escResp = opResource.submitManualCommand(new ByteArrayInputStream(escalateJson.getBytes(StandardCharsets.UTF_8)));
        assertEquals(403, escResp.getStatus());

        String autoTicketJson = "{"
                + "\"commandId\":\"CMD-AUTO\",\"idempotencyKey\":\"IDEMP-AUTO\","
                + "\"operator\":\"alice\",\"ticket\":\"AUTO-9\","
                + "\"actionProfile\":\"ALLOW_NORMAL\",\"hostMac\":\"AA:BB:CC:DD:77:99\""
                + "}";
        Response autoResp = opResource.submitManualCommand(new ByteArrayInputStream(autoTicketJson.getBytes(StandardCharsets.UTF_8)));
        assertEquals(403, autoResp.getStatus());
    }

    @Test
    public void testPhase2ProtectedFallbacksCleanupGuardAndReadOnlyReport() throws Exception {
        // 1. Unified fallback protection covers gateway + both 10.10.10.254 MACs (DEC-P2-01) + infra MACs even without registry
        assertTrue(SecurityConstants.isProtectedFallbackIdentity("6E:8C:20:2A:6F:11", null));
        assertTrue(SecurityConstants.isProtectedFallbackIdentity(null, "10.10.10.1"));
        assertTrue(SecurityConstants.isProtectedFallbackIdentity("50:D4:F7:72:BE:CD", null));
        assertTrue(SecurityConstants.isProtectedFallbackIdentity("00:00:00:00:00:FE", null));
        assertTrue(SecurityConstants.isProtectedFallbackIdentity(null, "10.10.10.254"));
        assertTrue(SecurityConstants.isProtectedFallbackIdentity("00:00:00:00:00:02", null));
        assertTrue(SecurityConstants.isProtectedFallbackIdentity("00:00:00:00:00:03", null));
        assertFalse(SecurityConstants.isProtectedFallbackIdentity("AA:BB:CC:11:22:33", "10.10.10.99"));

        // 2. TrustManagerImpl & MeterManagerImpl protect 6E:8C:20:2A:6F:11 & both 10.10.10.254 MACs even when protectedAssetsRegistry == null
        SecurityStoreImpl store = new SecurityStoreImpl();
        store.setHostMapV2(new InMemoryConsistentMap<>());
        store.setHostMapV3(new InMemoryConsistentMap<>());
        store.setPolicyMap(new InMemoryConsistentMap<>());
        store.setAssetMap(new InMemoryConsistentMap<>());
        store.activate();
        try {
            HostSecurityRecord gw = new HostSecurityRecord("6E:8C:20:2A:6F:11", "10.10.10.1", 1L);
            setField(gw, "trustScore", 50.0f);
            setField(gw, "currentState", SecurityState.OFFLINE);
            setField(gw, "lastSeen", 1L);
            setField(gw, "updatedAt", 1L);
            store.putHost(HostKey.of("6E:8C:20:2A:6F:11"), gw);

            TrustManagerImpl tm = new TrustManagerImpl();
            setField(tm, "storageService", store);
            HostSecurityRecord updatedGw = tm.updateScores("6E:8C:20:2A:6F:11", 20.0f, 90.0f, 90.0f);
            assertEquals(100.0f, updatedGw.getTrustScore(), 0.001f);
            assertEquals(PolicyCatalog.INFRA_TRUSTED_ID, updatedGw.getAssignedPolicyId());

            MeterManagerImpl mm = new MeterManagerImpl();
            HostSecurityRecord peer50 = new HostSecurityRecord("50:D4:F7:72:BE:CD", "10.10.10.50", System.currentTimeMillis());
            boolean blockedPeer50 = false;
            try {
                mm.createMeters(peer50, MeterProfile.LOW, null, "TX-P2-50");
            } catch (SecurityException ex) {
                blockedPeer50 = ex.getMessage() != null && ex.getMessage().contains("ERR_PROTECTED_ASSET");
            }
            assertTrue(blockedPeer50, "MeterManagerImpl must reject 50:D4:F7:72:BE:CD even when registry is null");

            HostSecurityRecord peerFe = new HostSecurityRecord("00:00:00:00:00:FE", "10.10.10.254", System.currentTimeMillis());
            boolean blockedPeerFe = false;
            try {
                mm.createMeters(peerFe, MeterProfile.LOW, null, "TX-P2-FE");
            } catch (SecurityException ex) {
                blockedPeerFe = ex.getMessage() != null && ex.getMessage().contains("ERR_PROTECTED_ASSET");
            }
            assertTrue(blockedPeerFe, "MeterManagerImpl must reject 00:00:00:00:00:FE even when registry is null");

            // 3. HostContextManager.cleanupStaleHosts must never remove expired OFFLINE protected host
            setField(gw, "currentState", SecurityState.OFFLINE);
            setField(gw, "lastSeen", 1L);
            setField(gw, "updatedAt", 1L);
            store.putHost(HostKey.of("6E:8C:20:2A:6F:11"), gw);

            HostContextManager hcm = new HostContextManager();
            setField(hcm, "securityStoreService", store);
            @SuppressWarnings("unchecked")
            AtomicBoolean activeFlag = (AtomicBoolean) getField(hcm, "active");
            activeFlag.set(true);
            setField(hcm, "hostService", (org.onosproject.net.host.HostService) Proxy.newProxyInstance(
                    org.onosproject.net.host.HostService.class.getClassLoader(),
                    new Class<?>[]{org.onosproject.net.host.HostService.class},
                    (p, m, a) -> m.getName().equals("getHosts") ? Collections.emptySet() : null));

            java.lang.reflect.Method cleanup = HostContextManager.class.getDeclaredMethod("cleanupStaleHosts");
            cleanup.setAccessible(true);
            cleanup.invoke(hcm);
            cleanup.invoke(hcm);
            cleanup.invoke(hcm);
            assertNotNull(store.getHost(HostKey.of("6E:8C:20:2A:6F:11")),
                    "Protected gateway must survive HostContextManager stale cleanup");

            // 4. ValidationWebResource GET /validation/report must not write phase7_report.json to disk
            ShadowValidatorService stubValidator = (ShadowValidatorService) Proxy.newProxyInstance(
                    ShadowValidatorService.class.getClassLoader(),
                    new Class<?>[]{ShadowValidatorService.class},
                    (p, m, a) -> m.getName().equals("generateValidationReportJson") ? "{\"ok\":true}" : null);
            ValidationWebResource vwr = new ValidationWebResource() {
                @Override
                @SuppressWarnings("unchecked")
                public <T> T get(Class<T> serviceClass) {
                    if (serviceClass == ShadowValidatorService.class) return (T) stubValidator;
                    return null;
                }
            };
            java.io.File exported = new java.io.File("/home/mahanth-s/sdnproject/data/verification/phase7_report.json");
            long prevMtime = exported.exists() ? exported.lastModified() : -1L;
            boolean existedBefore = exported.exists();
            Response repResp = vwr.getValidationReport();
            assertEquals(200, repResp.getStatus());
            assertEquals("{\"ok\":true}", String.valueOf(repResp.getEntity()));
            if (!existedBefore) {
                assertFalse(exported.exists(), "GET /validation/report must not create phase7_report.json");
            } else {
                assertEquals(prevMtime, exported.lastModified(), "GET /validation/report must not overwrite phase7_report.json");
            }
        } finally {
            store.deactivate();
        }
    }

    // ------------------------------------------------------------------
    // Lightweight Standalone Test Doubles
    // ------------------------------------------------------------------
    private static EnforcementCommandResource createAuthenticatedCommandResource(
            EnforcementCommandBus commandBus, String operator, OperatorRole role) throws Exception {
        EnforcementCommandResource res = new EnforcementCommandResource() {
            @Override
            @SuppressWarnings("unchecked")
            public <T> T get(Class<T> serviceClass) {
                if (serviceClass == EnforcementCommandBus.class) return (T) commandBus;
                return null;
            }
        };
        SecurityContext sc = new SecurityContext() {
            @Override public Principal getUserPrincipal() { return () -> operator; }
            @Override public boolean isUserInRole(String r) { return role.name().equals(r); }
            @Override public boolean isSecure() { return true; }
            @Override public String getAuthenticationScheme() { return "SENTINEL_TEST"; }
        };
        Field f = EnforcementCommandResource.class.getDeclaredField("securityContext");
        f.setAccessible(true);
        f.set(res, sc);
        return res;
    }

    private static void setField(Object target, String name, Object val) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, val);
    }

    private static Object getField(Object target, String name) throws Exception {
        Field f = target.getClass().getDeclaredField(name);
        f.setAccessible(true);
        return f.get(target);
    }

    private static class EventBusSecurityService implements SecurityService {
        final List<SecurityEvent> events = new CopyOnWriteArrayList<>();
        final List<SecurityListener> listeners = new CopyOnWriteArrayList<>();

        @Override public void addListener(SecurityListener listener) { if (listener != null) listeners.add(listener); }
        @Override public void removeListener(SecurityListener listener) { listeners.remove(listener); }
        @Override public EnforcementResponse submitEnforcement(org.sdnsentinel.security.model.EnforcementRequest request) { return null; }
        @Override public HostSecurityRecord getHostRecord(String mac) { return null; }
        @Override public List<HostSecurityRecord> getAllHostRecords() { return Collections.emptyList(); }
        @Override public boolean clearHostEnforcement(String mac) { return false; }
        @Override public int clearAllEnforcements() { return 0; }
        @Override
        public void publish(SecurityEvent event) {
            if (event != null) {
                events.add(event);
                for (SecurityListener l : listeners) {
                    l.event(event);
                }
            }
        }
    }

    private static class InMemoryAuditService implements AuditService {
        final List<AuditEntry> entries = Collections.synchronizedList(new ArrayList<>());
        @Override public void logAudit(AuditEntry entry) { if (entry != null) entries.add(entry); }
        @Override public List<AuditEntry> getRecentAuditEntries(int limit) { return new ArrayList<>(entries); }
        @Override public List<AuditEntry> getAuditEntriesByMac(String mac) { return Collections.emptyList(); }
        @Override public List<AuditEntry> getAuditEntriesByCorrelationId(String correlationId) { return Collections.emptyList(); }
    }

    private static class EmptyProtectedRegistry implements ProtectedAssetsRegistryService {
        @Override public void registerAsset(ProtectedAsset asset) {}
        @Override public boolean removeAsset(String assetId) { return false; }
        @Override public ProtectedAsset getAsset(String assetId) { return null; }
        @Override public ProtectedAsset getAssetByMac(String macAddress, String vlanId) { return null; }
        @Override public boolean isProtected(String macAddress, String vlanId) { return false; }
        @Override public boolean isProtectedIp(String ipAddress) { return false; }
        @Override public Set<ProtectedAsset> getAssetsByType(AssetType type) { return Collections.emptySet(); }
        @Override public Set<ProtectedAsset> getAllAssets() { return Collections.emptySet(); }
        @Override public org.sdnsentinel.security.model.ReloadResult reloadFromConfiguration() { return org.sdnsentinel.security.model.ReloadResult.success(0, Collections.emptyList(), 1L); }
        @Override public String runAcceptanceTests() { return "OK"; }
        @Override public org.sdnsentinel.security.model.RegistryState getRegistryState() { return org.sdnsentinel.security.model.RegistryState.READY; }
    }

    private static class NoOpEnforcementService implements EnforcementService {
        @Override public SimulationReport simulate(ExecutionPlan plan, HostSecurityRecord host) { return null; }
        @Override public EnforcementResponse executePlan(ExecutionPlan plan, HostSecurityRecord host) { return null; }
        @Override public boolean verifyHostEnforcement(HostSecurityRecord host) { return true; }
        @Override public boolean rollbackPlan(ExecutionPlan plan, HostSecurityRecord host, String reason) { return true; }
        @Override public EnforcementResponse executeContext(EnforcementContext context) { return null; }
        @Override public boolean rollbackContext(EnforcementContext context) { return true; }
        @Override public boolean rollbackContext(EnforcementContext context, String reason) { return true; }
    }

    private static class DistributedRepoStub implements PredictionHistoryRepository {
        final Map<String, List<PredictionRecord>> byMac = new ConcurrentHashMap<>();
        final AtomicLong seqTick = new AtomicLong(1);
        final AtomicLong epochGen = new AtomicLong(1);

        @Override public boolean isDistributedReady() { return true; }
        @Override public ClockSnapshot currentClockSnapshot() {
            return new ClockSnapshot(System.currentTimeMillis(), seqTick.incrementAndGet(), 1L, 1L, "node-a");
        }
        @Override
        public ReconcileOrClaimOutcome tryClaimPrediction(HostKey hostKey, HostSecurityRecord hostRecord,
                                                          String predictionId, String collectorId, Long sequenceNumber, boolean allowNullSequence) {
            PredictionClaimLease lease = new PredictionClaimLease();
            lease.setState(PredictionClaimLease.STATE_IN_PROGRESS);
            lease.setClaimToken("tok-" + predictionId);
            lease.setFencingEpoch(epochGen.incrementAndGet());
            lease.setOwnerNodeId("node-a");
            return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CLAIMED_FRESH, lease, null, hostKey, null, null, null);
        }
        @Override public void save(PredictionRecord record) {
            if (record == null || record.getPrediction() == null || record.getPrediction().getMac() == null) return;
            byMac.computeIfAbsent(record.getPrediction().getMac().trim().toUpperCase(), k -> Collections.synchronizedList(new ArrayList<>())).add(record);
        }
        @Override public boolean completePredictionClaim(HostKey hostKey, PredictionClaimLease.DurablePredictionMarker marker,
                                                         String claimToken, long fencingEpoch, String reason, PredictionRecord recordForHistory) {
            save(recordForHistory);
            return true;
        }
        @Override public List<PredictionRecord> getByMac(String mac) {
            return mac == null ? Collections.emptyList() : byMac.getOrDefault(mac.trim().toUpperCase(), Collections.emptyList());
        }
        @Override public List<PredictionRecord> getAll() { return Collections.emptyList(); }
        @Override public boolean hasPrediction(String predictionId) { return false; }
        @Override public boolean hasSequence(String collectorId, long sequenceNumber) { return false; }
    }

    private static class InMemoryConsistentMap<K, V> implements ConsistentMap<K, V> {
        private final Map<K, Versioned<V>> store = new ConcurrentHashMap<>();
        private long globalVersion = 0;

        @Override public int size() { return store.size(); }
        @Override public boolean isEmpty() { return store.isEmpty(); }
        @Override public boolean containsKey(K key) { return store.containsKey(key); }
        @Override public boolean containsValue(V value) { return store.values().stream().anyMatch(v -> Objects.equals(v.value(), value)); }
        @Override public Versioned<V> get(K key) { return store.get(key); }
        @Override public Versioned<V> getOrDefault(K key, V defaultValue) { return store.getOrDefault(key, new Versioned<>(defaultValue, 0)); }
        @Override
        public synchronized Versioned<V> computeIfPresent(K key, BiFunction<? super K, ? super V, ? extends V> fn) {
            Versioned<V> cur = store.get(key);
            if (cur == null || cur.value() == null) return null;
            V next = fn.apply(key, cur.value());
            if (next == null) { store.remove(key); return null; }
            Versioned<V> ver = new Versioned<>(next, ++globalVersion);
            store.put(key, ver);
            return ver;
        }
        @Override
        public synchronized Versioned<V> compute(K key, BiFunction<? super K, ? super V, ? extends V> fn) {
            Versioned<V> cur = store.get(key);
            V next = fn.apply(key, cur != null ? cur.value() : null);
            if (next == null) { store.remove(key); return null; }
            Versioned<V> ver = new Versioned<>(next, ++globalVersion);
            store.put(key, ver);
            return ver;
        }
        @Override public synchronized Versioned<V> computeIf(K key, Predicate<? super V> cond, BiFunction<? super K, ? super V, ? extends V> fn) { return compute(key, fn); }
        @Override public synchronized Versioned<V> put(K key, V value) { return store.put(key, new Versioned<>(value, ++globalVersion)); }
        @Override public synchronized Versioned<V> putAndGet(K key, V value) {
            Versioned<V> ver = new Versioned<>(value, ++globalVersion);
            store.put(key, ver);
            return ver;
        }
        @Override public synchronized Versioned<V> remove(K key) { return store.remove(key); }
        @Override public synchronized void clear() { store.clear(); }
        @Override public Set<K> keySet() { return store.keySet(); }
        @Override public Collection<Versioned<V>> values() { return store.values(); }
        @Override public Set<Map.Entry<K, Versioned<V>>> entrySet() { return store.entrySet(); }
        @Override public synchronized Versioned<V> putIfAbsent(K key, V value) {
            Versioned<V> cur = store.get(key);
            if (cur == null) { store.put(key, new Versioned<>(value, ++globalVersion)); return null; }
            return cur;
        }
        @Override public synchronized boolean remove(K key, V value) { return false; }
        @Override public synchronized boolean remove(K key, long version) {
            Versioned<V> cur = store.get(key);
            if (cur != null && cur.version() == version) { store.remove(key); return true; }
            return false;
        }
        @Override public synchronized Versioned<V> computeIfAbsent(K key, Function<? super K, ? extends V> fn) {
            Versioned<V> cur = store.get(key);
            if (cur == null || cur.value() == null) {
                V val = fn.apply(key);
                if (val != null) {
                    Versioned<V> ver = new Versioned<>(val, ++globalVersion);
                    store.put(key, ver);
                    return ver;
                }
                return null;
            }
            return cur;
        }
        @Override public synchronized Versioned<V> replace(K key, V value) { return null; }
        @Override public synchronized boolean replace(K key, V oldValue, V newValue) {
            Versioned<V> cur = store.get(key);
            if (cur != null && Objects.equals(cur.value(), oldValue)) { store.put(key, new Versioned<>(newValue, ++globalVersion)); return true; }
            return false;
        }
        @Override public synchronized boolean replace(K key, long oldVersion, V newValue) {
            Versioned<V> cur = store.get(key);
            if (cur != null && cur.version() == oldVersion) { store.put(key, new Versioned<>(newValue, ++globalVersion)); return true; }
            return false;
        }
        @Override public Map<K, V> asJavaMap() {
            Map<K, V> m = new HashMap<>();
            store.forEach((k, v) -> { if (v != null && v.value() != null) m.put(k, v.value()); });
            return m;
        }
        @Override public void addListener(MapEventListener<K, V> listener, Executor executor) {}
        @Override public void addListener(MapEventListener<K, V> listener) {}
        @Override public void removeListener(MapEventListener<K, V> listener) {}
        @Override public String name() { return "p2-mock-map"; }
        @Override public DistributedPrimitive.Type primitiveType() { return DistributedPrimitive.Type.CONSISTENT_MAP; }
        @Override public Iterator<Map.Entry<K, Versioned<V>>> iterator() { return store.entrySet().iterator(); }
    }
}

