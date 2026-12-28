package org.sdnsentinel.security.impl;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.DistributedPrimitive;
import org.onosproject.store.service.MapEventListener;
import org.onosproject.store.service.Versioned;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.impl.policy.AttackSeverityPolicyImpl;
import org.sdnsentinel.security.impl.policy.PredictionEvaluationPolicyImpl;
import org.sdnsentinel.security.impl.policy.TrustRecoveryPolicyImpl;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AssetType;
import org.sdnsentinel.security.model.AuditEntry;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MigrationClusterState;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.PredictionRecord;
import org.sdnsentinel.security.model.PredictionStatus;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.rest.dto.PredictionRequestDto;
import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.EnforcementCommandBus;
import org.sdnsentinel.security.service.PredictionHistoryRepository;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.util.StateTransitionValidator;

import java.lang.reflect.Field;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Offline JUnit 5 verification suite for Phase 1 remediation requirements (Sections 5.1, 5.2, 5.4, 5.5, 5.6).
 */
public class Phase1TrustAndPolicyRemediationTest {

    private SecurityStoreImpl realStore;
    private InMemoryConsistentMap<HostKey, HostSecurityRecord> hostMapV2;
    private InMemoryAuditService auditService;
    private InMemorySecurityService securityService;
    private InMemoryPredictionRepo predictionRepo;
    private TrustManagerImpl trustManager;
    private TrustRecoveryPolicyImpl recoveryPolicy;
    private AttackSeverityPolicyImpl severityPolicy;
    private PredictionEvaluationPolicyImpl evaluationPolicy;
    private PolicyEngineImpl policyEngine;
    private StubProtectedAssetsRegistry protectedRegistry;
    private StubCommandBus commandBus;

    @BeforeEach
    public void setUp() throws Exception {
        hostMapV2 = new InMemoryConsistentMap<>();
        realStore = new SecurityStoreImpl();
        realStore.setHostMapV2(hostMapV2);
        realStore.setHostMapV3(new InMemoryConsistentMap<>());
        realStore.setPolicyMap(new InMemoryConsistentMap<>());
        realStore.setAssetMap(new InMemoryConsistentMap<>());

        auditService = new InMemoryAuditService();
        securityService = new InMemorySecurityService();
        predictionRepo = new InMemoryPredictionRepo();
        recoveryPolicy = new TrustRecoveryPolicyImpl();
        severityPolicy = new AttackSeverityPolicyImpl();
        evaluationPolicy = new PredictionEvaluationPolicyImpl();
        Field sevField = PredictionEvaluationPolicyImpl.class.getDeclaredField("severityPolicy");
        sevField.setAccessible(true);
        sevField.set(evaluationPolicy, severityPolicy);

        protectedRegistry = new StubProtectedAssetsRegistry();
        commandBus = new StubCommandBus();

        trustManager = new TrustManagerImpl();
        trustManager.storageService = realStore;
        trustManager.auditService = auditService;
        trustManager.securityService = securityService;
        trustManager.evaluationPolicy = evaluationPolicy;
        trustManager.recoveryPolicy = recoveryPolicy;
        trustManager.predictionHistoryRepo = predictionRepo;
        trustManager.protectedAssetsRegistry = protectedRegistry;
        trustManager.commandBus = commandBus;
        trustManager.attackSeverityPolicy = severityPolicy;

        policyEngine = new PolicyEngineImpl();
        policyEngine.securityStoreService = realStore;
        policyEngine.securityService = securityService;
        policyEngine.protectedAssetsRegistry = protectedRegistry;
        policyEngine.commandBus = commandBus;
        policyEngine.trustManagerService = trustManager;
        policyEngine.predictionHistoryRepo = predictionRepo;
    }

    @Test
    public void test5_1_SinglePenaltyAndPredictionRecordConsistency() {
        String mac = "AA:BB:CC:00:11:01";
        HostSecurityRecord initial = new HostSecurityRecord(mac, "10.10.10.51", System.currentTimeMillis());
        realStore.putHost(HostKey.of(mac), initial);
        trustManager.updateScores(mac, 80.0f, 100.0f, 0.0f);
        trustManager.updateScores(mac, 80.0f, 100.0f, 0.0f);
        trustManager.updateScores(mac, 80.0f, 100.0f, 0.0f);

        HostSecurityRecord beforeAttack = realStore.getHostByMac(mac);
        long versionBefore = beforeAttack.getVersion();
        auditService.clear();
        securityService.clearEvents();

        // Class 2 (DoS): severity=0.80, maxPenalty=40.0, conf=1.0, anomaly=0.0 => delta=-32.0
        PredictionRequestDto dto = new PredictionRequestDto();
        dto.setPredictionId("pred-single-penalty-1");
        dto.setMac(mac);
        dto.setPrediction("DoS");
        dto.setPredictedClass(2);
        dto.setConfidence(1.0);
        dto.setAnomalyScore(0.0);
        dto.setFinal(true);

        PredictionRecord wrapper = new PredictionRecord(dto);
        HostSecurityRecord updated = trustManager.evaluatePredictionAndUpdateTrust(wrapper);

        assertNotNull(updated);
        assertEquals(48.0f, updated.getTrustScore(), 0.001f, "Must deduct penalty once (80 - 32 = 48, not 16)");
        assertEquals(48.0f, realStore.getHostByMac(mac).getTrustScore(), 0.001f);
        assertEquals(48.0f, wrapper.getFinalTrust(), 0.001f, "PredictionRecord.finalTrust must equal persisted trust");
        assertEquals(32.0f, wrapper.getTrustPenalty(), 0.001f);
        assertEquals(0.8f, wrapper.getSeverityWeight(), 0.001f);
        assertEquals(PredictionStatus.TRUST_UPDATED, wrapper.getStatus());
        assertEquals(1, updated.getHistoricalAttacks().size(), "Must record exactly 1 AttackRecord");
        assertEquals(versionBefore + 1, updated.getVersion(), "Version must increment consistently (+1)");
        assertEquals(1, securityService.events.size(), "Must emit exactly 1 violation/trust event");
        assertEquals(SecurityEvent.Type.VIOLATION_DETECTED, securityService.events.get(0).type());
        assertEquals(1, auditService.entries.size(), "Must log exactly 1 violation audit entry");
        assertTrue(updated.getLastAttackDetected() > 0L);

        // Idempotent replay with identical predictionId must not re-penalize or emit duplicate events
        PredictionRecord replay = new PredictionRecord(dto);
        HostSecurityRecord replayed = trustManager.evaluatePredictionAndUpdateTrust(replay);
        assertEquals(48.0f, replayed.getTrustScore(), 0.001f);
        assertEquals(versionBefore + 1, replayed.getVersion());
        assertEquals(1, replayed.getHistoricalAttacks().size());
        assertEquals(1, securityService.events.size());
    }

    @Test
    public void test5_2_CleanHostBoundedRecoveryAndRestrictionGuards() throws Exception {
        String mac = "AA:BB:CC:00:11:02";
        long now = System.currentTimeMillis();
        HostSecurityRecord fresh = new HostSecurityRecord(mac, "10.10.10.52", now);
        realStore.putHost(HostKey.of(mac), fresh);

        // At creation t=0 (<60s), recovery is 0.0 and benign evaluation is a no-op
        assertEquals(0.0, recoveryPolicy.calculateRecovery(fresh), 0.001);

        PredictionRequestDto benignDto = new PredictionRequestDto();
        benignDto.setMac(mac);
        benignDto.setPrediction("BENIGN");
        benignDto.setPredictedClass(0);
        benignDto.setConfidence(0.99);
        benignDto.setAnomalyScore(0.0);
        benignDto.setFinal(true);

        long versionInitial = fresh.getVersion();
        long ltuInitial = fresh.getLastTrustUpdate();
        HostSecurityRecord same = trustManager.evaluatePredictionAndUpdateTrust(new PredictionRecord(benignDto));
        assertEquals(50.0f, same.getTrustScore(), 0.001f);
        assertEquals(versionInitial, same.getVersion());
        assertEquals(ltuInitial, same.getLastTrustUpdate());

        // Backdate lastTrustUpdate on clean host (lastAttackDetected == 0) by 61 seconds -> recovers +2.0
        setPrivateLong(same, "lastTrustUpdate", now - 61_000L);
        realStore.putHost(HostKey.of(mac), same);

        HostSecurityRecord recoveredClean = trustManager.evaluatePredictionAndUpdateTrust(new PredictionRecord(benignDto));
        assertNotNull(recoveredClean);
        assertEquals(52.0f, recoveredClean.getTrustScore(), 0.001f, "Clean host (lastAttack==0) must recover after 60s");
        assertTrue(recoveredClean.getLastTrustUpdate() > now - 61_000L);

        // Immediate repeat benign evaluation must NOT cause uncontrolled runaway increase
        HostSecurityRecord afterImmediateRepeat = trustManager.evaluatePredictionAndUpdateTrust(new PredictionRecord(benignDto));
        assertEquals(52.0f, afterImmediateRepeat.getTrustScore(), 0.001f);

        // Long idle clean window (10 hours) must be bounded by per-step cap (<= 10.0) and <= 100.0
        setPrivateLong(afterImmediateRepeat, "lastTrustUpdate", now - (10L * 3600_000L));
        double boundedRecovery = recoveryPolicy.calculateRecovery(afterImmediateRepeat);
        assertEquals(10.0, boundedRecovery, 0.001);

        // OFFLINE host must not recover
        HostSecurityRecord offline = afterImmediateRepeat.withStateTransition(SecurityState.OFFLINE, null);
        setPrivateLong(offline, "lastTrustUpdate", now - 120_000L);
        assertEquals(0.0, recoveryPolicy.calculateRecovery(offline), 0.001);

        // Manual policy must block recovery
        HostSecurityRecord manualPolicyRec = afterImmediateRepeat.withAssignedPolicy("POLICY_MANUAL_BLOCK");
        setPrivateLong(manualPolicyRec, "lastTrustUpdate", now - 120_000L);
        assertEquals(0.0, recoveryPolicy.calculateRecovery(manualPolicyRec), 0.001);

        // Active manual override on commandBus must block recovery inside TrustManagerImpl
        realStore.putHost(HostKey.of(mac), afterImmediateRepeat);
        setPrivateLong(afterImmediateRepeat, "lastTrustUpdate", now - 120_000L);
        realStore.putHost(HostKey.of(mac), afterImmediateRepeat);
        commandBus.manualOverrideMacs.add(mac);
        HostSecurityRecord blockedOverride = trustManager.evaluatePredictionAndUpdateTrust(new PredictionRecord(benignDto));
        assertEquals(52.0f, blockedOverride.getTrustScore(), 0.001f);
        commandBus.manualOverrideMacs.clear();

        // Recent attack blocks recovery until cooldown elapses
        setPrivateLong(afterImmediateRepeat, "lastAttackDetected", now - 10_000L);
        setPrivateLong(afterImmediateRepeat, "lastTrustUpdate", now - 120_000L);
        assertEquals(0.0, recoveryPolicy.calculateRecovery(afterImmediateRepeat), 0.001);
    }

    @Test
    public void test5_4_StateTransitionValidatorPermitsLegitimateRecoveryAndOffline() {
        assertTrue(StateTransitionValidator.isValidTransition(SecurityState.RATE_LIMITED, SecurityState.TRUSTED));
        assertTrue(StateTransitionValidator.isValidTransition(SecurityState.RATE_LIMITED, SecurityState.RECOVERING));
        assertTrue(StateTransitionValidator.isValidTransition(SecurityState.RATE_LIMITED, SecurityState.MONITORED));
        assertTrue(StateTransitionValidator.isValidTransition(SecurityState.RATE_LIMITED, SecurityState.ISOLATED));
        assertTrue(StateTransitionValidator.isValidTransition(SecurityState.RATE_LIMITED, SecurityState.BLOCKED));

        assertTrue(StateTransitionValidator.isValidTransition(SecurityState.OFFLINE, SecurityState.RATE_LIMITED));
        assertTrue(StateTransitionValidator.isValidTransition(SecurityState.OFFLINE, SecurityState.ISOLATED));
        assertTrue(StateTransitionValidator.isValidTransition(SecurityState.OFFLINE, SecurityState.BLOCKED));
        assertTrue(StateTransitionValidator.isValidTransition(SecurityState.OFFLINE, SecurityState.TRUSTED));

        assertFalse(StateTransitionValidator.isValidTransition(SecurityState.TRUSTED, SecurityState.UNKNOWN));
        assertFalse(StateTransitionValidator.isValidTransition(SecurityState.BLOCKED, SecurityState.LEARNING));
        assertFalse(StateTransitionValidator.isValidTransition(null, SecurityState.TRUSTED));
    }

    @Test
    public void test5_5_ApplyPolicyFalsePositivesAndVersionSemantics() {
        String mac = "AA:BB:CC:00:11:03";
        HostSecurityRecord rec = new HostSecurityRecord(mac, "10.10.10.53", System.currentTimeMillis());
        realStore.putHost(HostKey.of(mac), rec);

        // Initial apply transitions UNKNOWN -> TRUSTED (returns true, increments version)
        PolicyDecision initialTrust = new PolicyDecision(
                mac, "None", PolicyCatalog.DEFAULT_MONITORED_ID, SecurityState.TRUSTED,
                ActionProfile.ALLOW_NORMAL, null, "INITIAL", false, System.currentTimeMillis());
        long v0 = realStore.getHostByMac(mac).getVersion();
        assertTrue(realStore.applyPolicy(initialTrust));
        long v1 = realStore.getHostByMac(mac).getVersion();
        assertTrue(v1 > v0, "Successful applyPolicy must increment HostSecurityRecord version");

        // Unchanged re-application must return false and preserve version
        assertFalse(realStore.applyPolicy(initialTrust), "Unchanged decision must return false");
        assertEquals(v1, realStore.getHostByMac(mac).getVersion());

        // Illegal transition TRUSTED -> UNKNOWN (overrideCurrent=false) must return false and leave state/version intact
        PolicyDecision illegal = new PolicyDecision(
                mac, "None", PolicyCatalog.DEFAULT_MONITORED_ID, SecurityState.UNKNOWN,
                ActionProfile.ALLOW_NORMAL, null, "ILLEGAL", false, System.currentTimeMillis());
        assertFalse(realStore.applyPolicy(illegal), "Rejected transition must return false");
        HostSecurityRecord afterIllegal = realStore.getHostByMac(mac);
        assertEquals(SecurityState.TRUSTED, afterIllegal.getCurrentState());
        assertEquals(v1, afterIllegal.getVersion());

        // RATE_LIMITED -> TRUSTED succeeds cleanly (valid transition)
        PolicyDecision rateLimit = new PolicyDecision(
                mac, "None", PolicyCatalog.RATE_LIMIT_5MBPS_ID, SecurityState.RATE_LIMITED,
                ActionProfile.RATE_LIMIT_HIGH, null, "DOWNGRADE", false, System.currentTimeMillis());
        assertTrue(realStore.applyPolicy(rateLimit));
        assertEquals(SecurityState.RATE_LIMITED, realStore.getHostByMac(mac).getCurrentState());
        assertTrue(realStore.applyPolicy(initialTrust), "RATE_LIMITED -> TRUSTED recovery must succeed");
        assertEquals(SecurityState.TRUSTED, realStore.getHostByMac(mac).getCurrentState());

        // Unknown MAC returns false without throwing
        PolicyDecision missingHost = new PolicyDecision(
                "DE:AD:BE:EF:00:99", "None", PolicyCatalog.BLOCKED_ID, SecurityState.BLOCKED,
                ActionProfile.HARD_BLOCK, null, "MISSING", false, System.currentTimeMillis());
        assertFalse(realStore.applyPolicy(missingHost));
    }

    @Test
    public void test5_6_HysteresisBlocksOscillationAndRequiresSustainedEvidence() {
        String mac = "AA:BB:CC:00:11:04";
        HostSecurityRecord initial = new HostSecurityRecord(mac, "10.10.10.54", System.currentTimeMillis());
        realStore.putHost(HostKey.of(mac), initial);

        // Initial onboarding from UNKNOWN transitions immediately on trust=90.0 -> TRUSTED
        trustManager.updateScores(mac, 90.0f, 100.0f, 0.0f);
        assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(mac)));
        assertEquals(SecurityState.TRUSTED, realStore.getHostByMac(mac).getCurrentState());
        assertEquals(PolicyCatalog.DEFAULT_MONITORED_ID, realStore.getHostByMac(mac).getAssignedPolicyId());

        // Single noisy dip / oscillation around 80.0 boundary ([90, 79, 81, 79]) must NOT trigger transition
        trustManager.updateScores(mac, 79.0f, 100.0f, 0.0f);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(mac)),
                "Single noisy sample at 79.0 inside [78, 82] hysteresis band must not downgrade");
        trustManager.updateScores(mac, 81.0f, 100.0f, 0.0f);
        trustManager.updateScores(mac, 79.5f, 100.0f, 0.0f);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(mac)),
                "Boundary oscillation must not flap into RATE_LIMITED");
        assertEquals(SecurityState.TRUSTED, realStore.getHostByMac(mac).getCurrentState());

        // Three sustained samples strictly below 78.0 ([75, 74, 73]) must transition TRUSTED -> RATE_LIMITED
        trustManager.updateScores(mac, 75.0f, 95.0f, 5.0f);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(mac))); // 1 sustained
        trustManager.updateScores(mac, 74.0f, 95.0f, 5.0f);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(mac))); // 2 sustained
        trustManager.updateScores(mac, 73.0f, 95.0f, 5.0f);
        assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(mac)),
                "Three sustained samples < 78.0 must trigger transition to RATE_LIMITED");
        assertEquals(SecurityState.RATE_LIMITED, realStore.getHostByMac(mac).getCurrentState());

        // Upward recovery oscillation [81, 83, 81] around 80.0 must NOT prematurely restore TRUSTED
        trustManager.updateScores(mac, 81.0f, 95.0f, 5.0f);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(mac)));
        trustManager.updateScores(mac, 83.0f, 95.0f, 5.0f);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(mac)));
        trustManager.updateScores(mac, 81.5f, 95.0f, 5.0f);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(mac)));
        assertEquals(SecurityState.RATE_LIMITED, realStore.getHostByMac(mac).getCurrentState());

        // Three sustained samples strictly above 82.0 ([83, 84, 85]) restore RATE_LIMITED -> TRUSTED
        trustManager.updateScores(mac, 83.0f, 98.0f, 2.0f);
        trustManager.updateScores(mac, 84.0f, 99.0f, 1.0f);
        trustManager.updateScores(mac, 85.0f, 100.0f, 0.0f);
        assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(mac)),
                "Sustained recovery > 82.0 across 3 samples must transition RATE_LIMITED -> TRUSTED");
        assertEquals(SecurityState.TRUSTED, realStore.getHostByMac(mac).getCurrentState());
    }

    @Test
    public void test1b_1_ConcurrentSameAndDistinctPredictionIdsAreAtomic() throws Exception {
        String mac = "AA:BB:CC:00:11:10";
        HostSecurityRecord initial = new HostSecurityRecord(mac, "10.10.10.60", System.currentTimeMillis());
        realStore.putHost(HostKey.of(mac), initial);
        trustManager.updateScores(mac, 85.0f, 100.0f, 0.0f);
        trustManager.updateScores(mac, 85.0f, 100.0f, 0.0f);
        trustManager.updateScores(mac, 85.0f, 100.0f, 0.0f);

        auditService.clear();
        securityService.clearEvents();

        int threads = 8;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch ready = new CountDownLatch(threads);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<HostSecurityRecord>> futures = new ArrayList<>();
            List<PredictionRecord> wrappers = new ArrayList<>();
            for (int i = 0; i < threads; i++) {
                PredictionRequestDto dto = new PredictionRequestDto();
                dto.setPredictionId("pred-race-same-001");
                dto.setMac(mac);
                dto.setPrediction("DoS");
                dto.setPredictedClass(2); // severity=0.80, maxPenalty=40.0 -> delta=-32.0
                dto.setConfidence(1.0);
                dto.setAnomalyScore(0.0);
                dto.setFinal(true);
                PredictionRecord rec = new PredictionRecord(dto);
                predictionRepo.save(rec);
                wrappers.add(rec);

                futures.add(pool.submit((Callable<HostSecurityRecord>) () -> {
                    ready.countDown();
                    assertTrue(start.await(5, TimeUnit.SECONDS));
                    return trustManager.evaluatePredictionAndUpdateTrust(rec);
                }));
            }
            assertTrue(ready.await(5, TimeUnit.SECONDS));
            start.countDown();

            for (Future<HostSecurityRecord> f : futures) {
                HostSecurityRecord result = f.get(10, TimeUnit.SECONDS);
                assertNotNull(result);
            }

            HostSecurityRecord after = realStore.getHostByMac(mac);
            assertEquals(53.0f, after.getTrustScore(), 0.01f, "Duplicate concurrent predictionId must apply penalty strictly once");
            assertEquals(1, after.getHistoricalAttacks().size(), "Exactly one AttackRecord must be stored");
            assertEquals(1, auditService.entries.size(), "Exactly one violation AuditEntry must be emitted");
            assertEquals(1L, securityService.events.stream()
                    .filter(e -> e.type() == SecurityEvent.Type.VIOLATION_DETECTED).count(),
                    "Exactly one trust violation event must be emitted for duplicate concurrent predictions");

            // Now test distinct concurrent predictionIds against a second host (no global lock; both apply)
            String mac2 = "AA:BB:CC:00:11:11";
            realStore.putHost(HostKey.of(mac2), new HostSecurityRecord(mac2, "10.10.10.61", System.currentTimeMillis()));
            trustManager.updateScores(mac2, 90.0f, 100.0f, 0.0f);

            CountDownLatch ready2 = new CountDownLatch(2);
            CountDownLatch start2 = new CountDownLatch(1);
            PredictionRequestDto d1 = new PredictionRequestDto();
            d1.setPredictionId("pred-distinct-1");
            d1.setMac(mac2);
            d1.setPrediction("PortScan");
            d1.setPredictedClass(1); // severity=0.50, maxPenalty=20 -> delta=-10
            d1.setConfidence(1.0);
            d1.setAnomalyScore(0.0);
            d1.setFinal(true);

            PredictionRequestDto d2 = new PredictionRequestDto();
            d2.setPredictionId("pred-distinct-2");
            d2.setMac(mac2);
            d2.setPrediction("PortScan");
            d2.setPredictedClass(1);
            d2.setConfidence(1.0);
            d2.setAnomalyScore(0.0);
            d2.setFinal(true);

            PredictionRecord pr1 = new PredictionRecord(d1);
            PredictionRecord pr2 = new PredictionRecord(d2);
            Future<HostSecurityRecord> f1 = pool.submit(() -> { ready2.countDown(); start2.await(5, TimeUnit.SECONDS); return trustManager.evaluatePredictionAndUpdateTrust(pr1); });
            Future<HostSecurityRecord> f2 = pool.submit(() -> { ready2.countDown(); start2.await(5, TimeUnit.SECONDS); return trustManager.evaluatePredictionAndUpdateTrust(pr2); });
            assertTrue(ready2.await(5, TimeUnit.SECONDS));
            start2.countDown();
            f1.get(10, TimeUnit.SECONDS);
            f2.get(10, TimeUnit.SECONDS);

            HostSecurityRecord after2 = realStore.getHostByMac(mac2);
            assertEquals(70.0f, after2.getTrustScore(), 0.01f, "Distinct concurrent predictionIds must both apply (-10 each)");
            assertEquals(2, after2.getHistoricalAttacks().size());
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    public void test1b_2_InvalidPredictionIdsRejectedAndFailedClaimCleanedForRetry() {
        String mac = "AA:BB:CC:00:11:12";
        HostSecurityRecord initial = new HostSecurityRecord(mac, "10.10.10.62", System.currentTimeMillis());
        realStore.putHost(HostKey.of(mac), initial);
        trustManager.updateScores(mac, 80.0f, 100.0f, 0.0f);

        // Blank, malformed, and null attack predictionIds must all be REJECTED
        for (String badId : new String[]{"", "   ", "bad id with spaces", "bad$id", null}) {
            PredictionRequestDto bad = new PredictionRequestDto();
            bad.setPredictionId(badId);
            bad.setMac(mac);
            bad.setPrediction("DoS");
            bad.setPredictedClass(2);
            bad.setConfidence(0.95);
            bad.setFinal(true);
            PredictionRecord rec = new PredictionRecord(bad);
            assertNull(trustManager.evaluatePredictionAndUpdateTrust(rec));
            assertEquals(PredictionStatus.REJECTED, rec.getStatus(), "Must reject predictionId=" + badId);
        }
        assertEquals(80.0f, realStore.getHostByMac(mac).getTrustScore(), 0.01f);

        // Simulated transient store failure during claim must release in-flight claim so retry succeeds
        SecurityStoreService failingStore = (SecurityStoreService) java.lang.reflect.Proxy.newProxyInstance(
                SecurityStoreService.class.getClassLoader(),
                new Class<?>[]{SecurityStoreService.class},
                (proxy, method, args) -> {
                    if ("getHost".equals(method.getName())) {
                        HostSecurityRecord r = realStore.getHost((HostKey) args[0]);
                        return r;
                    }
                    if ("putHostIfVersionMatches".equals(method.getName()) || "updateTrust".equals(method.getName())) {
                        return method.getName().equals("putHostIfVersionMatches") ? false : null;
                    }
                    return method.invoke(realStore, args);
                });
        trustManager.storageService = failingStore;
        try {
            PredictionRequestDto retryDto = new PredictionRequestDto();
            retryDto.setPredictionId("pred-retryable-001");
            retryDto.setMac(mac);
            retryDto.setPrediction("PortScan");
            retryDto.setPredictedClass(1);
            retryDto.setConfidence(1.0);
            retryDto.setFinal(true);
            PredictionRecord firstTry = new PredictionRecord(retryDto);
            assertNull(trustManager.evaluatePredictionAndUpdateTrust(firstTry));
            assertEquals(PredictionStatus.FAILED, firstTry.getStatus());
        } finally {
            trustManager.storageService = realStore;
        }

        // Now retry same predictionId with healthy store — must succeed (not stuck in inFlight or processed)
        PredictionRequestDto retryDto2 = new PredictionRequestDto();
        retryDto2.setPredictionId("pred-retryable-001");
        retryDto2.setMac(mac);
        retryDto2.setPrediction("PortScan");
        retryDto2.setPredictedClass(1);
        retryDto2.setConfidence(1.0);
        retryDto2.setFinal(true);
        PredictionRecord secondTry = new PredictionRecord(retryDto2);
        HostSecurityRecord recovered = trustManager.evaluatePredictionAndUpdateTrust(secondTry);
        assertNotNull(recovered);
        assertEquals(PredictionStatus.TRUST_UPDATED, secondTry.getStatus());
        assertEquals(70.0f, recovered.getTrustScore(), 0.01f);
    }

    @Test
    public void test1b_3_EmergencyCriticalAttackBypassAndPrecedenceGuards() throws Exception {
        // 1. Confirmed critical DDoS attack -> immediate TRUSTED -> ISOLATED (bypasses 3-sample hysteresis)
        String macIso = "AA:BB:CC:00:11:13";
        realStore.putHost(HostKey.of(macIso), new HostSecurityRecord(macIso, "10.10.10.63", System.currentTimeMillis()));
        trustManager.updateScores(macIso, 85.0f, 100.0f, 0.0f);
        assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(macIso)));
        assertEquals(SecurityState.TRUSTED, realStore.getHostByMac(macIso).getCurrentState());

        PredictionRequestDto ddos = new PredictionRequestDto();
        ddos.setPredictionId("pred-crit-ddos-1");
        ddos.setMac(macIso);
        ddos.setPrediction("DDoS");
        ddos.setPredictedClass(3); // weight=1.0, maxPenalty=60 -> delta=-54 -> trust=31.0 (ISOLATED)
        ddos.setConfidence(0.90);
        ddos.setAnomalyScore(0.0);
        ddos.setFinal(true);
        PredictionRecord ddosRec = new PredictionRecord(ddos);
        predictionRepo.save(ddosRec);
        HostSecurityRecord afterDdos = trustManager.evaluatePredictionAndUpdateTrust(ddosRec);
        assertEquals(31.0f, afterDdos.getTrustScore(), 0.01f);
        assertEquals("CRITICAL", afterDdos.getHistoricalAttacks().get(0).getSeverity());
        assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(macIso)),
                "Validated CRITICAL DDoS attack must bypass 3-sample hysteresis into ISOLATED");
        assertEquals(SecurityState.ISOLATED, realStore.getHostByMac(macIso).getCurrentState());

        // 2. Confirmed critical Exfiltration attack -> immediate TRUSTED -> BLOCKED
        String macBlk = "AA:BB:CC:00:11:14";
        realStore.putHost(HostKey.of(macBlk), new HostSecurityRecord(macBlk, "10.10.10.64", System.currentTimeMillis()));
        trustManager.updateScores(macBlk, 85.0f, 100.0f, 0.0f);
        assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(macBlk)));
        assertEquals(SecurityState.TRUSTED, realStore.getHostByMac(macBlk).getCurrentState());

        PredictionRequestDto exfil = new PredictionRequestDto();
        exfil.setPredictionId("pred-crit-exfil-1");
        exfil.setMac(macBlk);
        exfil.setPrediction("Exfiltration");
        exfil.setPredictedClass(7); // weight=1.0, maxPenalty=80 -> delta=-72 -> trust=13.0 (BLOCKED)
        exfil.setConfidence(0.90);
        exfil.setAnomalyScore(0.0);
        exfil.setFinal(true);
        PredictionRecord exfilRec = new PredictionRecord(exfil);
        predictionRepo.save(exfilRec);
        HostSecurityRecord afterExfil = trustManager.evaluatePredictionAndUpdateTrust(exfilRec);
        assertEquals(13.0f, afterExfil.getTrustScore(), 0.01f);
        assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(macBlk)),
                "Validated CRITICAL Exfiltration attack must bypass 3-sample hysteresis into BLOCKED");
        assertEquals(SecurityState.BLOCKED, realStore.getHostByMac(macBlk).getCurrentState());

        // 3. Non-critical/borderline downward drop & transitions to RATE_LIMITED must still wait 3 samples
        String macNonCrit = "AA:BB:CC:00:11:15";
        realStore.putHost(HostKey.of(macNonCrit), new HostSecurityRecord(macNonCrit, "10.10.10.65", System.currentTimeMillis()));
        trustManager.updateScores(macNonCrit, 85.0f, 100.0f, 0.0f);
        assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(macNonCrit)));

        // Borderline confidence 0.74 (< 0.75) on DDoS (trust 85 -> 85 - 44.4 = 40.6 = ISOLATED) must NOT bypass hysteresis!
        PredictionRequestDto borderline = new PredictionRequestDto();
        borderline.setPredictionId("pred-borderline-ddos-1");
        borderline.setMac(macNonCrit);
        borderline.setPrediction("DDoS");
        borderline.setPredictedClass(3);
        borderline.setConfidence(0.74);
        borderline.setAnomalyScore(0.0);
        borderline.setFinal(true);
        PredictionRecord borderRec = new PredictionRecord(borderline);
        predictionRepo.save(borderRec);
        HostSecurityRecord afterBorder = trustManager.evaluatePredictionAndUpdateTrust(borderRec);
        assertEquals(40.6f, afterBorder.getTrustScore(), 0.1f);
        assertNotEquals("CRITICAL", afterBorder.getHistoricalAttacks().get(0).getSeverity());
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macNonCrit)),
                "Borderline confidence (0.74 < 0.75) must still wait for 3 sustained samples");
        assertEquals(SecurityState.TRUSTED, realStore.getHostByMac(macNonCrit).getCurrentState());

        // 4. Upward recovery from ISOLATED still requires 3 sustained samples above boundary
        trustManager.updateScores(macIso, 85.0f, 100.0f, 0.0f);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macIso)),
                "First high score after ISOLATED must NOT bypass upward recovery hysteresis");
        trustManager.updateScores(macIso, 85.0f, 100.0f, 0.0f);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macIso)));
        trustManager.updateScores(macIso, 85.0f, 100.0f, 0.0f);
        assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(macIso)));
        assertEquals(SecurityState.TRUSTED, realStore.getHostByMac(macIso).getCurrentState());

        // 5. Manual override precedence must NOT be overridden by emergency critical attack bypass
        String macManual = "AA:BB:CC:00:11:16";
        HostSecurityRecord manualRec = new HostSecurityRecord(macManual, "10.10.10.66", System.currentTimeMillis());
        realStore.putHost(HostKey.of(macManual), manualRec);
        trustManager.updateScores(macManual, 85.0f, 100.0f, 0.0f);
        policyEngine.evaluateAndApply(realStore.getHostByMac(macManual));
        realStore.applyPolicy(new PolicyDecision(
                macManual, "None", PolicyCatalog.RATE_LIMIT_5MBPS_ID, SecurityState.RATE_LIMITED,
                ActionProfile.RATE_LIMIT_HIGH, null, "Manual", false, System.currentTimeMillis()));
        Policy manualPolicy = new Policy(
                "POLICY_MANUAL_RATE_LIMIT", 1, SecurityState.RATE_LIMITED,
                ActionProfile.RATE_LIMIT_HIGH, null, 70.0f, 79.9f,
                System.currentTimeMillis(), "Manual override");
        realStore.putHost(HostKey.of(macManual), realStore.getHostByMac(macManual).withPolicy(manualPolicy, 1));
        commandBus.manualOverrideMacs.add(macManual);

        PredictionRequestDto critOnManual = new PredictionRequestDto();
        critOnManual.setPredictionId("pred-crit-manual-1");
        critOnManual.setMac(macManual);
        critOnManual.setPrediction("Exfiltration");
        critOnManual.setPredictedClass(7);
        critOnManual.setConfidence(0.95);
        critOnManual.setFinal(true);
        PredictionRecord critManRec = new PredictionRecord(critOnManual);
        predictionRepo.save(critManRec);
        trustManager.evaluatePredictionAndUpdateTrust(critManRec);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macManual)),
                "Active manual override must retain precedence over emergency bypass");
        assertEquals(SecurityState.RATE_LIMITED, realStore.getHostByMac(macManual).getCurrentState());

        // 6. Protected assets immunity must block enforcement/emergency downgrade
        String macProtected = "AA:BB:CC:00:11:17";
        realStore.putHost(HostKey.of(macProtected), new HostSecurityRecord(macProtected, "10.10.10.1", System.currentTimeMillis()));
        protectedRegistry.protectedMacs.add(macProtected);
        trustManager.updateScores(macProtected, 85.0f, 100.0f, 0.0f);

        PredictionRequestDto critOnProt = new PredictionRequestDto();
        critOnProt.setPredictionId("pred-crit-prot-1");
        critOnProt.setMac(macProtected);
        critOnProt.setPrediction("Exfiltration");
        critOnProt.setPredictedClass(7);
        critOnProt.setConfidence(0.99);
        critOnProt.setFinal(true);
        PredictionRecord critProtRec = new PredictionRecord(critOnProt);
        predictionRepo.save(critProtRec);
        trustManager.evaluatePredictionAndUpdateTrust(critProtRec);
        policyEngine.evaluateAndApply(realStore.getHostByMac(macProtected));
        HostSecurityRecord protAfter = realStore.getHostByMac(macProtected);
        assertNotEquals(SecurityState.ISOLATED, protAfter.getCurrentState());
        assertNotEquals(SecurityState.BLOCKED, protAfter.getCurrentState());
    }

    @Test
    public void test1c_1_CrossHostSamePredictionIdDoesNotBleedAndRepoNormalizesAndBounds() throws Exception {
        PredictionHistoryRepositoryImpl realRepo = new PredictionHistoryRepositoryImpl();
        trustManager.predictionHistoryRepo = realRepo;
        policyEngine.predictionHistoryRepo = realRepo;

        String macA = "AA:BB:CC:00:11:20";
        String macB = "AA:BB:CC:00:11:21";
        realStore.putHost(HostKey.of(macA), new HostSecurityRecord(macA, "10.10.10.70", System.currentTimeMillis()));
        realStore.putHost(HostKey.of(macB), new HostSecurityRecord(macB, "10.10.10.71", System.currentTimeMillis()));
        trustManager.updateScores(macA, 85.0f, 100.0f, 0.0f);
        trustManager.updateScores(macB, 85.0f, 100.0f, 0.0f);

        // 1. Concurrent evaluation of identical predictionId on TWO different hosts must not bleed or block
        PredictionRequestDto dtoA = new PredictionRequestDto();
        dtoA.setPredictionId("pred-shared-001");
        dtoA.setMac("  aa:bb:cc:00:11:20  "); // lowercase + spaces tests normalization too
        dtoA.setPrediction("DoS");
        dtoA.setPredictedClass(2); // delta=-32 -> 53.0f
        dtoA.setConfidence(1.0);
        dtoA.setAnomalyScore(0.0);
        dtoA.setFinal(true);

        PredictionRequestDto dtoB = new PredictionRequestDto();
        dtoB.setPredictionId("pred-shared-001");
        dtoB.setMac("  aa:bb:cc:00:11:21  ");
        dtoB.setPrediction("PortScan");
        dtoB.setPredictedClass(1); // delta=-10 -> 75.0f
        dtoB.setConfidence(1.0);
        dtoB.setAnomalyScore(0.0);
        dtoB.setFinal(true);

        PredictionRecord recA = new PredictionRecord(dtoA);
        PredictionRecord recB = new PredictionRecord(dtoB);
        realRepo.save(recA);
        realRepo.save(recA); // re-saving same reference must not create duplicate list entries
        realRepo.save(recB);

        assertEquals(1, realRepo.getByMac(macA).size());
        assertEquals(1, realRepo.getByMac("aa:bb:cc:00:11:20").size());
        assertTrue(realRepo.hasPredictionForMac(macA, "pred-shared-001"));
        assertTrue(realRepo.hasPredictionForMac(macB, "pred-shared-001"));
        assertFalse(realRepo.hasPredictionForMac("AA:BB:CC:00:11:29", "pred-shared-001"));

        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch ready = new CountDownLatch(2);
        CountDownLatch start = new CountDownLatch(1);
        try {
            Future<HostSecurityRecord> fa = pool.submit(() -> {
                ready.countDown();
                assertTrue(start.await(5, TimeUnit.SECONDS));
                return trustManager.evaluatePredictionAndUpdateTrust(recA);
            });
            Future<HostSecurityRecord> fb = pool.submit(() -> {
                ready.countDown();
                assertTrue(start.await(5, TimeUnit.SECONDS));
                return trustManager.evaluatePredictionAndUpdateTrust(recB);
            });
            assertTrue(ready.await(5, TimeUnit.SECONDS));
            start.countDown();
            HostSecurityRecord resA = fa.get(10, TimeUnit.SECONDS);
            HostSecurityRecord resB = fb.get(10, TimeUnit.SECONDS);
            assertNotNull(resA);
            assertNotNull(resB);
        } finally {
            pool.shutdownNow();
        }

        assertEquals(PredictionStatus.TRUST_UPDATED, recA.getStatus());
        assertEquals(PredictionStatus.TRUST_UPDATED, recB.getStatus());
        assertEquals(53.0f, realStore.getHostByMac(macA).getTrustScore(), 0.01f);
        assertEquals(75.0f, realStore.getHostByMac(macB).getTrustScore(), 0.01f);

        // Sequential same-host duplicate must report PredictionStatus.DUPLICATE and leave scores untouched
        PredictionRequestDto dupA = new PredictionRequestDto();
        dupA.setPredictionId("pred-shared-001");
        dupA.setMac(macA);
        dupA.setPrediction("DoS");
        dupA.setPredictedClass(2);
        dupA.setConfidence(1.0);
        dupA.setFinal(true);
        PredictionRecord dupRecA = new PredictionRecord(dupA);
        HostSecurityRecord dupResA = trustManager.evaluatePredictionAndUpdateTrust(dupRecA);
        assertNotNull(dupResA);
        assertEquals(PredictionStatus.DUPLICATE, dupRecA.getStatus());
        assertEquals(53.0f, realStore.getHostByMac(macA).getTrustScore(), 0.01f);

        // Same-host concurrent duplicates: exactly 1 TRUST_UPDATED, others DUPLICATE
        ExecutorService dupPool = Executors.newFixedThreadPool(4);
        CountDownLatch dupReady = new CountDownLatch(4);
        CountDownLatch dupStart = new CountDownLatch(1);
        List<PredictionRecord> concDupRecs = new ArrayList<>();
        List<Future<HostSecurityRecord>> concDupFutures = new ArrayList<>();
        try {
            for (int i = 0; i < 4; i++) {
                PredictionRequestDto d = new PredictionRequestDto();
                d.setPredictionId("pred-samehost-conc-1");
                d.setMac(macA);
                d.setPrediction("PortScan");
                d.setPredictedClass(1);
                d.setConfidence(1.0);
                d.setFinal(true);
                PredictionRecord r = new PredictionRecord(d);
                concDupRecs.add(r);
                concDupFutures.add(dupPool.submit(() -> {
                    dupReady.countDown();
                    assertTrue(dupStart.await(5, TimeUnit.SECONDS));
                    return trustManager.evaluatePredictionAndUpdateTrust(r);
                }));
            }
            assertTrue(dupReady.await(5, TimeUnit.SECONDS));
            dupStart.countDown();
            for (Future<HostSecurityRecord> f : concDupFutures) {
                assertNotNull(f.get(10, TimeUnit.SECONDS));
            }
            long winners = concDupRecs.stream().filter(r -> r.getStatus() == PredictionStatus.TRUST_UPDATED).count();
            long duplicates = concDupRecs.stream().filter(r -> r.getStatus() == PredictionStatus.DUPLICATE).count();
            assertEquals(1L, winners);
            assertEquals(3L, duplicates);
        } finally {
            dupPool.shutdownNow();
        }

        // 2. Bounded repository retention: per-MAC cap (256) and global tracked MAC eviction
        String capMac = "AA:BB:CC:00:99:01";
        for (int i = 0; i < 275; i++) {
            PredictionRequestDto item = new PredictionRequestDto();
            item.setPredictionId("cap-rec-" + i);
            item.setMac(i % 2 == 0 ? capMac.toLowerCase() : capMac);
            realRepo.save(new PredictionRecord(item));
        }
        List<PredictionRecord> capped = realRepo.getByMac(capMac);
        assertEquals(256, capped.size(), "Per-MAC history must be capped at 256 records");
        assertEquals("cap-rec-274", capped.get(capped.size() - 1).getPrediction().getPredictionId());

        PredictionHistoryRepositoryImpl boundedHostRepo = new PredictionHistoryRepositoryImpl();
        boundedHostRepo.maxTrackedMacs = 4;
        for (int i = 0; i < 6; i++) {
            PredictionRequestDto item = new PredictionRequestDto();
            item.setPredictionId("host-bound-" + i);
            item.setMac(String.format("AA:BB:CC:10:00:%02X", i));
            boundedHostRepo.save(new PredictionRecord(item));
        }
        assertEquals(4, boundedHostRepo.getAll().size(), "Tracked MAC count must remain bounded");
        assertTrue(boundedHostRepo.getByMac("AA:BB:CC:10:00:00").isEmpty());
        assertFalse(boundedHostRepo.getByMac("aa:bb:cc:10:00:05").isEmpty());
    }

    @Test
    public void test1c_2_ConcurrentClaimTimeoutAndInterruptDoNotCauseDoublePenalty() throws Exception {
        String mac = "AA:BB:CC:00:11:22";
        HostSecurityRecord initial = new HostSecurityRecord(mac, "10.10.10.72", System.currentTimeMillis());
        realStore.putHost(HostKey.of(mac), initial);
        trustManager.updateScores(mac, 85.0f, 100.0f, 0.0f);

        CountDownLatch leaderEnteredStore = new CountDownLatch(1);
        CountDownLatch allowLeaderProceed = new CountDownLatch(1);

        SecurityStoreService blockingStore = (SecurityStoreService) java.lang.reflect.Proxy.newProxyInstance(
                SecurityStoreService.class.getClassLoader(),
                new Class<?>[]{SecurityStoreService.class},
                (proxy, method, args) -> {
                    if ("putHostIfVersionMatches".equals(method.getName())) {
                        leaderEnteredStore.countDown();
                        assertTrue(allowLeaderProceed.await(5, TimeUnit.SECONDS));
                    }
                    return method.invoke(realStore, args);
                });

        long prevTimeoutMs = trustManager.inFlightClaimTimeoutMs;
        trustManager.storageService = blockingStore;
        trustManager.inFlightClaimTimeoutMs = 120L;
        ExecutorService pool = Executors.newFixedThreadPool(3);
        try {
            PredictionRequestDto dLeader = new PredictionRequestDto();
            dLeader.setPredictionId("pred-timeout-001");
            dLeader.setMac(mac);
            dLeader.setPrediction("PortScan");
            dLeader.setPredictedClass(1);
            dLeader.setConfidence(1.0);
            dLeader.setFinal(true);
            PredictionRecord leaderRec = new PredictionRecord(dLeader);

            Future<HostSecurityRecord> leaderFuture = pool.submit(() ->
                    trustManager.evaluatePredictionAndUpdateTrust(leaderRec));
            assertTrue(leaderEnteredStore.await(5, TimeUnit.SECONDS));

            // Follower 1 hits in-flight claim timeout while leader is stalled -> TIMED_OUT (no double claim)
            PredictionRequestDto dFollowerTimeout = new PredictionRequestDto();
            dFollowerTimeout.setPredictionId("pred-timeout-001");
            dFollowerTimeout.setMac(mac);
            dFollowerTimeout.setPrediction("PortScan");
            dFollowerTimeout.setPredictedClass(1);
            dFollowerTimeout.setConfidence(1.0);
            dFollowerTimeout.setFinal(true);
            PredictionRecord timeoutRec = new PredictionRecord(dFollowerTimeout);
            HostSecurityRecord timeoutRes = trustManager.evaluatePredictionAndUpdateTrust(timeoutRec);
            assertNull(timeoutRes);
            assertEquals(PredictionStatus.TIMED_OUT, timeoutRec.getStatus());

            // Follower 2 interrupted while waiting -> TIMED_OUT and interrupt flag restored
            trustManager.inFlightClaimTimeoutMs = 3000L;
            PredictionRequestDto dFollowerInterrupt = new PredictionRequestDto();
            dFollowerInterrupt.setPredictionId("pred-timeout-001");
            dFollowerInterrupt.setMac(mac);
            dFollowerInterrupt.setPrediction("PortScan");
            dFollowerInterrupt.setPredictedClass(1);
            dFollowerInterrupt.setConfidence(1.0);
            dFollowerInterrupt.setFinal(true);
            PredictionRecord interruptRec = new PredictionRecord(dFollowerInterrupt);

            final boolean[] interruptedPreserved = new boolean[]{false};
            CountDownLatch interruptThreadStarted = new CountDownLatch(1);
            Thread interruptThread = new Thread(() -> {
                interruptThreadStarted.countDown();
                HostSecurityRecord res = trustManager.evaluatePredictionAndUpdateTrust(interruptRec);
                assertNull(res);
                interruptedPreserved[0] = Thread.currentThread().isInterrupted();
            });
            interruptThread.start();
            assertTrue(interruptThreadStarted.await(5, TimeUnit.SECONDS));
            Thread.sleep(60L);
            interruptThread.interrupt();
            interruptThread.join(5000L);
            assertFalse(interruptThread.isAlive());
            assertTrue(interruptedPreserved[0], "Thread interrupt status must be preserved on InterruptedException");
            assertEquals(PredictionStatus.TIMED_OUT, interruptRec.getStatus());

            // Release leader -> commits once (85 - 10 = 75), no double penalty
            allowLeaderProceed.countDown();
            HostSecurityRecord leaderRes = leaderFuture.get(10, TimeUnit.SECONDS);
            assertNotNull(leaderRes);
            assertEquals(PredictionStatus.TRUST_UPDATED, leaderRec.getStatus());
            assertEquals(75.0f, realStore.getHostByMac(mac).getTrustScore(), 0.01f);
            assertEquals(1, realStore.getHostByMac(mac).getHistoricalAttacks().size());

            // Subsequent retry after timed-out attempts must hit processed idempotency -> DUPLICATE, zero extra penalty
            PredictionRequestDto dRetry = new PredictionRequestDto();
            dRetry.setPredictionId("pred-timeout-001");
            dRetry.setMac(mac);
            dRetry.setPrediction("PortScan");
            dRetry.setPredictedClass(1);
            dRetry.setConfidence(1.0);
            dRetry.setFinal(true);
            PredictionRecord retryRec = new PredictionRecord(dRetry);
            HostSecurityRecord retryRes = trustManager.evaluatePredictionAndUpdateTrust(retryRec);
            assertNotNull(retryRes);
            assertEquals(PredictionStatus.DUPLICATE, retryRec.getStatus());
            assertEquals(75.0f, realStore.getHostByMac(mac).getTrustScore(), 0.01f);
            assertEquals(1, realStore.getHostByMac(mac).getHistoricalAttacks().size());
        } finally {
            allowLeaderProceed.countDown();
            pool.shutdownNow();
            trustManager.storageService = realStore;
            trustManager.inFlightClaimTimeoutMs = prevTimeoutMs;
        }
    }

    @Test
    public void test1c_3_EmergencyCriticalAttackBypassStrictlyFailClosed() throws Exception {
        PredictionHistoryRepositoryImpl realRepo = new PredictionHistoryRepositoryImpl();
        long now = System.currentTimeMillis();

        // Helper setup per scenario: fresh TRUSTED host with 1 sample in BLOCKED range (13.0) + CRITICAL AttackRecord
        // Using distinct host MACs ensures each check evaluates sample #1 without accumulating 3 hysteresis samples.
        java.util.function.BiFunction<String, Long, HostSecurityRecord> makeCriticalHost = (mac, attackTs) -> {
            realStore.putHost(HostKey.of(mac), new HostSecurityRecord(mac, "10.10.10.75", now - 10_000L));
            trustManager.updateScores(mac, 85.0f, 100.0f, 0.0f);
            assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(mac)));
            HostSecurityRecord cur = realStore.getHostByMac(mac);
            assertEquals(SecurityState.TRUSTED, cur.getCurrentState());
            org.sdnsentinel.security.model.AttackRecord critAttack =
                    new org.sdnsentinel.security.model.AttackRecord("Exfiltration", "CRITICAL", "Test crit", -72.0f, attackTs);
            HostSecurityRecord updated = cur.withAttackEvaluation(13.0f, 20.0f, 80.0f, critAttack);
            realStore.putHost(HostKey.of(mac), updated);
            return updated;
        };

        // 1. Null predictionHistoryRepo -> must FAIL-CLOSED
        String macNullRepo = "AA:BB:CC:00:12:01";
        makeCriticalHost.apply(macNullRepo, now + 50L);
        policyEngine.predictionHistoryRepo = null;
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macNullRepo)),
                "Missing predictionHistoryRepo must fail closed");
        assertEquals(SecurityState.TRUSTED, realStore.getHostByMac(macNullRepo).getCurrentState());

        // 2. Empty prediction history -> must FAIL-CLOSED
        policyEngine.predictionHistoryRepo = realRepo;
        String macEmpty = "AA:BB:CC:00:12:02";
        makeCriticalHost.apply(macEmpty, now + 50L);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macEmpty)),
                "Empty prediction history must fail closed");

        // 3. Stale prediction (>60_000ms away from attack timestamp) -> must FAIL-CLOSED
        String macStale = "AA:BB:CC:00:12:03";
        makeCriticalHost.apply(macStale, now + 120_000L);
        PredictionRequestDto staleDto = new PredictionRequestDto();
        staleDto.setPredictionId("pred-failclosed-stale");
        staleDto.setMac(macStale.toLowerCase());
        staleDto.setPrediction("Exfiltration");
        staleDto.setPredictedClass(7);
        staleDto.setConfidence(0.95);
        staleDto.setFinal(true);
        PredictionRecord staleRec = new PredictionRecord(staleDto);
        staleRec.setStatus(PredictionStatus.TRUST_UPDATED);
        staleRec.setSeverityWeight(1.0f);
        realRepo.save(staleRec);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macStale)),
                "Stale prediction outside 60s window must fail closed");

        // 4. Non-final prediction -> FAIL-CLOSED
        String macNonFinal = "AA:BB:CC:00:12:04";
        makeCriticalHost.apply(macNonFinal, System.currentTimeMillis() + 50L);
        PredictionRequestDto nonFinalDto = new PredictionRequestDto();
        nonFinalDto.setPredictionId("pred-failclosed-nonfinal");
        nonFinalDto.setMac(macNonFinal);
        nonFinalDto.setPrediction("Exfiltration");
        nonFinalDto.setPredictedClass(7);
        nonFinalDto.setConfidence(0.95);
        nonFinalDto.setFinal(false);
        PredictionRecord nonFinalRec = new PredictionRecord(nonFinalDto);
        nonFinalRec.setStatus(PredictionStatus.TRUST_UPDATED);
        nonFinalRec.setSeverityWeight(1.0f);
        realRepo.save(nonFinalRec);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macNonFinal)),
                "Non-final prediction must fail closed");

        // 5. Non-TRUST_UPDATED status (DUPLICATE, FAILED, TIMED_OUT, REJECTED, RECEIVED) -> FAIL-CLOSED
        PredictionStatus[] badStatuses = new PredictionStatus[]{
                PredictionStatus.DUPLICATE, PredictionStatus.FAILED, PredictionStatus.TIMED_OUT,
                PredictionStatus.REJECTED, PredictionStatus.RECEIVED};
        for (int i = 0; i < badStatuses.length; i++) {
            PredictionStatus badStatus = badStatuses[i];
            String macStatus = String.format("AA:BB:CC:00:13:%02X", i + 1);
            makeCriticalHost.apply(macStatus, System.currentTimeMillis() + 50L);
            PredictionRequestDto sDto = new PredictionRequestDto();
            sDto.setPredictionId("pred-bad-status-" + badStatus.name());
            sDto.setMac(macStatus);
            sDto.setPrediction("Exfiltration");
            sDto.setPredictedClass(7);
            sDto.setConfidence(0.95);
            sDto.setFinal(true);
            PredictionRecord sRec = new PredictionRecord(sDto);
            sRec.setStatus(badStatus);
            sRec.setSeverityWeight(1.0f);
            realRepo.save(sRec);
            assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macStatus)),
                    "Non-TRUST_UPDATED status " + badStatus + " must fail closed");
        }

        // 6. Confidence below 0.75 -> FAIL-CLOSED
        String macLowConf = "AA:BB:CC:00:12:06";
        makeCriticalHost.apply(macLowConf, System.currentTimeMillis() + 50L);
        PredictionRequestDto lowConfDto = new PredictionRequestDto();
        lowConfDto.setPredictionId("pred-low-conf");
        lowConfDto.setMac(macLowConf);
        lowConfDto.setPrediction("Exfiltration");
        lowConfDto.setPredictedClass(7);
        lowConfDto.setConfidence(0.749);
        lowConfDto.setFinal(true);
        PredictionRecord lowConfRec = new PredictionRecord(lowConfDto);
        lowConfRec.setStatus(PredictionStatus.TRUST_UPDATED);
        lowConfRec.setSeverityWeight(1.0f);
        realRepo.save(lowConfRec);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macLowConf)));

        // 7. SeverityWeight 0.0f (unset) or < 0.80f -> FAIL-CLOSED
        String macZeroW = "AA:BB:CC:00:12:07";
        makeCriticalHost.apply(macZeroW, System.currentTimeMillis() + 50L);
        PredictionRequestDto zeroWDto = new PredictionRequestDto();
        zeroWDto.setPredictionId("pred-zero-weight");
        zeroWDto.setMac(macZeroW);
        zeroWDto.setPrediction("Exfiltration");
        zeroWDto.setPredictedClass(7);
        zeroWDto.setConfidence(0.95);
        zeroWDto.setFinal(true);
        PredictionRecord zeroWRec = new PredictionRecord(zeroWDto);
        zeroWRec.setStatus(PredictionStatus.TRUST_UPDATED);
        zeroWRec.setSeverityWeight(0.0f);
        realRepo.save(zeroWRec);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macZeroW)),
                "severityWeight=0.0f must fail closed");

        String macLowW = "AA:BB:CC:00:12:08";
        makeCriticalHost.apply(macLowW, System.currentTimeMillis() + 50L);
        PredictionRequestDto lowWDto = new PredictionRequestDto();
        lowWDto.setPredictionId("pred-low-weight");
        lowWDto.setMac(macLowW);
        lowWDto.setPrediction("Exfiltration");
        lowWDto.setPredictedClass(7);
        lowWDto.setConfidence(0.95);
        lowWDto.setFinal(true);
        PredictionRecord lowWRec = new PredictionRecord(lowWDto);
        lowWRec.setStatus(PredictionStatus.TRUST_UPDATED);
        lowWRec.setSeverityWeight(0.79f);
        realRepo.save(lowWRec);
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macLowW)),
                "severityWeight<0.80f must fail closed");

        // 8. Class 2 DoS dropping only to RATE_LIMITED must NOT bypass hysteresis
        String macRate = "AA:BB:CC:00:12:09";
        realStore.putHost(HostKey.of(macRate), new HostSecurityRecord(macRate, "10.10.10.76", now));
        trustManager.updateScores(macRate, 85.0f, 100.0f, 0.0f);
        assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(macRate)));
        PredictionRequestDto dosDto = new PredictionRequestDto();
        dosDto.setPredictionId("pred-dos-ratelimit-1");
        dosDto.setMac(macRate);
        dosDto.setPrediction("DoS");
        dosDto.setPredictedClass(2);
        dosDto.setConfidence(1.0);
        dosDto.setFinal(true);
        PredictionRecord dosRec = new PredictionRecord(dosDto);
        dosRec.setStatus(PredictionStatus.TRUST_UPDATED);
        dosRec.setSeverityWeight(0.80f);
        realRepo.save(dosRec);
        HostSecurityRecord rateHost = realStore.getHostByMac(macRate);
        long rTs = System.currentTimeMillis() + 50L;
        realStore.putHost(HostKey.of(macRate), rateHost.withAttackEvaluation(
                53.0f, 60.0f, 40.0f,
                new org.sdnsentinel.security.model.AttackRecord("DoS", "CRITICAL", "DoS", -32.0f, rTs)));
        assertFalse(policyEngine.evaluateAndApply(realStore.getHostByMac(macRate)),
                "Target RATE_LIMITED must never bypass 3-sample hysteresis");

        // 9. Exact threshold corroboration (lowercase stored MAC, TRUST_UPDATED, final, class>0, conf=0.75, weight=0.80f) -> BYPASSES
        String macPass = "AA:BB:CC:00:12:0A";
        makeCriticalHost.apply(macPass, System.currentTimeMillis() + 50L);
        PredictionRequestDto passDto = new PredictionRequestDto();
        passDto.setPredictionId("pred-pass-exact-1");
        passDto.setMac(macPass.toLowerCase());
        passDto.setPrediction("Exfiltration");
        passDto.setPredictedClass(7);
        passDto.setConfidence(0.75);
        passDto.setFinal(true);
        PredictionRecord passRec = new PredictionRecord(passDto);
        passRec.setStatus(PredictionStatus.TRUST_UPDATED);
        passRec.setSeverityWeight(0.80f);
        realRepo.save(passRec);
        assertTrue(policyEngine.evaluateAndApply(realStore.getHostByMac(macPass)),
                "Valid corroborated critical prediction must allow immediate bypass to BLOCKED");
        assertEquals(SecurityState.BLOCKED, realStore.getHostByMac(macPass).getCurrentState());
    }

    private static void setPrivateLong(HostSecurityRecord target, String fieldName, long value) throws Exception {
        Field f = HostSecurityRecord.class.getDeclaredField(fieldName);
        f.setAccessible(true);
        f.set(target, value);
    }

    // --- Minimal In-Memory Test Doubles ---

    private static class InMemoryConsistentMap<K, V> implements ConsistentMap<K, V> {
        private final Map<K, Versioned<V>> store = new ConcurrentHashMap<>();
        private long globalVersion = 1L;

        @Override public int size() { return store.size(); }
        @Override public boolean isEmpty() { return store.isEmpty(); }
        @Override public boolean containsKey(K key) { return store.containsKey(key); }
        @Override public boolean containsValue(V value) { return false; }
        @Override public Versioned<V> get(K key) { return store.get(key); }
        @Override public Versioned<V> getOrDefault(K key, V defaultValue) { return store.getOrDefault(key, new Versioned<>(defaultValue, 0)); }

        @Override
        public synchronized Versioned<V> computeIfPresent(K key, BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            Versioned<V> cur = store.get(key);
            if (cur == null || cur.value() == null) return null;
            V next = remappingFunction.apply(key, cur.value());
            if (next == null) {
                store.remove(key);
                return null;
            }
            Versioned<V> ver = (next == cur.value()) ? cur : new Versioned<>(next, ++globalVersion);
            store.put(key, ver);
            return ver;
        }

        @Override
        public synchronized Versioned<V> compute(K key, BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            Versioned<V> cur = store.get(key);
            V next = remappingFunction.apply(key, cur != null ? cur.value() : null);
            if (next == null) {
                store.remove(key);
                return null;
            }
            Versioned<V> ver = new Versioned<>(next, ++globalVersion);
            store.put(key, ver);
            return ver;
        }

        @Override
        public synchronized Versioned<V> computeIf(K key, Predicate<? super V> condition, BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            return compute(key, remappingFunction);
        }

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

        @Override
        public synchronized Versioned<V> putIfAbsent(K key, V value) {
            Versioned<V> cur = store.get(key);
            if (cur == null) {
                store.put(key, new Versioned<>(value, ++globalVersion));
                return null;
            }
            return cur;
        }

        @Override public synchronized boolean remove(K key, V value) { return false; }
        @Override public synchronized boolean remove(K key, long version) {
            Versioned<V> cur = store.get(key);
            if (cur != null && cur.version() == version) {
                store.remove(key);
                return true;
            }
            return false;
        }

        @Override
        public synchronized Versioned<V> computeIfAbsent(K key, Function<? super K, ? extends V> mappingFunction) {
            Versioned<V> cur = store.get(key);
            if (cur == null || cur.value() == null) {
                V val = mappingFunction.apply(key);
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
        @Override
        public synchronized boolean replace(K key, V oldValue, V newValue) {
            Versioned<V> cur = store.get(key);
            if (cur != null && Objects.equals(cur.value(), oldValue)) {
                store.put(key, new Versioned<>(newValue, ++globalVersion));
                return true;
            }
            return false;
        }

        @Override
        public synchronized boolean replace(K key, long oldVersion, V newValue) {
            Versioned<V> cur = store.get(key);
            if (cur != null && cur.version() == oldVersion) {
                store.put(key, new Versioned<>(newValue, ++globalVersion));
                return true;
            }
            return false;
        }

        @Override
        public Map<K, V> asJavaMap() {
            Map<K, V> map = new HashMap<>();
            store.forEach((k, v) -> {
                if (v != null && v.value() != null) map.put(k, v.value());
            });
            return map;
        }

        @Override public void addListener(MapEventListener<K, V> listener, Executor executor) {}
        @Override public void addListener(MapEventListener<K, V> listener) {}
        @Override public void removeListener(MapEventListener<K, V> listener) {}
        @Override public String name() { return "mock-hosts"; }
        @Override public DistributedPrimitive.Type primitiveType() { return DistributedPrimitive.Type.CONSISTENT_MAP; }
        @Override public Iterator<Map.Entry<K, Versioned<V>>> iterator() { return store.entrySet().iterator(); }
    }

    private static class InMemoryAuditService implements AuditService {
        final List<AuditEntry> entries = Collections.synchronizedList(new ArrayList<>());

        @Override public void logAudit(AuditEntry entry) { if (entry != null) entries.add(entry); }
        @Override public List<AuditEntry> getRecentAuditEntries(int limit) { return new ArrayList<>(entries); }
        @Override public List<AuditEntry> getAuditEntriesByMac(String mac) { return Collections.emptyList(); }
        @Override public List<AuditEntry> getAuditEntriesByCorrelationId(String correlationId) { return Collections.emptyList(); }
        void clear() { entries.clear(); }
    }

    private static class InMemorySecurityService implements SecurityService {
        final List<SecurityEvent> events = new CopyOnWriteArrayList<>();

        @Override public void addListener(SecurityListener listener) {}
        @Override public void removeListener(SecurityListener listener) {}
        @Override public org.sdnsentinel.security.model.EnforcementResponse submitEnforcement(org.sdnsentinel.security.model.EnforcementRequest request) { return null; }
        @Override public HostSecurityRecord getHostRecord(String mac) { return null; }
        @Override public List<HostSecurityRecord> getAllHostRecords() { return Collections.emptyList(); }
        @Override public boolean clearHostEnforcement(String mac) { return false; }
        @Override public int clearAllEnforcements() { return 0; }
        @Override public void publish(SecurityEvent event) { if (event != null) events.add(event); }
        void clearEvents() { events.clear(); }
    }

    private static class InMemoryPredictionRepo implements PredictionHistoryRepository {
        final Map<String, List<PredictionRecord>> byMac = new ConcurrentHashMap<>();

        @Override
        public void save(PredictionRecord record) {
            if (record == null || record.getPrediction() == null || record.getPrediction().getMac() == null) return;
            String mac = record.getPrediction().getMac().trim().toUpperCase();
            byMac.computeIfAbsent(mac, k -> Collections.synchronizedList(new ArrayList<>())).add(record);
        }

        @Override public List<PredictionRecord> getByMac(String mac) {
            return mac == null ? Collections.emptyList() : byMac.getOrDefault(mac.trim().toUpperCase(), Collections.emptyList());
        }
        @Override public List<PredictionRecord> getAll() { return Collections.emptyList(); }
        @Override public boolean hasPrediction(String predictionId) { return false; }
        @Override public boolean hasSequence(String collectorId, long sequenceNumber) { return false; }
    }

    private static class StubProtectedAssetsRegistry implements ProtectedAssetsRegistryService {
        final Set<String> protectedMacs = new HashSet<>();

        @Override public void registerAsset(ProtectedAsset asset) {}
        @Override public boolean removeAsset(String assetId) { return false; }
        @Override public ProtectedAsset getAsset(String assetId) { return null; }
        @Override public ProtectedAsset getAssetByMac(String macAddress, String vlanId) { return null; }
        @Override public boolean isProtected(String macAddress, String vlanId) {
            return macAddress != null && protectedMacs.contains(macAddress.trim().toUpperCase());
        }
        @Override public boolean isProtectedIp(String ipAddress) { return false; }
        @Override public Set<ProtectedAsset> getAssetsByType(AssetType type) { return Collections.emptySet(); }
        @Override public Set<ProtectedAsset> getAllAssets() { return Collections.emptySet(); }
        @Override public org.sdnsentinel.security.model.ReloadResult reloadFromConfiguration() { return org.sdnsentinel.security.model.ReloadResult.success(0, Collections.emptyList(), 1L); }
        @Override public String runAcceptanceTests() { return "OK"; }
        @Override public org.sdnsentinel.security.model.RegistryState getRegistryState() { return org.sdnsentinel.security.model.RegistryState.READY; }
    }

    private static class StubCommandBus implements EnforcementCommandBus {
        final Set<String> manualOverrideMacs = new HashSet<>();

        @Override public String submitCommand(HostSecurityRecord host, PolicyDecision decision, String correlationId) { return "TX"; }
        @Override public boolean dispatchContext(org.sdnsentinel.security.model.EnforcementContext context) { return true; }
        @Override public boolean isDuplicateCommand(String mac, String policyId) { return false; }
        @Override public org.sdnsentinel.security.model.EnforcementContext getContext(String executionId) { return null; }
        @Override public int retryPendingCommands() { return 0; }
        @Override public boolean hasActiveManualOverride(String mac) {
            return mac != null && manualOverrideMacs.contains(mac.trim().toUpperCase());
        }
    }
}
