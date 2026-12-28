package org.sdnsentinel.security.impl;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.model.AttackRecord;
import org.sdnsentinel.security.model.AuditEntry;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.SecurityStoreService;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.Assert.*;

/**
 * Targeted Multi-Dimension Unit & Integration Test Suite for {@link TrustManagerImpl}.
 * <p>
 * Enforces strict verification across all 8 mandatory dimensions defined in Section 13.6 of the
 * SDN Sentinel Sprint 1 Implementation Protocol.
 */
public class TrustManagerImplTest {

    private TrustManagerImpl trustManager;
    private MockSecurityStoreService mockStore;
    private MockAuditService mockAudit;
    private MockSecurityService mockSecurityService;

    @Before
    public void setUp() {
        mockStore = new MockSecurityStoreService();
        mockAudit = new MockAuditService();
        mockSecurityService = new MockSecurityService();

        trustManager = new TrustManagerImpl();
        trustManager.storageService = mockStore;
        trustManager.auditService = mockAudit;
        trustManager.securityService = mockSecurityService;
        trustManager.activate();
    }

    @After
    public void tearDown() {
        if (trustManager != null) {
            trustManager.deactivate();
        }
        mockStore.clear();
        mockAudit.clear();
        mockSecurityService.clear();
    }

    // ==========================================================================
    // Dimension 1: Constructor & Injection Validation
    // ==========================================================================

    @Test
    public void testDimension1_ConstructorAndInjectionValidation() {
        System.out.println("=== Dimension 1: Constructor & Injection Validation ===");
        TrustManagerImpl raw = new TrustManagerImpl();
        try {
            raw.activate();
            fail("activate() should throw IllegalStateException when references are missing");
        } catch (IllegalStateException e) {
            assertEquals("Mandatory dependencies missing", e.getMessage());
        }

        // Verify that optional securityService being null does not prevent activation
        TrustManagerImpl noSecurityService = new TrustManagerImpl();
        noSecurityService.storageService = mockStore;
        noSecurityService.auditService = mockAudit;
        noSecurityService.activate(); // Should not throw
        noSecurityService.deactivate();

        System.out.println("[PASS] Dimension 1 verified: activate() enforces mandatory reference injection.");
    }

    // ==========================================================================
    // Dimension 2: Normal / Happy Path Execution
    // ==========================================================================

    @Test
    public void testDimension2_HappyPathScoreUpdate() {
        System.out.println("=== Dimension 2: Happy Path Score Update ===");
        String mac = "00:11:22:33:44:55";
        HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0.1", System.currentTimeMillis());
        mockStore.putHost(HostKey.of(mac), record);

        HostSecurityRecord updated = trustManager.updateScores(mac, 85.0f, 90.0f, 15.0f);
        assertNotNull("Updated record should not be null", updated);
        assertEquals(85.0f, updated.getTrustScore(), 0.001f);
        assertEquals(90.0f, updated.getBehaviourScore(), 0.001f);
        assertEquals(15.0f, updated.getRiskScore(), 0.001f);
        assertEquals(2L, updated.getVersion());

        // Verify stored in backend
        HostSecurityRecord fetched = mockStore.getHostByMac(mac);
        assertNotNull(fetched);
        assertEquals(85.0f, fetched.getTrustScore(), 0.001f);

        System.out.println("[PASS] Dimension 2 verified: score updates delegate cleanly to SecurityStore and increment version.");
    }

    // ==========================================================================
    // Dimension 3: Edge Case Boundary Violations & Clamping
    // ==========================================================================

    @Test
    public void testDimension3_ClampingAndBoundaryScores() {
        System.out.println("=== Dimension 3: Clamping and Boundary Scores ===");
        String mac = "AA:AA:AA:AA:AA:AA";
        HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0.2", System.currentTimeMillis());
        mockStore.putHost(HostKey.of(mac), record);

        // Pass out-of-bounds scores (-50.0f and +200.0f)
        HostSecurityRecord clamped = trustManager.updateScores(mac, -50.0f, 200.0f, -10.0f);
        assertNotNull(clamped);
        assertEquals("Trust score should be clamped to 0.0f", 0.0f, clamped.getTrustScore(), 0.001f);
        assertEquals("Behaviour score should be clamped to 100.0f", 100.0f, clamped.getBehaviourScore(), 0.001f);
        assertEquals("Risk score should be clamped to 0.0f", 0.0f, clamped.getRiskScore(), 0.001f);

        System.out.println("[PASS] Dimension 3 verified: out-of-bounds input scores are clamped cleanly to [0.0, 100.0].");
    }

    // ==========================================================================
    // Dimension 4: Null / Invalid Input Resistance
    // ==========================================================================

    @Test
    public void testDimension4_InvalidInputsThrowIllegalArgumentException() {
        System.out.println("=== Dimension 4: Null / Invalid Input Resistance ===");
        try {
            trustManager.updateScores(null, 50.0f, 50.0f, 50.0f);
            fail("null MAC should throw IllegalArgumentException");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("MAC address cannot be null"));
        }

        try {
            trustManager.updateScores("  ", 50.0f, 50.0f, 50.0f);
            fail("empty MAC should throw IllegalArgumentException");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("MAC address cannot be null or empty"));
        }

        try {
            trustManager.updateScores("00:11:22:33:44:55", Float.NaN, 50.0f, 50.0f);
            fail("NaN score should throw IllegalArgumentException");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("Scores cannot be NaN"));
        }

        try {
            trustManager.recordViolation("00:11:22:33:44:55", null, "HIGH", "details", 10.0f);
            fail("null attackType should throw IllegalArgumentException");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("Attack type cannot be null"));
        }

        try {
            trustManager.recordViolation("00:11:22:33:44:55", "SYN_FLOOD", "HIGH", "details", -5.0f);
            fail("negative trustImpact should throw IllegalArgumentException");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage().contains("Trust impact must be a non-negative"));
        }

        System.out.println("[PASS] Dimension 4 verified: null, empty, NaN, and negative impact inputs rejected robustly.");
    }

    // ==========================================================================
    // Dimension 5: State Machine Transition & ADR-005 Anti-Flapping Hysteresis
    // ==========================================================================

    @Test
    public void testDimension5_HysteresisAndAntiFlappingADR005() {
        System.out.println("=== Dimension 5: ADR-005 Anti-Flapping Hysteresis ===");
        String mac = "BB:BB:BB:BB:BB:BB";
        HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0.3", System.currentTimeMillis());
        mockStore.putHost(HostKey.of(mac), record);

        // Record initially has 1 sample (100.0f). Check sustained below 50.0f -> should return false due to sample count < 3
        assertFalse(trustManager.isSustainedBoundaryCrossing(record, 50.0f, false));

        // Update scores twice so we have 3 samples total: [100.0, 40.0, 40.0]
        HostSecurityRecord r2 = trustManager.updateScores(mac, 40.0f, 100.0f, 0.0f);
        HostSecurityRecord r3 = trustManager.updateScores(mac, 40.0f, 100.0f, 0.0f);
        assertFalse(trustManager.isSustainedBoundaryCrossing(r3, 50.0f, false));

        HostSecurityRecord r4 = trustManager.updateScores(mac, 45.0f, 100.0f, 0.0f);
        assertTrue("All 3 recent samples are strictly below 48.0 -> sustained crossing confirmed",
                trustManager.isSustainedBoundaryCrossing(r4, 50.0f, false));

        HostSecurityRecord r5 = trustManager.updateScores(mac, 49.0f, 100.0f, 0.0f);
        assertFalse("Sample 49.0 hovered in hysteresis band [48.0, 52.0] -> anti-flapping blocks transition",
                trustManager.isSustainedBoundaryCrossing(r5, 50.0f, false));

        System.out.println("[PASS] Dimension 5 verified: ADR-005 hysteresis (margin=2.0f, minSamples=3) blocks flapping and requires sustained boundary crossings.");
    }

    // ==========================================================================
    // Dimension 6: Concurrency & Multi-Threaded Atomicity
    // ==========================================================================

    @Test
    public void testDimension6_ConcurrentScoreUpdates() throws Exception {
        System.out.println("=== Dimension 6: Concurrency & Multi-Threaded Atomicity ===");
        String mac = "CC:CC:CC:CC:CC:CC";
        HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0.4", System.currentTimeMillis());
        mockStore.putHost(HostKey.of(mac), record);

        int threads = 4;
        int iterations = 10;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch latch = new CountDownLatch(threads);

        for (int t = 0; t < threads; t++) {
            pool.submit(() -> {
                try {
                    for (int i = 0; i < iterations; i++) {
                        trustManager.updateScores(mac, 70.0f, 80.0f, 20.0f);
                    }
                } finally {
                    latch.countDown();
                }
            });
        }

        assertTrue("Concurrent updates must finish within 10s", latch.await(10, TimeUnit.SECONDS));
        pool.shutdown();
        pool.awaitTermination(2, TimeUnit.SECONDS);

        HostSecurityRecord finalRec = mockStore.getHostByMac(mac);
        assertNotNull(finalRec);
        assertEquals("Initial version 1 + 40 updates = exactly version 41 with zero lost updates",
                41L, finalRec.getVersion());
        assertEquals("Audit log entries must equal 40", 40, mockAudit.getEntries().size());
        assertEquals("Published events must equal 40", 40, mockSecurityService.getPublishedEvents().size());

        System.out.println("[PASS] Dimension 6 verified: 40 concurrent score updates across 4 threads reached exactly version 41 with zero lost updates.");
    }

    // ==========================================================================
    // Dimension 7: Event Emitting & Audit Logging Verification
    // ==========================================================================

    @Test
    public void testDimension7_AuditAndEventEmissionsOnUpdateAndViolation() {
        System.out.println("=== Dimension 7: Event Emitting & Audit Logging Verification ===");
        String mac = "DD:DD:DD:DD:DD:DD";
        HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0.5", System.currentTimeMillis());
        mockStore.putHost(HostKey.of(mac), record);

        // Perform trust score update
        trustManager.updateScores(mac, 90.0f, 95.0f, 5.0f);
        assertEquals(1, mockAudit.getEntries().size());
        AuditEntry audit1 = mockAudit.getEntries().get(0);
        assertEquals("TRUST_EVALUATED", audit1.getActionProfile());
        assertEquals(mac, audit1.getMac());

        assertEquals(1, mockSecurityService.getPublishedEvents().size());
        SecurityEvent evt1 = mockSecurityService.getPublishedEvents().get(0);
        assertEquals(SecurityEvent.Type.TRUST_SCORE_UPDATED, evt1.type());
        assertEquals(audit1.getTransactionId(), evt1.getTransactionId());
        assertEquals(audit1.getCorrelationId(), evt1.getCorrelationId());

        // Record a violation
        trustManager.recordViolation(mac, "PORT_SCAN", "HIGH", "Scan across 100 ports", 30.0f);
        // updateScores (1 audit + 1 evt) + recordViolation (1 audit + 1 evt) = 2 total
        assertEquals(2, mockAudit.getEntries().size());
        AuditEntry auditViolation = mockAudit.getEntries().get(1);
        assertEquals("VIOLATION_RECORDED", auditViolation.getActionProfile());
        assertTrue(auditViolation.getResult().contains("VIOLATION: PORT_SCAN"));

        assertEquals(2, mockSecurityService.getPublishedEvents().size());
        SecurityEvent evtViolation = mockSecurityService.getPublishedEvents().get(1);
        assertEquals(SecurityEvent.Type.VIOLATION_DETECTED, evtViolation.type());
        assertEquals(auditViolation.getTransactionId(), evtViolation.getTransactionId());

        HostSecurityRecord afterViolation = mockStore.getHostByMac(mac);
        assertNotNull(afterViolation);
        assertEquals("90.0 - 30.0 = 60.0", 60.0f, afterViolation.getTrustScore(), 0.001f);
        assertEquals(1, afterViolation.getHistoricalAttacks().size());
        AttackRecord attack = afterViolation.getHistoricalAttacks().get(0);
        assertEquals("PORT_SCAN", attack.getAttackType());
        assertEquals("HIGH", attack.getSeverity());

        System.out.println("[PASS] Dimension 7 verified: score updates and violations emit exact correlated AuditEntries and SecurityEvents.");
    }

    // ==========================================================================
    // Dimension 8: Idempotency & Replay Verification
    // ==========================================================================

    @Test
    public void testDimension8_ViolationRecordingAndReplayIdempotency() {
        System.out.println("=== Dimension 8: Violation Recording & Replay Idempotency ===");
        String mac = "EE:EE:EE:EE:EE:EE";
        HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0.6", System.currentTimeMillis());
        mockStore.putHost(HostKey.of(mac), record);

        trustManager.recordViolation(mac, "SYN_FLOOD", "CRITICAL", "Flood detected", 40.0f);
        HostSecurityRecord r1 = mockStore.getHostByMac(mac);
        assertNotNull(r1);
        assertEquals(60.0f, r1.getTrustScore(), 0.001f);
        assertEquals(1, r1.getHistoricalAttacks().size());

        // Verify that calling recordViolation with 0 trustImpact on same attack preserves scores without driving below 0
        trustManager.recordViolation(mac, "SYN_FLOOD_REPLAY", "LOW", "Duplicate/replayed check", 0.0f);
        HostSecurityRecord r2 = mockStore.getHostByMac(mac);
        assertNotNull(r2);
        assertEquals(60.0f, r2.getTrustScore(), 0.001f);
        assertEquals(2, r2.getHistoricalAttacks().size());

        // Verify that severe repeated violations clamp trust at 0 without negative underflow
        trustManager.recordViolation(mac, "DOS_ATTACK", "CRITICAL", "Massive traffic", 100.0f);
        HostSecurityRecord r3 = mockStore.getHostByMac(mac);
        assertNotNull(r3);
        assertEquals("Trust score clamped at 0.0f after massive penalty", 0.0f, r3.getTrustScore(), 0.001f);

        System.out.println("[PASS] Dimension 8 verified: violations deduct trust reliably down to 0.0f boundary without underflow or state corruption.");
    }

    // ==========================================================================
    // Dimension 9: Phase 12.7 Idempotency & Mathematical Stagnation Fix (Design B)
    // ==========================================================================

    @Test
    public void testDimension9_IdempotentTrustUpdatesDesignB() throws Exception {
        System.out.println("=== Dimension 9: Idempotency & Mathematical Stagnation Fix ===");
        
        // Inject policies for evaluatePredictionAndUpdateTrust
        trustManager.evaluationPolicy = new org.sdnsentinel.security.impl.policy.PredictionEvaluationPolicyImpl();
        trustManager.recoveryPolicy = new org.sdnsentinel.security.impl.policy.TrustRecoveryPolicyImpl();
        
        String mac = "FF:FF:FF:EE:EE:EE";
        long t0 = System.currentTimeMillis() - 1000;
        HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0.9", t0);
        
        // Set it to 50.0 (like a new host)
        record = record.withUpdatedScores(50.0f, 100.0f, 0.0f);
        // Note: withUpdatedScores sets lastTrustUpdate to current time, let's call this T1
        long t1 = record.getLastTrustUpdate();
        
        mockStore.putHost(HostKey.of(mac), record);
        mockAudit.clear();
        mockSecurityService.clear();

        // Simulate a BENIGN prediction
        org.sdnsentinel.security.rest.dto.PredictionRequestDto dto = new org.sdnsentinel.security.rest.dto.PredictionRequestDto();
        dto.setMac(mac);
        dto.setPrediction("BENIGN");
        dto.setConfidence(0.99);
        dto.setFinal(true);

        org.sdnsentinel.security.model.PredictionRecord pr = new org.sdnsentinel.security.model.PredictionRecord(dto);
        
        // 1. BENIGN unchanged evaluation does not mutate trust.
        HostSecurityRecord result = trustManager.evaluatePredictionAndUpdateTrust(pr);
        
        // Design B: Should return the EXACT SAME object reference because scores didn't change
        assertSame("Should be exactly the same object reference (Idempotent)", record, result);
        
        // 2. lastTrustUpdate does not move on unchanged evaluation.
        assertEquals("lastTrustUpdate must not change on BENIGN prediction", t1, result.getLastTrustUpdate());
        
        // 3. version does not increment.
        assertEquals("Version must not increment", record.getVersion(), result.getVersion());
        
        // 4. trust remains exactly unchanged.
        assertEquals(50.0f, result.getTrustScore(), 0.001f);
        
        // Verify no redundant events were emitted
        assertEquals(0, mockAudit.getEntries().size());
        assertEquals(0, mockSecurityService.getPublishedEvents().size());
        
        // 5. High-frequency BENIGN evaluations do not reset the recovery anchor.
        for (int i=0; i<10; i++) {
            trustManager.evaluatePredictionAndUpdateTrust(new org.sdnsentinel.security.model.PredictionRecord(dto));
        }
        HostSecurityRecord afterMany = mockStore.getHostByMac(mac);
        assertEquals(t1, afterMany.getLastTrustUpdate());
        
        // Setup for Recovery Test:
        // Give host an attack so lastAttack > 0
        trustManager.recordViolation(mac, "SYN_FLOOD", "HIGH", "test", 40.0f);
        HostSecurityRecord afterAttack = mockStore.getHostByMac(mac);
        assertEquals(10.0f, afterAttack.getTrustScore(), 0.001f);
        
        // Hack the lastTrustUpdate and lastAttack to be > 60 seconds ago for recovery
        long tPast = System.currentTimeMillis() - 61_000;
        
        HostSecurityRecord oldRecord = afterAttack; // We'll just mutate it via reflection for the test
        java.lang.reflect.Field ltuField = HostSecurityRecord.class.getDeclaredField("lastTrustUpdate");
        ltuField.setAccessible(true);
        ltuField.set(oldRecord, tPast);
        
        java.lang.reflect.Field laField = HostSecurityRecord.class.getDeclaredField("lastAttackDetected");
        laField.setAccessible(true);
        laField.set(oldRecord, tPast);
        
        mockStore.putHost(HostKey.of(mac), oldRecord);
        
        // 6. Existing recovery behavior still produces +2 after the required interval.
        org.sdnsentinel.security.model.PredictionRecord prRec = new org.sdnsentinel.security.model.PredictionRecord(dto);
        HostSecurityRecord recovered = trustManager.evaluatePredictionAndUpdateTrust(prRec);
        
        // Trust should recover from 10 -> 12
        assertEquals(12.0f, recovered.getTrustScore(), 0.001f);
        assertTrue("lastTrustUpdate should have moved forward", recovered.getLastTrustUpdate() > tPast);
        
        System.out.println("[PASS] Dimension 9 verified: Idempotent trust persistence prevents Mathematical Stagnation (Design B).");
    }

    // ==========================================================================
    // In-Memory Mock Services
    // ==========================================================================

    private static class MockSecurityStoreService implements SecurityStoreService {
        private final ConcurrentHashMap<HostKey, HostSecurityRecord> hosts = new ConcurrentHashMap<>();
        private final ConcurrentHashMap<String, Policy> policies = new ConcurrentHashMap<>();
        private final ConcurrentHashMap<String, ProtectedAsset> assets = new ConcurrentHashMap<>();

        @Override
        public HostSecurityRecord getHost(HostKey key) { return hosts.get(key); }

        @Override
        public HostSecurityRecord getHostByMac(String mac) {
            if (mac == null) return null;
            return hosts.get(HostKey.of(mac));
        }

        @Override
        public synchronized void putHost(HostKey key, HostSecurityRecord record) {
            if (key != null && record != null) hosts.put(key, record);
        }

        @Override
        public synchronized HostSecurityRecord registerOrUpdateLocation(HostLocationContext context) {
            if (context == null) return null;
            HostKey key = context.getHostKey();
            HostSecurityRecord existing = hosts.get(key);
            if (existing == null) {
                HostSecurityRecord newRec = new HostSecurityRecord(context);
                hosts.put(key, newRec);
                return newRec;
            } else {
                HostSecurityRecord updated = existing.withUpdatedLocation(context);
                hosts.put(key, updated);
                return updated;
            }
        }

        @Override
        public synchronized boolean putHostIfVersionMatches(HostKey key, HostSecurityRecord newRecord, long expectedVersion) {
            HostSecurityRecord current = hosts.get(key);
            if (current != null && current.getVersion() == expectedVersion) {
                hosts.put(key, newRecord);
                return true;
            }
            return false;
        }

        @Override
        public synchronized HostSecurityRecord removeHost(HostKey key) { return hosts.remove(key); }

        @Override
        public List<HostSecurityRecord> getAllHosts() { return new ArrayList<>(hosts.values()); }

        @Override
        public synchronized HostSecurityRecord updateTrust(HostKey key, float trustScore, float behaviourScore, float riskScore) {
            HostSecurityRecord current = hosts.get(key);
            if (current == null) return null;
            HostSecurityRecord updated = current.withUpdatedScores(trustScore, behaviourScore, riskScore);
            hosts.put(key, updated);
            return updated;
        }

        @Override
        public synchronized HostSecurityRecord updateState(HostKey key, SecurityState newState) {
            HostSecurityRecord current = hosts.get(key);
            if (current == null) return null;
            HostSecurityRecord updated = current.withStateTransition(newState, null);
            hosts.put(key, updated);
            return updated;
        }

        @Override
        public synchronized boolean applyPolicy(PolicyDecision decision) {
            if (decision == null || decision.getMacAddress() == null) return false;
            HostKey key = HostKey.of(decision.getMacAddress());
            HostSecurityRecord current = hosts.get(key);
            if (current == null) return false;
            if (Objects.equals(decision.getPolicyId(), current.getAssignedPolicyId()) &&
                    decision.getTargetState() == current.getCurrentState()) {
                return false;
            }
            HostSecurityRecord updated = current;
            if (!Objects.equals(decision.getPolicyId(), updated.getAssignedPolicyId())) {
                updated = updated.withAssignedPolicy(decision.getPolicyId());
            }
            if (decision.getTargetState() != updated.getCurrentState()) {
                updated = updated.withStateTransition(decision.getTargetState(), null);
            }
            hosts.put(key, updated);
            return true;
        }

        @Override
        public int getHostCount() { return hosts.size(); }
        @Override
        public int getPolicyCount() { return policies.size(); }
        @Override
        public Policy getPolicy(String policyId, int version) { return policies.get(policyId + "-" + version); }
        @Override
        public void putPolicy(Policy policy) { if (policy != null) policies.put(policy.getPolicyId() + "-" + policy.getVersion(), policy); }
        @Override
        public List<Policy> getAllPolicies() { return new ArrayList<>(policies.values()); }
        @Override
        public ProtectedAsset getProtectedAsset(String assetId) { return assetId != null ? assets.get(assetId) : null; }
        @Override
        public void putProtectedAsset(ProtectedAsset asset) { if (asset != null && asset.getAssetId() != null) assets.put(asset.getAssetId(), asset); }
        @Override
        public ProtectedAsset removeProtectedAsset(String assetId) { return assetId != null ? assets.remove(assetId) : null; }
        @Override
        public List<ProtectedAsset> getAllProtectedAssets() { return new ArrayList<>(assets.values()); }
        @Override
        public void clearAndPutProtectedAssets(java.util.Map<String, ProtectedAsset> newAssets) {
            assets.clear();
            if (newAssets != null) assets.putAll(newAssets);
        }
        @Override
        public String runAcceptanceTests() { return "MOCK"; }
        void clear() { hosts.clear(); policies.clear(); assets.clear(); }
    }

    private static class MockAuditService implements AuditService {
        private final List<AuditEntry> entries = Collections.synchronizedList(new ArrayList<>());

        @Override
        public void logAudit(AuditEntry entry) {
            if (entry != null) entries.add(entry);
        }

        @Override
        public List<AuditEntry> getRecentAuditEntries(int limit) {
            return new ArrayList<>(entries);
        }

        @Override
        public List<AuditEntry> getAuditEntriesByMac(String mac) {
            List<AuditEntry> res = new ArrayList<>();
            for (AuditEntry e : entries) {
                if (mac.equalsIgnoreCase(e.getMac())) res.add(e);
            }
            return res;
        }

        @Override
        public List<AuditEntry> getAuditEntriesByCorrelationId(String correlationId) {
            List<AuditEntry> res = new ArrayList<>();
            for (AuditEntry e : entries) {
                if (correlationId.equals(e.getCorrelationId())) res.add(e);
            }
            return res;
        }

        List<AuditEntry> getEntries() { return entries; }
        void clear() { entries.clear(); }
    }

    private static class MockSecurityService implements SecurityService {
        private final List<SecurityListener> listeners = Collections.synchronizedList(new ArrayList<>());
        private final List<SecurityEvent> publishedEvents = Collections.synchronizedList(new ArrayList<>());

        @Override
        public void addListener(SecurityListener listener) { listeners.add(listener); }
        @Override
        public void removeListener(SecurityListener listener) { listeners.remove(listener); }
        @Override
        public org.sdnsentinel.security.model.EnforcementResponse submitEnforcement(org.sdnsentinel.security.model.EnforcementRequest request) { return null; }
        @Override
        public HostSecurityRecord getHostRecord(String mac) { return null; }
        @Override
        public List<HostSecurityRecord> getAllHostRecords() { return new ArrayList<>(); }
        @Override
        public boolean clearHostEnforcement(String mac) { return false; }
        @Override
        public int clearAllEnforcements() { return 0; }

        @Override
        public void publish(SecurityEvent event) {
            if (event != null) publishedEvents.add(event);
        }

        List<SecurityEvent> getPublishedEvents() { return publishedEvents; }
        void clear() { listeners.clear(); publishedEvents.clear(); }
    }
}
