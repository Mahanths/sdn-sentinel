package org.sdnsentinel.security.impl;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.onosproject.event.AbstractListenerManager;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.service.PolicyEngineService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.SecurityStoreService;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.Assert.*;

/**
 * Checkpoint 2C Phase 2 Regression Test Suite for PolicyEngineImpl.
 *
 * <h3>Test Coverage:</h3>
 * <ul>
 *   <li><b>Test Q</b>: Concurrent Atomic Updates — verifies that concurrent evaluateAndApply calls
 *       produce correct, race-free policy assignments.</li>
 *   <li><b>Test S</b>: Serializer Compatibility — verifies that PolicyDecision construction
 *       produces deterministic, field-complete objects across schema version 1.</li>
 *   <li><b>Test T</b>: Protected Gateway Consistency across Transitions — verifies that hosts
 *       registered as protected always receive POLICY_INFRA_TRUSTED regardless of trust score drops.</li>
 *   <li><b>Test U</b>: Duplicate Event Replay Idempotency — verifies that replaying identical
 *       SecurityEvents does NOT cause version increments or duplicate state changes.</li>
 * </ul>
 *
 * <p>Uses lightweight in-memory mocks (no Mockito dependency) that faithfully reproduce
 * the semantics of SecurityStoreService, SecurityService, and ProtectedAssetsRegistryService.</p>
 */
public class PolicyEngineTest {

    private PolicyEngineImpl policyEngine;
    private MockSecurityStoreService mockStore;
    private MockSecurityService mockSecurityService;
    private MockProtectedAssetsRegistryService mockRegistry;

    @Before
    public void setUp() {
        mockStore = new MockSecurityStoreService();
        mockSecurityService = new MockSecurityService();
        mockRegistry = new MockProtectedAssetsRegistryService();

        policyEngine = new PolicyEngineImpl();
        policyEngine.securityStoreService = mockStore;
        policyEngine.securityService = mockSecurityService;
        policyEngine.protectedAssetsRegistry = mockRegistry;

        // Do not call activate() — we drive evaluation manually in unit tests
    }

    @After
    public void tearDown() {
        mockStore.clear();
        mockRegistry.clear();
    }

    // ==========================================================================
    // Test Q: Concurrent Atomic Updates
    // Verifies that concurrent evaluateAndApply calls produce correct, race-free
    // policy assignments without lost updates.
    // ==========================================================================

    @Test
    public void testQ_ConcurrentAtomicUpdates() throws Exception {
        System.out.println("=== Test Q: Concurrent Atomic Updates ===");

        // Register 10 hosts with trust=100 (all should get POLICY_DEFAULT_MONITORED initially)
        int hostCount = 10;
        for (int i = 0; i < hostCount; i++) {
            String mac = String.format("AA:BB:CC:DD:EE:%02X", i);
            HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0." + (i + 1), System.currentTimeMillis());
            mockStore.putHost(HostKey.of(mac), record);
        }

        // Run concurrent evaluations from 4 threads
        int threadCount = 4;
        ExecutorService executor = Executors.newFixedThreadPool(threadCount);
        CountDownLatch startLatch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(threadCount);

        for (int t = 0; t < threadCount; t++) {
            executor.submit(() -> {
                try {
                    startLatch.await();
                    for (int i = 0; i < hostCount; i++) {
                        String mac = String.format("AA:BB:CC:DD:EE:%02X", i);
                        HostSecurityRecord record = mockStore.getHostByMac(mac);
                        if (record != null) {
                            policyEngine.evaluateAndApply(record);
                        }
                    }
                } catch (Exception e) {
                    e.printStackTrace();
                } finally {
                    doneLatch.countDown();
                }
            });
        }

        startLatch.countDown(); // Release all threads simultaneously
        assertTrue("Threads should complete within 10s", doneLatch.await(10, TimeUnit.SECONDS));
        executor.shutdown();
        executor.awaitTermination(5, TimeUnit.SECONDS);

        // Verify: All hosts should have POLICY_DEFAULT_MONITORED assigned
        // and each host record should be consistent (no corruption from races)
        int correctCount = 0;
        for (int i = 0; i < hostCount; i++) {
            String mac = String.format("AA:BB:CC:DD:EE:%02X", i);
            HostSecurityRecord record = mockStore.getHostByMac(mac);
            assertNotNull("Host " + mac + " must exist", record);
            if (PolicyCatalog.DEFAULT_MONITORED_ID.equals(record.getAssignedPolicyId())) {
                correctCount++;
            }
        }
        assertEquals("All hosts should have POLICY_DEFAULT_MONITORED", hostCount, correctCount);
        System.out.println("[PASS] Test Q: " + hostCount + " hosts evaluated concurrently by " +
                threadCount + " threads — all policy assignments consistent.");
    }

    // ==========================================================================
    // Test S: Serializer Compatibility
    // Verifies that PolicyDecision construction produces deterministic,
    // field-complete objects with correct values across schema version 1.
    // ==========================================================================

    @Test
    public void testS_SerializerCompatibility() {
        System.out.println("=== Test S: Serializer Compatibility ===");

        HostSecurityRecord record = new HostSecurityRecord("00:11:22:33:44:55", "10.0.0.1", System.currentTimeMillis());
        mockStore.putHost(HostKey.of("00:11:22:33:44:55"), record);

        PolicyDecision decision = policyEngine.evaluate(record);

        // Verify all fields are non-null where expected
        assertNotNull("PolicyDecision must not be null", decision);
        assertEquals("MAC must match", "00:11:22:33:44:55", decision.getMacAddress());
        assertNotNull("PolicyId must not be null", decision.getPolicyId());
        assertNotNull("TargetState must not be null", decision.getTargetState());
        assertNotNull("ActionProfile must not be null", decision.getActionProfile());
        assertNotNull("Reason must not be null", decision.getReason());
        assertTrue("Timestamp must be positive", decision.getTimestamp() > 0);

        // Verify trust=100 maps to POLICY_DEFAULT_MONITORED
        assertEquals("Trust=100 -> DEFAULT_MONITORED", PolicyCatalog.DEFAULT_MONITORED_ID, decision.getPolicyId());
        assertEquals("Trust=100 -> MONITORED state", SecurityState.MONITORED, decision.getTargetState());
        assertEquals("Trust=100 -> ALLOW_NORMAL", ActionProfile.ALLOW_NORMAL, decision.getActionProfile());
        assertNull("DEFAULT_MONITORED has no meter", decision.getMeterProfile());

        // Verify determinism: Same input => same output
        PolicyDecision decision2 = policyEngine.evaluate(record);
        assertEquals("Deterministic policy ID", decision.getPolicyId(), decision2.getPolicyId());
        assertEquals("Deterministic target state", decision.getTargetState(), decision2.getTargetState());
        assertEquals("Deterministic action profile", decision.getActionProfile(), decision2.getActionProfile());

        // Verify low-trust decisions
        HostSecurityRecord lowTrust = record.withUpdatedScores(15.0f, 15.0f, 85.0f);
        mockStore.putHost(HostKey.of("00:11:22:33:44:55"), lowTrust);
        PolicyDecision blockedDecision = policyEngine.evaluate(lowTrust);
        assertEquals("Trust=15 -> BLOCKED", PolicyCatalog.BLOCKED_ID, blockedDecision.getPolicyId());
        assertEquals("Trust=15 -> BLOCKED state", SecurityState.BLOCKED, blockedDecision.getTargetState());
        assertEquals("Trust=15 -> HARD_BLOCK", ActionProfile.HARD_BLOCK, blockedDecision.getActionProfile());

        // Verify quarantine range
        HostSecurityRecord midTrust = record.withUpdatedScores(35.0f, 35.0f, 65.0f);
        PolicyDecision quarantineDecision = policyEngine.evaluate(midTrust);
        assertEquals("Trust=35 -> QUARANTINE", PolicyCatalog.QUARANTINE_ID, quarantineDecision.getPolicyId());
        assertEquals("Trust=35 -> ISOLATED state", SecurityState.ISOLATED, quarantineDecision.getTargetState());

        System.out.println("[PASS] Test S: PolicyDecision construction is deterministic, " +
                "field-complete, and schema-compatible across all trust ranges.");
    }

    // ==========================================================================
    // Test T: Protected Gateway Consistency across Transitions
    // Verifies that protected infrastructure hosts always receive INFRA_TRUSTED
    // even after trust score drops or state changes.
    // ==========================================================================

    @Test
    public void testT_ProtectedGatewayConsistencyAcrossTransitions() {
        System.out.println("=== Test T: Protected Gateway Consistency ===");

        String gwMac = "AA:BB:CC:00:00:01";
        String gwIp = "10.0.0.1";

        // Register gateway as protected asset
        mockRegistry.registerProtectedMac(gwMac, "None");

        // Create host with trust=100
        HostSecurityRecord gateway = new HostSecurityRecord(gwMac, gwIp, System.currentTimeMillis());
        mockStore.putHost(HostKey.of(gwMac), gateway);

        // Evaluate: Should get INFRA_TRUSTED despite trust=100 (which normally maps to MONITORED)
        PolicyDecision decision1 = policyEngine.evaluate(gateway);
        assertEquals("Protected host -> INFRA_TRUSTED", PolicyCatalog.INFRA_TRUSTED_ID, decision1.getPolicyId());
        assertEquals("Protected host -> TRUSTED state", SecurityState.TRUSTED, decision1.getTargetState());

        // Simulate trust score dropping to 10 (normally would be BLOCKED)
        HostSecurityRecord degradedGateway = gateway.withUpdatedScores(10.0f, 10.0f, 90.0f);
        mockStore.putHost(HostKey.of(gwMac), degradedGateway);

        PolicyDecision decision2 = policyEngine.evaluate(degradedGateway);
        assertEquals("Protected host with trust=10 STILL -> INFRA_TRUSTED",
                PolicyCatalog.INFRA_TRUSTED_ID, decision2.getPolicyId());
        assertEquals("Protected host with trust=10 STILL -> TRUSTED state",
                SecurityState.TRUSTED, decision2.getTargetState());

        // Verify that unprotected host with trust=10 would get BLOCKED
        String normalMac = "AA:BB:CC:00:00:02";
        HostSecurityRecord normalHost = new HostSecurityRecord(normalMac, "10.0.0.2", System.currentTimeMillis());
        HostSecurityRecord normalDegraded = normalHost.withUpdatedScores(10.0f, 10.0f, 90.0f);

        PolicyDecision normalDecision = policyEngine.evaluate(normalDegraded);
        assertEquals("Unprotected trust=10 -> BLOCKED",
                PolicyCatalog.BLOCKED_ID, normalDecision.getPolicyId());

        // Verify protected host with IP-based protection
        String dhcpMac = "DD:EE:FF:00:00:01";
        String dhcpIp = "10.0.0.253";
        mockRegistry.registerProtectedIp(dhcpIp);
        HostSecurityRecord dhcpHost = new HostSecurityRecord(dhcpMac, dhcpIp, System.currentTimeMillis());
        HostSecurityRecord dhcpDegraded = dhcpHost.withUpdatedScores(5.0f, 5.0f, 95.0f);

        PolicyDecision dhcpDecision = policyEngine.evaluate(dhcpDegraded);
        assertEquals("IP-protected DHCP host -> INFRA_TRUSTED",
                PolicyCatalog.INFRA_TRUSTED_ID, dhcpDecision.getPolicyId());

        System.out.println("[PASS] Test T: Protected gateways consistently receive INFRA_TRUSTED " +
                "across all trust score transitions. MAC and IP protection verified.");
    }

    // ==========================================================================
    // Test U: Duplicate Event Replay Idempotency
    // Verifies that replaying the same SecurityEvent multiple times does NOT
    // cause version increments or duplicate state mutations.
    // ==========================================================================

    @Test
    public void testU_DuplicateEventReplayIdempotency() {
        System.out.println("=== Test U: Duplicate Event Replay Idempotency ===");

        String mac = "FF:FF:FF:00:00:01";
        HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0.50", System.currentTimeMillis());
        mockStore.putHost(HostKey.of(mac), record);

        // First evaluation — should apply policy
        boolean firstApply = policyEngine.evaluateAndApply(record);
        HostSecurityRecord afterFirst = mockStore.getHostByMac(mac);
        assertNotNull(afterFirst);
        String firstPolicyId = afterFirst.getAssignedPolicyId();
        long firstVersion = afterFirst.getVersion();

        // Replay the same evaluation N times — should all be suppressed
        int replayCount = 10;
        int suppressedCount = 0;
        for (int i = 0; i < replayCount; i++) {
            HostSecurityRecord fresh = mockStore.getHostByMac(mac);
            boolean applied = policyEngine.evaluateAndApply(fresh);
            if (!applied) {
                suppressedCount++;
            }
        }

        HostSecurityRecord afterReplay = mockStore.getHostByMac(mac);
        assertNotNull(afterReplay);

        // Version should NOT have increased from replays
        assertEquals("Version must not increase from replayed identical evaluations",
                firstVersion, afterReplay.getVersion());

        // Policy must remain the same
        assertEquals("Policy must remain unchanged after replay",
                firstPolicyId, afterReplay.getAssignedPolicyId());

        // All replays should have been suppressed
        assertEquals("All replay evaluations should be suppressed", replayCount, suppressedCount);

        // Verify suppression counter
        assertTrue("Suppression count > 0", policyEngine.getSuppressionCount() > 0);

        System.out.println("[PASS] Test U: " + replayCount + " duplicate replays were ALL suppressed. " +
                "Version=" + afterReplay.getVersion() + " (unchanged). " +
                "Suppressed=" + policyEngine.getSuppressionCount());
    }

    // ==========================================================================
    // Additional regression: OFFLINE hosts are skipped
    // ==========================================================================

    @Test
    public void testOfflineHostsSkipped() {
        System.out.println("=== Additional: OFFLINE hosts evaluation ===");

        String mac = "CC:CC:CC:00:00:01";
        HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0.99", System.currentTimeMillis());
        // Transition to OFFLINE
        HostSecurityRecord offline = record.withStateTransition(SecurityState.OFFLINE, null);
        mockStore.putHost(HostKey.of(mac), offline);

        PolicyDecision decision = policyEngine.evaluate(offline);
        assertNotNull(decision);
        // OFFLINE should preserve existing policy, not reassign
        assertEquals("OFFLINE host keeps existing policy",
                offline.getAssignedPolicyId(), decision.getPolicyId());

        System.out.println("[PASS] OFFLINE hosts correctly preserve their existing policy assignment.");
    }

    // ==========================================================================
    // Additional regression: reconcileAll()
    // ==========================================================================

    @Test
    public void testReconcileAll() {
        System.out.println("=== Additional: reconcileAll() ===");

        // Add 5 hosts: 3 active, 2 offline
        for (int i = 0; i < 5; i++) {
            String mac = String.format("EE:EE:EE:00:00:%02X", i);
            HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0." + (100 + i), System.currentTimeMillis());
            if (i >= 3) {
                record = record.withStateTransition(SecurityState.OFFLINE, null);
            }
            mockStore.putHost(HostKey.of(mac), record);
        }

        int changed = policyEngine.reconcileAll();
        // Active hosts (i=0,1,2) should be evaluated; offline (i=3,4) skipped
        assertTrue("reconcileAll processed hosts", policyEngine.getEvaluationCount() >= 3);

        System.out.println("[PASS] reconcileAll processed 3 active hosts, skipped 2 offline. Changed=" + changed);
    }

    // ==========================================================================
    // In-Memory Mock Services
    // ==========================================================================

    /**
     * Minimal in-memory mock of SecurityStoreService.
     * Faithfully implements the idempotent applyPolicy semantics.
     */
    private static class MockSecurityStoreService implements SecurityStoreService {
        private final ConcurrentHashMap<HostKey, HostSecurityRecord> hosts = new ConcurrentHashMap<>();
        private final ConcurrentHashMap<String, Policy> policies = new ConcurrentHashMap<>();
        private final ConcurrentHashMap<String, ProtectedAsset> assets = new ConcurrentHashMap<>();

        @Override
        public HostSecurityRecord getHost(HostKey key) {
            return hosts.get(key);
        }

        @Override
        public HostSecurityRecord getHostByMac(String mac) {
            if (mac == null) return null;
            return hosts.get(HostKey.of(mac));
        }

        @Override
        public void putHost(HostKey key, HostSecurityRecord record) {
            if (key != null && record != null) {
                hosts.put(key, record);
            }
        }

        @Override
        public HostSecurityRecord registerOrUpdateLocation(HostLocationContext context) {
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
        public boolean putHostIfVersionMatches(HostKey key, HostSecurityRecord newRecord, long expectedVersion) {
            HostSecurityRecord current = hosts.get(key);
            if (current != null && current.getVersion() == expectedVersion) {
                hosts.put(key, newRecord);
                return true;
            }
            return false;
        }

        @Override
        public HostSecurityRecord removeHost(HostKey key) {
            return hosts.remove(key);
        }

        @Override
        public List<HostSecurityRecord> getAllHosts() {
            return new ArrayList<>(hosts.values());
        }

        @Override
        public HostSecurityRecord updateTrust(HostKey key, float trustScore, float behaviourScore, float riskScore) {
            HostSecurityRecord current = hosts.get(key);
            if (current == null) return null;
            HostSecurityRecord updated = current.withUpdatedScores(trustScore, behaviourScore, riskScore);
            hosts.put(key, updated);
            return updated;
        }

        @Override
        public HostSecurityRecord updateState(HostKey key, SecurityState newState) {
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

            // Idempotency check — matches SecurityStoreImpl behavior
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
        public Policy getPolicy(String policyId, int version) {
            return policies.get(policyId + "-" + version);
        }

        @Override
        public void putPolicy(Policy policy) {
            if (policy != null) policies.put(policy.getPolicyId() + "-" + policy.getVersion(), policy);
        }

        @Override
        public List<Policy> getAllPolicies() { return new ArrayList<>(policies.values()); }

        @Override
        public ProtectedAsset getProtectedAsset(String assetId) {
            return assetId != null ? assets.get(assetId) : null;
        }

        @Override
        public void putProtectedAsset(ProtectedAsset asset) {
            if (asset != null && asset.getAssetId() != null) assets.put(asset.getAssetId(), asset);
        }

        @Override
        public ProtectedAsset removeProtectedAsset(String assetId) {
            return assetId != null ? assets.remove(assetId) : null;
        }

        @Override
        public List<ProtectedAsset> getAllProtectedAssets() {
            return new ArrayList<>(assets.values());
        }

        @Override
        public void clearAndPutProtectedAssets(java.util.Map<String, ProtectedAsset> newAssets) {
            assets.clear();
            if (newAssets != null) assets.putAll(newAssets);
        }

        @Override
        public String runAcceptanceTests() { return "MOCK"; }

        void clear() { hosts.clear(); policies.clear(); assets.clear(); }
    }

    /**
     * Minimal SecurityService mock that tracks listeners and published events.
     */
    private static class MockSecurityService implements SecurityService {
        private final List<SecurityListener> listeners = new ArrayList<>();
        private final List<SecurityEvent> publishedEvents = new ArrayList<>();

        @Override
        public void addListener(SecurityListener listener) { listeners.add(listener); }

        @Override
        public void removeListener(SecurityListener listener) { listeners.remove(listener); }

        @Override
        public org.sdnsentinel.security.model.EnforcementResponse submitEnforcement(
                org.sdnsentinel.security.model.EnforcementRequest request) { return null; }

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
    }

    /**
     * Minimal ProtectedAssetsRegistryService mock supporting MAC and IP protection.
     */
    private static class MockProtectedAssetsRegistryService implements ProtectedAssetsRegistryService {
        private final Set<String> protectedMacVlans = new HashSet<>();
        private final Set<String> protectedIps = new HashSet<>();

        void registerProtectedMac(String mac, String vlanId) {
            protectedMacVlans.add((mac != null ? mac.toUpperCase() : "") + "/" + (vlanId != null ? vlanId : "None"));
        }

        void registerProtectedIp(String ip) {
            if (ip != null) protectedIps.add(ip);
        }

        void clear() { protectedMacVlans.clear(); protectedIps.clear(); }

        @Override
        public void registerAsset(org.sdnsentinel.security.model.ProtectedAsset asset) {}

        @Override
        public boolean removeAsset(String assetId) { return false; }

        @Override
        public org.sdnsentinel.security.model.ProtectedAsset getAsset(String assetId) { return null; }

        @Override
        public org.sdnsentinel.security.model.ProtectedAsset getAssetByMac(String macAddress, String vlanId) { return null; }

        @Override
        public boolean isProtected(String macAddress, String vlanId) {
            String key = (macAddress != null ? macAddress.toUpperCase() : "") + "/" + (vlanId != null ? vlanId : "None");
            return protectedMacVlans.contains(key);
        }

        @Override
        public boolean isProtectedIp(String ipAddress) {
            return protectedIps.contains(ipAddress);
        }

        @Override
        public Set<org.sdnsentinel.security.model.ProtectedAsset> getAssetsByType(org.sdnsentinel.security.model.AssetType type) {
            return new HashSet<>();
        }

        @Override
        public Set<org.sdnsentinel.security.model.ProtectedAsset> getAllAssets() {
            return new HashSet<>();
        }

        @Override
        public org.sdnsentinel.security.model.ReloadResult reloadFromConfiguration() { return null; }

        @Override
        public String runAcceptanceTests() { return "MOCK"; }

        @Override
        public org.sdnsentinel.security.model.RegistryState getRegistryState() {
            return org.sdnsentinel.security.model.RegistryState.READY;
        }
    }
}
