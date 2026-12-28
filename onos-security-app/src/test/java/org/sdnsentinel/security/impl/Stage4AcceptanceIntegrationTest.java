package org.sdnsentinel.security.impl;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.model.AssetType;
import org.sdnsentinel.security.model.AttackRecord;
import org.sdnsentinel.security.model.AuditEntry;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.RegistryState;
import org.sdnsentinel.security.model.ReloadResult;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.rest.dto.HostResponseDto;
import org.sdnsentinel.security.rest.mapper.DtoMapper;
import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.PolicyEngineService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.SecurityStoreService;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.Assert.*;

/**
 * Independent Sprint 1 Final Acceptance Integration Suite for Stage 4 (ML Trust Pipeline).
 * <p>
 * Verifies the exact, working Stage 4 vertical slice without relying on mock or placeholder
 * downstream Stage 5+ components (FlowManager, OVS datapaths, WebSocket Dashboard).
 * <p>
 * Evaluates full domain consistency across:
 * {@code Host -> TrustManager -> SecurityStore -> Audit -> EventBus -> PolicyEngine -> REST DTO}.
 */
public class Stage4AcceptanceIntegrationTest {

    private TrustManagerImpl trustManager;
    private PolicyEngineImpl policyEngine;
    private MockSecurityStoreService mockStore;
    private MockAuditService mockAudit;
    private MockSecurityService mockSecurityService;
    private MockProtectedAssetsRegistryService mockRegistry;

    @Before
    public void setUp() {
        mockStore = new MockSecurityStoreService();
        mockAudit = new MockAuditService();
        mockSecurityService = new MockSecurityService();
        mockRegistry = new MockProtectedAssetsRegistryService();

        // Initialize and wire PolicyEngineImpl
        policyEngine = new PolicyEngineImpl();
        policyEngine.securityStoreService = mockStore;
        policyEngine.securityService = mockSecurityService;
        policyEngine.protectedAssetsRegistry = mockRegistry;
        policyEngine.activate();

        // Initialize and wire TrustManagerImpl
        trustManager = new TrustManagerImpl();
        trustManager.storageService = mockStore;
        trustManager.auditService = mockAudit;
        trustManager.securityService = mockSecurityService;
        trustManager.activate();
    }

    @After
    public void tearDown() {
        if (trustManager != null) trustManager.deactivate();
        if (policyEngine != null) policyEngine.deactivate();
        mockStore.clear();
        mockAudit.clear();
        mockSecurityService.clear();
        mockRegistry.clear();
    }

    // ==========================================================================
    // Scenario A: Full Stage 4 Vertical Slice Loop
    // Host Discovered -> Trust Update Invoked -> Trust Persisted ->
    // Audit Created -> Event Emitted -> Policy Reacts -> REST Returns Updated DTO
    // ==========================================================================

    @Test
    public void testStage4VerticalSliceLoop() {
        System.out.println("=== Stage 4 Acceptance Scenario A: Full Vertical Slice Loop ===");

        // 1. Host Discovered (initial trust=100.0f, state=MONITORED)
        String mac = "00:11:22:33:44:55";
        HostSecurityRecord record = new HostSecurityRecord(mac, "10.0.0.10", System.currentTimeMillis());
        mockStore.putHost(HostKey.of(mac), record);

        // Publish HOST_DISCOVERED event to trigger initial policy evaluation
        mockSecurityService.publish(new SecurityEvent(SecurityEvent.Type.HOST_DISCOVERED, record, "tx-init", "cor-init", null));
        HostSecurityRecord afterInit = mockStore.getHostByMac(mac);
        assertNotNull(afterInit);
        assertEquals("Initial host must receive POLICY_DEFAULT_MONITORED",
                PolicyCatalog.POLICY_DEFAULT_MONITORED.getPolicyId(), afterInit.getAssignedPolicyId());
        assertEquals(SecurityState.MONITORED, afterInit.getCurrentState());

        // 2. Trust Update Invoked (ML Pipeline updates trust score to 45.0f, behaviour=80.0f, risk=55.0f)
        // Notice we invoke updateScores 3 times to satisfy ADR-005 anti-flapping hysteresis requirement (minSamples=3)
        trustManager.updateScores(mac, 45.0f, 80.0f, 55.0f);
        trustManager.updateScores(mac, 45.0f, 80.0f, 55.0f);
        HostSecurityRecord thirdUpdate = trustManager.updateScores(mac, 45.0f, 80.0f, 55.0f);

        // 3. Trust Persisted (Verify atomic version increment and score storage)
        HostSecurityRecord persisted = mockStore.getHostByMac(mac);
        assertNotNull(persisted);
        assertEquals(45.0f, persisted.getTrustScore(), 0.001f);
        assertTrue("Version must increment accurately across storage mutations", persisted.getVersion() >= 4L);

        // 4. Audit Created (Verify exact ledger record for trust evaluation)
        List<AuditEntry> audits = mockAudit.getAuditEntriesByMac(mac);
        assertTrue("Audit service must record TRUST_EVALUATED entries", audits.size() >= 3);
        AuditEntry latestAudit = audits.get(audits.size() - 1);
        assertEquals("TRUST_EVALUATED", latestAudit.getActionProfile());
        assertEquals(mac, latestAudit.getMac());

        // 5. Event Emitted (Verify TRUST_SCORE_UPDATED domain event broadcast)
        List<SecurityEvent> events = mockSecurityService.getPublishedEvents();
        assertFalse(events.isEmpty());
        SecurityEvent latestEvent = events.get(events.size() - 1);
        assertEquals(SecurityEvent.Type.TRUST_SCORE_UPDATED, latestEvent.type());

        // 6. Policy Reacts (PolicyEngine listener processed TRUST_SCORE_UPDATED and evaluated drop below 50.0f -> POLICY_QUARANTINE / ISOLATED)
        HostSecurityRecord postPolicy = mockStore.getHostByMac(mac);
        assertNotNull(postPolicy);
        assertEquals("Sustained trust drop below 48.0f must transition policy to POLICY_QUARANTINE",
                PolicyCatalog.POLICY_QUARANTINE.getPolicyId(), postPolicy.getAssignedPolicyId());
        assertEquals("State must adapt to ISOLATED", SecurityState.ISOLATED, postPolicy.getCurrentState());

        // 7. REST Returns Updated DTO (Verify DtoMapper one-way transformation exactness)
        HostResponseDto restDto = DtoMapper.toDto(postPolicy);
        assertNotNull(restDto);
        assertEquals(mac, restDto.getMac());
        assertEquals("10.0.0.10", restDto.getIp());
        assertEquals(45.0f, restDto.getTrustScore(), 0.001f);
        assertEquals("ISOLATED", restDto.getCurrentState());
        assertEquals(PolicyCatalog.POLICY_QUARANTINE.getPolicyId(), restDto.getAssignedPolicyId());

        System.out.println("[PASS] Scenario A verified: Host -> Trust -> Storage -> Audit -> EventBus -> PolicyEngine -> REST DTO exactness certified.");
    }

    // ==========================================================================
    // Scenario B: Violation Penalty & Policy Isolation Loop
    // Attack Telemetry Ingress -> Trust Score Penalty -> Policy Adaptation ->
    // REST DTO Reflects ISOLATED State & Attack History
    // ==========================================================================

    @Test
    public void testViolationPenaltyToIsolationLoop() {
        System.out.println("=== Stage 4 Acceptance Scenario B: Violation Penalty to Isolation Loop ===");

        String mac = "AA:AA:AA:AA:AA:AA";
        HostSecurityRecord record = new HostSecurityRecord(mac, "192.168.1.50", System.currentTimeMillis());
        mockStore.putHost(HostKey.of(mac), record);

        // Perform initial baseline score updates (trust=90.0f across 3 samples)
        trustManager.updateScores(mac, 90.0f, 100.0f, 10.0f);
        trustManager.updateScores(mac, 90.0f, 100.0f, 10.0f);
        trustManager.updateScores(mac, 90.0f, 100.0f, 10.0f);

        // 1. Simulated Attack Telemetry Ingress (SYN_FLOOD detected with 60.0f trust penalty)
        trustManager.recordViolation(mac, "SYN_FLOOD", "HIGH", "TCP SYN packet flood (>10k pps)", 60.0f);

        // To satisfy ADR-005 sustained sample count across boundary crossing (90.0 - 60.0 = 30.0f),
        // verify penalty application and repeat update twice to establish sustained window below 48.0f
        HostSecurityRecord afterFirstViolation = mockStore.getHostByMac(mac);
        assertEquals(30.0f, afterFirstViolation.getTrustScore(), 0.001f);

        trustManager.updateScores(mac, 30.0f, 50.0f, 80.0f);
        trustManager.updateScores(mac, 30.0f, 50.0f, 80.0f);

        // 2. Verify Policy Engine Adaptation to ISOLATED (POLICY_QUARANTINE)
        HostSecurityRecord isolatedHost = mockStore.getHostByMac(mac);
        assertNotNull(isolatedHost);
        assertEquals("Trust score 30.0f across 3 samples must trigger POLICY_QUARANTINE",
                PolicyCatalog.POLICY_QUARANTINE.getPolicyId(), isolatedHost.getAssignedPolicyId());
        assertEquals(SecurityState.ISOLATED, isolatedHost.getCurrentState());

        // 3. Verify Audit Ledger Entry
        List<AuditEntry> audits = mockAudit.getAuditEntriesByMac(mac);
        boolean foundViolationAudit = false;
        for (AuditEntry audit : audits) {
            if ("VIOLATION_RECORDED".equals(audit.getActionProfile()) && audit.getResult().contains("SYN_FLOOD")) {
                foundViolationAudit = true;
                break;
            }
        }
        assertTrue("Audit ledger must contain VIOLATION_RECORDED entry with SYN_FLOOD details", foundViolationAudit);

        // 4. Verify REST DTO Transformation
        HostResponseDto dto = DtoMapper.toDto(isolatedHost);
        assertNotNull(dto);
        assertEquals("ISOLATED", dto.getCurrentState());
        assertEquals(30.0f, dto.getTrustScore(), 0.001f);

        System.out.println("[PASS] Scenario B verified: Attack violation penalty drives sustained trust drop, exact policy isolation, and clean DTO reflection.");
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

        void clear() { entries.clear(); }
    }

    private static class MockSecurityService implements SecurityService {
        private final CopyOnWriteArrayList<SecurityListener> listeners = new CopyOnWriteArrayList<>();
        private final CopyOnWriteArrayList<SecurityEvent> publishedEvents = new CopyOnWriteArrayList<>();

        @Override
        public void addListener(SecurityListener listener) { if (listener != null) listeners.addIfAbsent(listener); }
        @Override
        public void removeListener(SecurityListener listener) { if (listener != null) listeners.remove(listener); }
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
            if (event != null) {
                publishedEvents.add(event);
                for (SecurityListener listener : listeners) {
                    listener.event(event);
                }
            }
        }

        List<SecurityEvent> getPublishedEvents() { return new ArrayList<>(publishedEvents); }
        void clear() { listeners.clear(); publishedEvents.clear(); }
    }

    private static class MockProtectedAssetsRegistryService implements ProtectedAssetsRegistryService {
        private final ConcurrentHashMap<String, ProtectedAsset> assets = new ConcurrentHashMap<>();

        @Override
        public void registerAsset(ProtectedAsset asset) { if (asset != null && asset.getAssetId() != null) assets.put(asset.getAssetId(), asset); }
        @Override
        public boolean removeAsset(String assetId) { return assetId != null && assets.remove(assetId) != null; }
        @Override
        public ProtectedAsset getAsset(String assetId) { return assetId != null ? assets.get(assetId) : null; }
        @Override
        public ProtectedAsset getAssetByMac(String macAddress, String vlanId) {
            if (macAddress == null) return null;
            for (ProtectedAsset a : assets.values()) {
                if (macAddress.equalsIgnoreCase(a.getMacAddress())) return a;
            }
            return null;
        }
        @Override
        public boolean isProtected(String macAddress, String vlanId) { return getAssetByMac(macAddress, vlanId) != null; }
        @Override
        public boolean isProtectedIp(String ipAddress) { return false; }
        @Override
        public Set<ProtectedAsset> getAssetsByType(AssetType type) { return new HashSet<>(assets.values()); }
        @Override
        public Set<ProtectedAsset> getAllAssets() { return new HashSet<>(assets.values()); }
        @Override
        public ReloadResult reloadFromConfiguration() { return ReloadResult.success(1, Collections.emptyList(), 1L); }
        @Override
        public String runAcceptanceTests() { return "MOCK"; }
        @Override
        public RegistryState getRegistryState() { return RegistryState.READY; }
        void clear() { assets.clear(); }
    }
}
