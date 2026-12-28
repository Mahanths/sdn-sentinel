package org.sdnsentinel.security.rest;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.onosproject.cluster.ClusterEventListener;
import org.onosproject.cluster.ClusterService;
import org.onosproject.cluster.ControllerNode;
import org.onosproject.cluster.DefaultControllerNode;
import org.onosproject.cluster.NodeId;
import org.onosproject.core.Version;
import org.onosproject.store.service.AtomicCounter;
import org.onosproject.store.service.AtomicCounterBuilder;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.ConsistentMapBuilder;
import org.onosproject.store.service.DistributedPrimitive;
import org.onosproject.store.service.MapEvent;
import org.onosproject.store.service.MapEventListener;
import org.onosproject.store.service.Serializer;
import org.onosproject.store.service.StorageException;
import org.onosproject.store.service.StorageService;
import org.onosproject.store.service.Versioned;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.impl.PolicyEngineImpl;
import org.sdnsentinel.security.impl.PredictionHistoryRepositoryImpl;
import org.sdnsentinel.security.impl.SecurityStoreImpl;
import org.sdnsentinel.security.impl.TrustManagerImpl;
import org.sdnsentinel.security.impl.policy.AttackSeverityPolicyImpl;
import org.sdnsentinel.security.impl.policy.PredictionEvaluationPolicyImpl;
import org.sdnsentinel.security.impl.policy.TrustRecoveryPolicyImpl;
import org.sdnsentinel.security.model.AttackRecord;
import org.sdnsentinel.security.model.AuditEntry;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PredictionClaimLease;
import org.sdnsentinel.security.model.PredictionRecord;
import org.sdnsentinel.security.model.PredictionStatus;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.rest.dto.PredictionRequestDto;
import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.PredictionHistoryRepository;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.service.TrustManagerService;
import org.sdnsentinel.security.validation.PredictionValidator;
import org.sdnsentinel.security.validation.PredictionValidatorImpl;

import javax.ws.rs.core.Response;
import java.io.ByteArrayInputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executor;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Offline JUnit 5 E2E & Failure-Injection Acceptance Suite (FI-1 .. FI-26) for Phase 1C-R2 Revision 8:
 * PredictionWebResource -> PredictionValidatorImpl -> PredictionHistoryRepositoryImpl
 * (ClusterConsensusClock + Quorum Election) -> TrustManagerImpl -> SecurityStoreImpl -> PolicyEngineImpl.
 */
public class PredictionWebResourceTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private SharedClusterHarness cluster;
    private SecurityStoreImpl store;
    private NodeRuntime nodeA;
    private NodeRuntime nodeB;
    private NodeRuntime nodeC;

    @BeforeEach
    public void setUp() throws Exception {
        cluster = new SharedClusterHarness();
        store = cluster.sharedStore;
        nodeA = cluster.createNode("node-a");
        nodeB = cluster.createNode("node-b");
        nodeC = cluster.createNode("node-c");
        // Cold boot quorum initialization + initial activation for default test cluster
        assertTrue(nodeA.repo.tryInitializeCleanColdBoot(cluster.virtualNanoTime.get()));
        assertTrue(nodeB.repo.submitStallBallot(0L, 0L, 0L));
        assertTrue(nodeA.repo.activateElectedTerm(1L));
        nodeB.repo.currentClockSnapshot();
        nodeC.repo.driveClockLifecycleStep();
        assertTrue(nodeA.repo.advanceClockTick(1_000L));
    }

    // --- Helper Factories & Assertions ---

    private String makePredictionJson(String predictionId, String mac, String vlanId, String collectorId, long sequence,
                                      String label, int predictedClass, double confidence, boolean isFinal) throws Exception {
        Map<String, Object> body = new HashMap<>();
        body.put("predictionId", predictionId);
        body.put("timestamp", System.currentTimeMillis());
        body.put("flowId", "10.10.10.20:50000-10.10.10.1:443-6");
        body.put("mac", mac);
        if (vlanId != null) {
            body.put("vlanId", vlanId);
        }
        body.put("predictionSchema", "v3");
        body.put("collectorId", collectorId);
        body.put("sequenceNumber", sequence);
        body.put("prediction", label);
        body.put("predictedClass", predictedClass);
        body.put("confidence", confidence);
        body.put("anomalyScore", 0.0);
        body.put("isFinal", isFinal);
        return JSON.writeValueAsString(body);
    }

    private Response postIngest(NodeRuntime node, String payloadJson) {
        return node.resource.ingestPrediction(new ByteArrayInputStream(payloadJson.getBytes(StandardCharsets.UTF_8)));
    }

    private JsonNode parseEntity(Response resp) throws Exception {
        Object entity = resp.getEntity();
        if (entity instanceof JsonNode) {
            return (JsonNode) entity;
        }
        return JSON.readTree(String.valueOf(entity));
    }

    // --- Core E2E & Phase 1C-R2 Replay Contract Tests ---

    @Test
    public void testValidPredictionReplay409AppliedAndSequenceCollision409WithoutPromotion() throws Exception {
        String mac = "AA:BB:CC:22:00:01";
        store.putHost(HostKey.of(mac), new HostSecurityRecord(mac, "10.10.10.20", System.currentTimeMillis()));

        String payload = makePredictionJson("pred-e2e-1", mac, null, "col-1", 10L, "PortScan", 1, 1.0, true);
        Response first = postIngest(nodeA, payload);
        assertEquals(200, first.getStatus());
        assertEquals(40.0, parseEntity(first).path("newTrust").asDouble(), 0.01);
        assertEquals(40.0f, store.getHostByMac(mac).getTrustScore(), 0.01f);

        // Cross-node replay (including hyphenated lowercase MAC + stale timestamp >5min) MUST hit permanent APPLIED -> 409
        Map<String, Object> staleReplayMap = JSON.readValue(payload, JSON.getTypeFactory().constructMapType(Map.class, String.class, Object.class));
        staleReplayMap.put("mac", "aa-bb-cc-22-00-01");
        staleReplayMap.put("timestamp", System.currentTimeMillis() - 900_000L);
        Response crossNodeReplay = postIngest(nodeB, JSON.writeValueAsString(staleReplayMap));
        assertEquals(409, crossNodeReplay.getStatus());
        assertEquals("APPLIED", parseEntity(crossNodeReplay).path("conflictType").asText());
        assertEquals(40.0f, store.getHostByMac(mac).getTrustScore(), 0.01f);
        assertEquals(1, nodeA.repo.getByMac(mac).size());

        // Different predictionId attempting to reuse committed (col-1, 10) -> 409 SEQUENCE_COLLISION
        String collisionPayload = makePredictionJson("pred-e2e-other", mac, null, "col-1", 10L, "PortScan", 1, 1.0, true);
        Response conflict = postIngest(nodeC, collisionPayload);
        assertEquals(409, conflict.getStatus());
        assertEquals("SEQUENCE_COLLISION", parseEntity(conflict).path("conflictType").asText());
        assertEquals(40.0f, store.getHostByMac(mac).getTrustScore(), 0.01f);

        // Colliding predictionId was NEVER promoted to APPLIED: submitting with fresh sequence 11 succeeds!
        assertNull(cluster.predictionClaimsMap.get(mac + "|NONE|pred-e2e-other"));
        Response retryFreshSeq = postIngest(nodeC, makePredictionJson("pred-e2e-other", mac, null, "col-1", 11L, "PortScan", 1, 1.0, true));
        assertEquals(200, retryFreshSeq.getStatus());
        assertEquals(30.0f, store.getHostByMac(mac).getTrustScore(), 0.01f);
    }

    @Test
    public void testTransientStoreFailureAllowsRetryWhileInProgressReturns409() throws Exception {
        String mac = "AA:BB:CC:22:00:02";
        store.putHost(HostKey.of(mac), new HostSecurityRecord(mac, "10.10.10.21", System.currentTimeMillis()));

        CountDownLatch leaderEntered = new CountDownLatch(1);
        CountDownLatch releaseLeader = new CountDownLatch(1);
        SecurityStoreService slowFailingStore = new DelegatingFailingStore(store, leaderEntered, releaseLeader);

        setField(nodeA.trustManager, "storageService", slowFailingStore);
        setField(nodeA.validator, "trustManager", nodeA.trustManager);

        String payload = makePredictionJson("pred-retry-1", mac, null, "col-retry", 42L, "PortScan", 1, 1.0, true);
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<Response> leaderFuture = pool.submit(() -> postIngest(nodeA, payload));
            assertTrue(leaderEntered.await(5, TimeUnit.SECONDS));

            // Concurrent replay hitting another ONOS node while leader holds active claim -> 409 IN_PROGRESS
            Response concurrentOnNodeB = postIngest(nodeB, payload);
            assertEquals(409, concurrentOnNodeB.getStatus());
            assertEquals("IN_PROGRESS", parseEntity(concurrentOnNodeB).path("conflictType").asText());

            // Release leader -> host CAS fails (no non-CAS overwrite!) -> 503 and cleans unapplied claim!
            releaseLeader.countDown();
            Response leaderResp = leaderFuture.get(5, TimeUnit.SECONDS);
            assertEquals(503, leaderResp.getStatus());
            assertEquals(50.0f, store.getHostByMac(mac).getTrustScore(), 0.01f);

            // Retry after FAILED -> succeeds 200 and applies penalty strictly once
            Response retryResp = postIngest(nodeB, payload);
            assertEquals(200, retryResp.getStatus());
            assertEquals(40.0, parseEntity(retryResp).path("newTrust").asDouble(), 0.01);
            assertEquals(40.0f, store.getHostByMac(mac).getTrustScore(), 0.01f);
            assertEquals(1, store.getHostByMac(mac).getHistoricalAttacks().size());

            // Subsequent replay returns 409 APPLIED
            Response afterCommitReplay = postIngest(nodeC, payload);
            assertEquals(409, afterCommitReplay.getStatus());
            assertEquals("APPLIED", parseEntity(afterCommitReplay).path("conflictType").asText());
        } finally {
            releaseLeader.countDown();
            pool.shutdownNow();
            setField(nodeA.trustManager, "storageService", store);
            setField(nodeA.validator, "trustManager", nodeA.trustManager);
        }
    }

    // --- FI-1 .. FI-6: Reconciliation Matrix R1-R5, PolicyEngine Event Bus & R12 ---

    @Test
    public void fi1To6_matrixR1ToR5HostCommitWinsAndPolicyEngineReacts() throws Exception {
        String mac = "AA:BB:CC:22:00:03";
        HostKey hk = HostKey.of(mac, "NONE");
        store.putHost(hk, new HostSecurityRecord(mac, "10.10.10.22", System.currentTimeMillis()));

        // Wire trust -> policy event delivery cleanly on nodeA (TRUST_SCORE_UPDATED drives PolicyEngineImpl!)
        nodeA.trustManager.updateScores(mac, 85.0f, 100.0f, 0.0f);
        assertEquals(SecurityState.TRUSTED, store.getHost(hk).getCurrentState());

        // Inject Host-CAS committed marker while simulating lost predictionClaim + lost sequenceClaim (R2!)
        String predId = "pred-r2-crash";
        String predKey = PredictionHistoryRepositoryImpl.buildPredKey(hk, predId);
        String markerKey = PredictionHistoryRepositoryImpl.buildMarkerKey(predKey);
        PredictionClaimLease.DurablePredictionMarker marker = new PredictionClaimLease.DurablePredictionMarker(
                predKey, mac, "NONE", predId, "col-crash", 7L, 5L, "tok-crash",
                3, 0.95, 1.0, 85.0f, 28.0f, 101_000L, 2L, System.currentTimeMillis());
        HostSecurityRecord curHost = store.getHost(hk);
        HostSecurityRecord committedByCrashedNode = curHost.withFencedPredictionMutation(
                28.0f, 43.0f, 57.0f,
                new AttackRecord("DDoS", "CRITICAL", "Crash prior to claim completion", 57.0f, System.currentTimeMillis()),
                true, markerKey, marker.encodeSignedBytes(JSON), 5L, "node-a");
        assertTrue(store.putHostIfVersionMatches(hk, committedByCrashedNode, curHost.getVersion()));

        // R2 replay hits nodeB: heals predictionClaim -> APPLIED, sequenceClaim -> APPLIED, historyMap, returns 409 APPLIED with 0 deductions
        String payloadR2 = makePredictionJson(predId, mac, null, "col-crash", 7L, "DDoS", 3, 0.95, true);
        Response r2Resp = postIngest(nodeB, payloadR2);
        assertEquals(409, r2Resp.getStatus());
        assertEquals("APPLIED", parseEntity(r2Resp).path("conflictType").asText());
        assertEquals(28.0f, store.getHost(hk).getTrustScore(), 0.01f);
        assertEquals(1, store.getHost(hk).getHistoricalAttacks().size());
        assertNotNull(cluster.predictionClaimsMap.get(predKey));
        assertEquals("APPLIED", JSON.readValue(cluster.predictionClaimsMap.get(predKey).value(), PredictionClaimLease.class).getState());
        assertEquals("APPLIED", JSON.readValue(cluster.sequenceClaimsMap.get("col-crash|7").value(), PredictionClaimLease.class).getState());

        // R3 anomalous REJECTED vs valid Host marker: Host wins!
        PredictionClaimLease bogusRejected = new PredictionClaimLease();
        bogusRejected.setState(PredictionClaimLease.STATE_REJECTED);
        bogusRejected.setPredKey(predKey);
        bogusRejected.setRejectedUntilConsensusMs(999_999_999L);
        cluster.predictionClaimsMap.put(predKey, JSON.writeValueAsString(bogusRejected));
        Response r3Resp = postIngest(nodeC, payloadR2);
        assertEquals(409, r3Resp.getStatus());
        assertEquals("APPLIED", parseEntity(r3Resp).path("conflictType").asText());
        assertEquals("APPLIED", JSON.readValue(cluster.predictionClaimsMap.get(predKey).value(), PredictionClaimLease.class).getState());

        // Live event-driven PolicyEngine reaction verified on normal critical attack
        String liveMac = "AA:BB:CC:22:00:04";
        HostKey liveHk = HostKey.of(liveMac, "NONE");
        store.putHost(liveHk, new HostSecurityRecord(liveMac, "10.10.10.23", System.currentTimeMillis() - 10_000L));
        nodeA.trustManager.updateScores(liveMac, 85.0f, 100.0f, 0.0f);
        assertEquals(SecurityState.TRUSTED, store.getHost(liveHk).getCurrentState());

        Response critResp = postIngest(nodeA, makePredictionJson("pred-live-ddos", liveMac, null, "col-live", 1L, "DDoS", 3, 0.90, true));
        assertEquals(200, critResp.getStatus());
        // Event bus delivered VIOLATION_DETECTED automatically -> PolicyEngine isolated host!
        assertEquals(SecurityState.ISOLATED, store.getHost(liveHk).getCurrentState());
    }

    // --- FI-7, FI-9, FI-14, FI-15, FI-16, FI-17, FI-20, FI-23 ---

    @Test
    public void fi7To23_takeoverFencingOutage503AndCapacityBackpressureAndRejectedNonConsumption() throws Exception {
        String mac = "AA:BB:CC:22:00:05";
        HostKey hk = HostKey.of(mac, "NONE");
        store.putHost(hk, new HostSecurityRecord(mac, "10.10.10.24", System.currentTimeMillis()));

        // FI-15 & FI-17: Bad validation (confidence 1.5) & partial sequence do NOT consume sequenceNumber; replay returns 409 REJECTED
        Response badConf = postIngest(nodeA, makePredictionJson("p-bad-conf", mac, null, "col-val", 50L, "DDoS", 2, 1.5, true));
        assertEquals(400, badConf.getStatus());
        assertNull(cluster.sequenceClaimsMap.get("col-val|50"));

        Response badConfReplay = postIngest(nodeB, makePredictionJson("p-bad-conf", mac, null, "col-val", 50L, "DDoS", 2, 0.95, true));
        assertEquals(409, badConfReplay.getStatus());
        assertEquals("REJECTED", parseEntity(badConfReplay).path("conflictType").asText());

        // Sequence 50 remains completely free for legitimate prediction!
        Response goodAfterBad = postIngest(nodeB, makePredictionJson("p-valid-seq50", mac, null, "col-val", 50L, "PortScan", 1, 1.0, true));
        assertEquals(200, goodAfterBad.getStatus());
        assertEquals(40.0f, store.getHost(hk).getTrustScore(), 0.01f);

        // Partial sequence rejected 400 and never blocks future predictions
        Response partialSeq = postIngest(nodeA, "{\"mac\":\"" + mac + "\",\"predictionId\":\"p-partial\",\"flowId\":\"f1\",\"confidence\":0.9,\"predictionSchema\":\"v3\",\"collectorId\":\"col-part\",\"timestamp\":" + System.currentTimeMillis() + "}");
        assertEquals(400, partialSeq.getStatus());

        // FI-14: Legacy 1-arg API with null sequences still deduplicates cross-node via Host CAS & claim map
        PredictionRequestDto legacyDto = new PredictionRequestDto();
        legacyDto.setPredictionId("pred-legacy-cross");
        legacyDto.setMac(mac);
        legacyDto.setPrediction("PortScan");
        legacyDto.setPredictedClass(1);
        legacyDto.setConfidence(1.0);
        legacyDto.setFinal(true);
        assertEquals(30.0f, nodeA.trustManager.evaluatePredictionAndUpdateTrust(new PredictionRecord(legacyDto)).getTrustScore(), 0.01f);
        PredictionRecord crossNodeLegacyReplay = new PredictionRecord(legacyDto);
        assertEquals(30.0f, nodeB.trustManager.evaluatePredictionAndUpdateTrust(crossNodeLegacyReplay).getTrustScore(), 0.01f);
        assertEquals(PredictionStatus.DUPLICATE, crossNodeLegacyReplay.getStatus());

        // FI-9: Atomix outage fails closed 503 (never falls back to ConcurrentHashMap)
        cluster.predictionClaimsMap.failOperations.set(true);
        try {
            Response outageResp = postIngest(nodeA, makePredictionJson("p-during-outage", mac, null, "col-val", 51L, "PortScan", 1, 1.0, true));
            assertEquals(503, outageResp.getStatus());
        } finally {
            cluster.predictionClaimsMap.failOperations.set(false);
        }

        // FI-23: Capacity CRITICAL (entries >= 1.5M or disk >= 85%) preserves existing 409 APPLIED replays, rejects new 503 with Retry-After: 120
        nodeA.repo.getStorageMonitor().setTestDiskPercentOverride(85.0);
        assertEquals(PredictionHistoryRepository.StorageHealth.CRITICAL, nodeA.repo.getStorageHealth());
        SharedClusterHarness.applyHealthyStorageBaseline(nodeA.repo);

        nodeA.repo.getStorageMonitor().setTestClaimCountOverride(1_500_000L);
        try {
            assertEquals(PredictionHistoryRepository.StorageHealth.CRITICAL, nodeA.repo.getStorageHealth());
            Response replayUnderCritical = postIngest(nodeA, makePredictionJson("p-valid-seq50", mac, null, "col-val", 50L, "PortScan", 1, 1.0, true));
            assertEquals(409, replayUnderCritical.getStatus());
            assertEquals("APPLIED", parseEntity(replayUnderCritical).path("conflictType").asText());

            Response newUnderCritical = postIngest(nodeA, makePredictionJson("p-new-under-crit", mac, null, "col-val", 52L, "PortScan", 1, 1.0, true));
            assertEquals(503, newUnderCritical.getStatus());
            assertEquals("120", newUnderCritical.getHeaderString("Retry-After"));
            assertTrue(parseEntity(newUnderCritical).path("capacityExhausted").asBoolean());
        } finally {
            nodeA.repo.getStorageMonitor().clearTestOverrides();
            SharedClusterHarness.applyHealthyStorageBaseline(nodeA.repo);
        }

        // FI-20: 1024 retained host markers fail closed 503 Retry-After: 60
        HostSecurityRecord floodHost = store.getHost(hk);
        for (int i = 0; i < PredictionClaimLease.HARD_MAX_RETAINED_PREDICTION_MARKERS; i++) {
            String mk = "pred:" + mac + "|NONE|marker-fill-" + i;
            PredictionClaimLease.DurablePredictionMarker dm = new PredictionClaimLease.DurablePredictionMarker(
                    mac + "|NONE|marker-fill-" + i, mac, "NONE", "marker-fill-" + i, "c", (long) i, 1L, "t",
                    0, 0.1, 0.0, 30.0f, 30.0f, 100_000L, 1L, System.currentTimeMillis());
            floodHost = floodHost.withFencedPredictionMutation(30.0f, 100.0f, 0.0f, null, false,
                    mk, dm.encodeSignedBytes(JSON), 1L, "node-a");
        }
        assertTrue(store.putHostIfVersionMatches(hk, floodHost, store.getHost(hk).getVersion()));
        Response ceilingResp = postIngest(nodeA, makePredictionJson("p-over-1024", mac, null, "col-val", 53L, "PortScan", 1, 1.0, true));
        assertEquals(503, ceilingResp.getStatus());
        assertEquals("60", ceilingResp.getHeaderString("Retry-After"));
        assertTrue(store.getHost(hk).countRetainedPredictionMarkers() >= 1024);

        // FI-10: GET /prediction/history returns valid PredictionRecord JSON payload
        Response hist = nodeA.resource.getPredictionHistory();
        assertEquals(200, hist.getStatus());
        assertTrue(parseEntity(hist).path("history").isArray());
    }

    // --- FI-24: Linearizable Shared Quorum Election & Delayed-Listener Former-Leader Fencing ---

    @Test
    public void fi24_formerLeaderWithDelayedListenerBlockedAndNonElectedFollowerBlocked() throws Exception {
        PredictionHistoryRepositoryImpl.ClusterClockState s0 = nodeA.repo.getClusterClockState();
        assertEquals(1L, s0.currentTerm);
        assertEquals(1L, s0.leaderEpoch);
        assertEquals("node-a", s0.electedLeaderId);

        // Disable map listener delivery completely (simulates delayed/dropped revocation events on partitioned node-a)
        cluster.clockMap.suppressListeners.set(true);

        // Monotonic clock advances >= 5,000 ms while node-a stalls
        cluster.advanceVirtualMs(5_000L);
        assertTrue(nodeB.repo.submitStallBallot(1L, 1L, 2L)); // vote 1: {node-b}, candidate=node-b
        // Non-elected single-vote stall (1 < quorum 2) must NOT advance term or epoch!
        PredictionHistoryRepositoryImpl.ClusterClockState midVote = nodeA.repo.getClusterClockState();
        assertEquals(1L, midVote.currentTerm);
        assertEquals(1L, midVote.leaderEpoch);

        // Node C (peer) casts winning 2nd vote -> quorum elects node-b at term=2 (termActivated=false, token cleared!)
        assertTrue(nodeC.repo.submitStallBallot(1L, 1L, 2L));
        PredictionHistoryRepositoryImpl.ClusterClockState postVoteBeforeActivate = nodeA.repo.getClusterClockState();
        assertEquals(2L, postVoteBeforeActivate.currentTerm);
        assertEquals("node-b", postVoteBeforeActivate.electedLeaderId);
        assertFalse(postVoteBeforeActivate.termActivated);
        assertNull(postVoteBeforeActivate.electedFenceToken);

        // Even BEFORE node-b activates AND with ZERO listener events delivered, former leader node-a MUST fail!
        assertFalse(nodeA.repo.advanceClockTick(1_000L));
        assertFalse(nodeA.repo.activateElectedTerm(1L));
        assertFalse(nodeA.repo.activateElectedTerm(2L));
        assertFalse(nodeA.repo.submitStallBallot(1L, 1L, 2L));

        // Non-elected follower node-c CANNOT activate term 2 even though node-c observes stall locally
        assertFalse(nodeC.repo.activateElectedTerm(2L));
        assertEquals(1L, nodeA.repo.getClusterClockState().leaderEpoch);

        // Elected winner node-b activates cleanly without waiting on dead/partitioned node-a
        assertTrue(nodeB.repo.activateElectedTerm(2L));
        PredictionHistoryRepositoryImpl.ClusterClockState activated = nodeB.repo.getClusterClockState();
        assertEquals(2L, activated.currentTerm);
        assertEquals(2L, activated.leaderEpoch);
        assertTrue(activated.termActivated);
        // Single +20,000 ms outage recovery leap applied cleanly (101_000 -> 121_000)
        assertEquals(121_000L, activated.consensusEpochMs);

        // Former leader node-a STILL blocked after node-b activation!
        assertFalse(nodeA.repo.advanceClockTick(1_000L));
        assertEquals(121_000L, nodeB.repo.getClusterClockState().consensusEpochMs);

        // Restarted node boots in AWAITING_FRESH_TICK (CLOCK_UNAVAILABLE until observing genuine tick/epoch advance)
        nodeC.repo.forceClearInMemoryLeaderTokenForRestartTest();
        assertThrows(PredictionHistoryRepository.ClockUnavailableException.class, () -> nodeC.repo.currentClockSnapshot());
        assertTrue(nodeB.repo.advanceClockTick(1_000L)); // hb 1 -> 2
        assertNotNull(nodeC.repo.currentClockSnapshot()); // first read sees hb=2 baseline, still awaiting fresh advance
        assertTrue(nodeB.repo.advanceClockTick(1_000L)); // hb 2 -> 3
        assertEquals(123_000L, nodeC.repo.currentClockSnapshot().getConsensusEpochMs());
    }

    // --- FI-25: 512 Failed-Map Ticks Block Pruning, 20s Boundary Expiry, Cold-Boot State Loss, REJECTED TTL ---

    @Test
    public void fi25_failedMapLogicalTicksBlockPruningAndExactBoundaryExpiryAndStateLossGuard() throws Exception {
        String mac = "AA:BB:CC:22:00:06";
        HostKey hk = HostKey.of(mac, "NONE");
        store.putHost(hk, new HostSecurityRecord(mac, "10.10.10.25", System.currentTimeMillis()));

        // Commit prediction at current clock (101_000 ms, committedLogicalTick = 2)
        Response ok = postIngest(nodeA, makePredictionJson("pred-prune-test", mac, null, "col-p", 1L, "PortScan", 1, 1.0, true));
        assertEquals(200, ok.getStatus());

        // Advance consensus time > 600,000 ms using a single committed tick jump (committedLogicalTick moves +1 -> 3)
        assertTrue(nodeA.repo.advanceClockTick(650_000L));

        // Now execute 512 raw AtomicCounter increments WITHOUT committing to clusterClockMap (allocatedLogicalTick += 512)
        long startRaw = cluster.logicalTickCounter.get();
        for (int i = 0; i < 512; i++) {
            nodeA.repo.allocateRawLogicalTickWithoutClockCommit();
        }
        assertEquals(startRaw + 512L, cluster.logicalTickCounter.get());
        assertEquals(3L, nodeA.repo.currentClockSnapshot().getCommittedLogicalTick());

        // Pruning MUST return EMPTY despite deltaConsensusMs > 600_000 ms and allocatedLogicalTick > +512!
        HostSecurityRecord withMarker = store.getHost(hk);
        assertTrue(nodeA.repo.selectPrunableMarkerKeys(hk, withMarker.getAppliedMutations()).isEmpty());

        // Even 1 subsequent successful clock map commit increments committedLogicalTick by +1 (NOT +513!) -> STILL 0 pruned!
        assertTrue(nodeA.repo.advanceClockTick(1_000L));
        assertEquals(4L, nodeA.repo.currentClockSnapshot().getCommittedLogicalTick());
        assertTrue(nodeA.repo.selectPrunableMarkerKeys(hk, withMarker.getAppliedMutations()).isEmpty());

        // Exact 20,000 ms lease-expiry boundary check: lastRenewed=100_000, expiresAt=115_000, skew=5_000 -> deadline=120_000
        PredictionClaimLease claim = new PredictionClaimLease();
        claim.setLastRenewedConsensusMs(100_000L);
        claim.setLeaseDurationMs(15_000L);
        claim.setExpiresAtConsensusMs(115_000L);
        claim.setMaxClockSkewMs(5_000L);
        assertFalse(PredictionClaimLease.isExpired(claim, 119_999L));
        assertTrue(PredictionClaimLease.isExpired(claim, 120_000L));
        assertTrue(PredictionClaimLease.isExpired(claim, 120_001L));

        // REJECTED 24h consensus retention across outage & post-recovery crossing
        PredictionClaimLease rejClaim = new PredictionClaimLease();
        rejClaim.setState(PredictionClaimLease.STATE_REJECTED);
        rejClaim.setRejectedUntilConsensusMs(86_500_000L);
        assertFalse(PredictionClaimLease.isRejectedExpired(rejClaim, null)); // CLOCK_UNAVAILABLE -> non-expiring
        assertFalse(PredictionClaimLease.isRejectedExpired(rejClaim, 86_499_999L));
        assertTrue(PredictionClaimLease.isRejectedExpired(rejClaim, 86_500_000L));

        // Also test live REJECTED replay blocked during outage, and recoverable after consensus time advances past deadline
        Response badRej = postIngest(nodeA, makePredictionJson("pred-rej-ttl", mac, null, "col-p", 2L, "PortScan", 1, 1.5, true));
        assertEquals(400, badRej.getStatus());
        long rejDeadline = JSON.readValue(cluster.predictionClaimsMap.get(mac + "|NONE|pred-rej-ttl").value(), PredictionClaimLease.class).getRejectedUntilConsensusMs();
        long curConsensus = nodeA.repo.currentClockSnapshot().getConsensusEpochMs();
        assertTrue(nodeA.repo.advanceClockTick((rejDeadline - curConsensus) + 1_000L));
        Response afterTtlOk = postIngest(nodeA, makePredictionJson("pred-rej-ttl", mac, null, "col-p", 2L, "PortScan", 1, 1.0, true));
        assertEquals(200, afterTtlOk.getStatus());

        // Cold boot vs accidental state loss: wiping clusterClockMap while claims exist -> CLOCK_STATE_LOSS_DETECTED -> 503
        cluster.clockMap.remove(PredictionHistoryRepositoryImpl.CLUSTER_CLOCK_KEY);
        assertFalse(nodeA.repo.tryInitializeCleanColdBoot(cluster.virtualNanoTime.get()));
        assertTrue(nodeA.repo.isClockStateLossDetected());
        Response blockedOnStateLoss = postIngest(nodeA, makePredictionJson("pred-after-wipe", mac, null, "col-p", 3L, "PortScan", 1, 1.0, true));
        assertEquals(503, blockedOnStateLoss.getStatus());
        // Intact APPLIED claim replays MUST STILL return 409 Conflict even during state loss!
        Response replayDuringStateLoss = postIngest(nodeA, makePredictionJson("pred-prune-test", mac, null, "col-p", 1L, "PortScan", 1, 1.0, true));
        assertEquals(409, replayDuringStateLoss.getStatus());
        assertEquals("APPLIED", parseEntity(replayDuringStateLoss).path("conflictType").asText());
    }

    // --- FI-26: Sequence Collision vs Ownership, Multi-VLAN & "NONE", Malformed MAC, Marker Integrity R12 ---

    @Test
    public void fi26_sequenceCollisionOwnership_macVlanIsolationAndNoneVsOmittedAndMarkerTamperingR12() throws Exception {
        // 1. Multi-VLAN same MAC: VLAN-10 vs VLAN-20 isolated independently, omitted vlanId fails closed 400
        String sharedMac = "AA:BB:CC:11:22:33";
        HostKey keyV10 = HostKey.of(sharedMac, "VLAN-10");
        HostKey keyV20 = HostKey.of(sharedMac, "VLAN-20");
        store.putHost(keyV10, new HostSecurityRecord(sharedMac, "10.10.1.10", System.currentTimeMillis()));
        store.putHost(keyV20, new HostSecurityRecord(sharedMac, "10.10.2.20", System.currentTimeMillis()));

        Response ambig = postIngest(nodeA, makePredictionJson("pred-mv-1", sharedMac, null, "col-mv", 1L, "PortScan", 1, 1.0, true));
        assertEquals(400, ambig.getStatus());
        assertTrue(parseEntity(ambig).path("error").asText().contains("Ambiguous"));

        assertEquals(200, postIngest(nodeA, makePredictionJson("pred-mv-1", sharedMac, "VLAN-10", "col-mv", 1L, "PortScan", 1, 1.0, true)).getStatus());
        assertEquals(40.0f, store.getHost(keyV10).getTrustScore(), 0.01f);
        assertEquals(50.0f, store.getHost(keyV20).getTrustScore(), 0.01f);

        // Same predictionId on VLAN-20 is distinct host identity -> succeeds!
        assertEquals(200, postIngest(nodeB, makePredictionJson("pred-mv-1", sharedMac, "VLAN-20", "col-mv", 2L, "PortScan", 1, 1.0, true)).getStatus());
        assertEquals(40.0f, store.getHost(keyV20).getTrustScore(), 0.01f);
        assertEquals(409, postIngest(nodeC, makePredictionJson("pred-mv-1", sharedMac, "VLAN-10", "col-mv", 1L, "PortScan", 1, 1.0, true)).getStatus());

        // 2. Explicit vlanId="NONE" must NOT fall back to "VLAN-1"
        String vlan1OnlyMac = "AA:BB:CC:11:22:44";
        store.putHost(HostKey.of(vlan1OnlyMac, "VLAN-1"), new HostSecurityRecord(vlan1OnlyMac, "10.10.1.44", System.currentTimeMillis()));
        Response explicitNoneMiss = postIngest(nodeA, makePredictionJson("pred-none-strict", vlan1OnlyMac, "NONE", "col-mv", 3L, "PortScan", 1, 1.0, true));
        assertEquals(400, explicitNoneMiss.getStatus());
        assertEquals(50.0f, store.getHost(HostKey.of(vlan1OnlyMac, "VLAN-1")).getTrustScore(), 0.01f);

        // 3. Malformed, blank, all-zero, broadcast MACs rejected 400 with ZERO claim/host writes
        int claimsBefore = cluster.predictionClaimsMap.size();
        for (String badMac : new String[]{"00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF", "not-a-mac", "  ", "11:22:33:44:55"}) {
            Response rBadMac = postIngest(nodeA, makePredictionJson("pred-bad-mac", badMac, null, "col-mv", 99L, "PortScan", 1, 1.0, true));
            assertEquals(400, rBadMac.getStatus());
        }
        assertEquals(claimsBefore, cluster.predictionClaimsMap.size());

        // 4. R11a/R11b/R11c: Same seqKey, different predictionId + inconsistent claim ownership never promotes incoming pred-B
        HostKey singleKey = HostKey.of("AA:BB:CC:11:22:55", "NONE");
        store.putHost(singleKey, new HostSecurityRecord("AA:BB:CC:11:22:55", "10.10.1.55", System.currentTimeMillis()));
        // Simulate pred-A crash after Host CAS with missing sequenceClaim? Inject IN_PROGRESS sequenceClaim owned by pred-A + APPLIED Host marker on pred-A!
        String predAKey = singleKey.getMacAddress() + "|NONE|pred-owner-a";
        PredictionClaimLease inProgSeq = new PredictionClaimLease();
        inProgSeq.setState(PredictionClaimLease.STATE_IN_PROGRESS);
        inProgSeq.setPredKey(predAKey);
        inProgSeq.setMac(singleKey.getMacAddress());
        inProgSeq.setVlanId("NONE");
        inProgSeq.setPredictionId("pred-owner-a");
        inProgSeq.setCollectorId("col-col");
        inProgSeq.setSequenceNumber(77L);
        inProgSeq.setFencingEpoch(1L);
        inProgSeq.setClaimToken("tok-a");
        cluster.sequenceClaimsMap.put("col-col|77", JSON.writeValueAsString(inProgSeq));
        PredictionClaimLease inProgPredA = new PredictionClaimLease();
        inProgPredA.setState(PredictionClaimLease.STATE_IN_PROGRESS);
        inProgPredA.setPredKey(predAKey);
        inProgPredA.setMac(singleKey.getMacAddress());
        inProgPredA.setVlanId("NONE");
        inProgPredA.setPredictionId("pred-owner-a");
        cluster.predictionClaimsMap.put(predAKey, JSON.writeValueAsString(inProgPredA));

        // Incoming pred-B tries seq 77 -> R11b returns 409 CONFLICT_SEQUENCE and leaves pred-B absent (NOT APPLIED!)
        Response r11bResp = postIngest(nodeB, makePredictionJson("pred-collider-b", singleKey.getMacAddress(), null, "col-col", 77L, "PortScan", 1, 1.0, true));
        assertEquals(409, r11bResp.getStatus());
        assertEquals("SEQUENCE_COLLISION", parseEntity(r11bResp).path("conflictType").asText());
        assertNull(cluster.predictionClaimsMap.get(singleKey.getMacAddress() + "|NONE|pred-collider-b"));

        // Orphan cleanup R11c: pred-A removed (unapplied), pred-B re-submitted on seq 77 clears orphan and succeeds!
        cluster.predictionClaimsMap.remove(predAKey);
        Response r11cResp = postIngest(nodeB, makePredictionJson("pred-collider-b", singleKey.getMacAddress(), null, "col-col", 77L, "PortScan", 1, 1.0, true));
        assertEquals(200, r11cResp.getStatus());

        // 5. R12: Tampered "pred:" marker bytes on Host fails closed 503 MARKER_INTEGRITY_ERROR (0 deductions!)
        HostSecurityRecord cur55 = store.getHost(singleKey);
        String tamperedKey = PredictionHistoryRepositoryImpl.buildMarkerKey(singleKey.getMacAddress() + "|NONE|pred-tampered");
        HostSecurityRecord tamperedHost = cur55.withFencedPredictionMutation(
                cur55.getTrustScore(), cur55.getBehaviourScore(), cur55.getRiskScore(),
                null, false, tamperedKey, "{\"schemaVersion\":1,\"sha256\":\"deadbeef\"}".getBytes(StandardCharsets.UTF_8), 9L, "bad");
        assertTrue(store.putHostIfVersionMatches(singleKey, tamperedHost, cur55.getVersion()));

        float trustBeforeR12 = store.getHost(singleKey).getTrustScore();
        Response r12Resp = postIngest(nodeA, makePredictionJson("pred-tampered", singleKey.getMacAddress(), null, "col-col", 78L, "PortScan", 1, 1.0, true));
        assertEquals(503, r12Resp.getStatus());
        assertEquals(trustBeforeR12, store.getHost(singleKey).getTrustScore(), 0.01f);
        assertTrue(store.getHost(singleKey).hasAppliedMutation(tamperedKey));
    }

    // --- Offline Multi-Node Test Harness Infrastructure ---

    private static void setField(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static final class SharedClusterHarness {
        final InMemoryConsistentMap<String, String> predictionClaimsMap = new InMemoryConsistentMap<>("sdn-sentinel-prediction-claims-v1");
        final InMemoryConsistentMap<String, String> sequenceClaimsMap = new InMemoryConsistentMap<>("sdn-sentinel-sequence-claims-v1");
        final InMemoryConsistentMap<String, String> historyMap = new InMemoryConsistentMap<>("sdn-sentinel-prediction-history-v1");
        final InMemoryConsistentMap<String, String> clockMap = new InMemoryConsistentMap<>("sdn-sentinel-cluster-clock-v1");
        final InMemoryAtomicCounter logicalTickCounter = new InMemoryAtomicCounter("sdn-sentinel-prediction-logical-tick");
        final InMemoryAtomicCounter fenceSeqCounter = new InMemoryAtomicCounter("sdn-sentinel-prediction-fence-seq");
        final SecurityStoreImpl sharedStore = new SecurityStoreImpl();
        final Set<ControllerNode> clusterNodes = new LinkedHashSet<>();
        final AtomicLong virtualNanoTime = new AtomicLong(1_000_000_000L);

        SharedClusterHarness() {
            sharedStore.setHostMapV2(new InMemoryConsistentMap<>("sdn-sentinel-hosts-v2"));
            sharedStore.setHostMapV3(new InMemoryConsistentMap<>("sdn-sentinel-hosts-v3"));
            sharedStore.setPolicyMap(new InMemoryConsistentMap<>("sdn-sentinel-policies-v2"));
            sharedStore.setAssetMap(new InMemoryConsistentMap<>("sdn-sentinel-protected-assets-v2"));
            clusterNodes.add(new DefaultControllerNode(NodeId.nodeId("node-a"), org.onlab.packet.IpAddress.valueOf("127.0.0.1")));
            clusterNodes.add(new DefaultControllerNode(NodeId.nodeId("node-b"), org.onlab.packet.IpAddress.valueOf("127.0.0.2")));
            clusterNodes.add(new DefaultControllerNode(NodeId.nodeId("node-c"), org.onlab.packet.IpAddress.valueOf("127.0.0.3")));
        }

        void advanceVirtualMs(long ms) {
            virtualNanoTime.addAndGet(ms * 1_000_000L);
        }

        NodeRuntime createNode(String nodeId) throws Exception {
            StorageService nodeStorage = new StorageServiceBridge(this);
            ClusterService nodeCluster = new StubClusterService(nodeId, clusterNodes);
            PredictionHistoryRepositoryImpl repo = new PredictionHistoryRepositoryImpl();
            repo.setStorageService(nodeStorage);
            repo.setClusterService(nodeCluster);
            repo.setSecurityStoreService(sharedStore);
            repo.setNanoTimeSource(virtualNanoTime::get);
            repo.setStartBackgroundClockTicker(false);
            invokeLifecycle(repo, "activate");
            applyHealthyStorageBaseline(repo);

            AttackSeverityPolicyImpl severityPolicy = new AttackSeverityPolicyImpl();
            PredictionEvaluationPolicyImpl evalPolicy = new PredictionEvaluationPolicyImpl();
            setField(evalPolicy, "severityPolicy", severityPolicy);

            EventBusSecurityService eventBus = new EventBusSecurityService();
            TrustManagerImpl tm = new TrustManagerImpl();
            setField(tm, "storageService", sharedStore);
            setField(tm, "auditService", new NoOpAuditService());
            setField(tm, "securityService", eventBus);
            setField(tm, "evaluationPolicy", evalPolicy);
            setField(tm, "recoveryPolicy", new TrustRecoveryPolicyImpl());
            setField(tm, "predictionHistoryRepo", repo);
            setField(tm, "attackSeverityPolicy", severityPolicy);

            PredictionValidatorImpl val = new PredictionValidatorImpl();
            setField(val, "repository", repo);
            setField(val, "trustManager", tm);

            PolicyEngineImpl pe = new PolicyEngineImpl();
            setField(pe, "securityStoreService", sharedStore);
            setField(pe, "trustManagerService", tm);
            setField(pe, "predictionHistoryRepo", repo);
            setField(pe, "securityService", eventBus);
            invokeLifecycle(pe, "activate");

            TestPredictionWebResource res = new TestPredictionWebResource(val, repo, tm);
            return new NodeRuntime(repo, tm, val, pe, res);
        }

        static void applyHealthyStorageBaseline(PredictionHistoryRepositoryImpl repo) {
            repo.getStorageMonitor().setTestDiskPercentOverride(25.0);
            repo.getStorageMonitor().setTestFreeDiskBytesOverride(20L * 1024L * 1024L * 1024L);
        }

        private static void invokeLifecycle(Object target, String method) throws Exception {
            java.lang.reflect.Method m = target.getClass().getDeclaredMethod(method);
            m.setAccessible(true);
            m.invoke(target);
        }
    }

    private static final class NodeRuntime {
        final PredictionHistoryRepositoryImpl repo;
        final TrustManagerImpl trustManager;
        final PredictionValidatorImpl validator;
        final PolicyEngineImpl policyEngine;
        final TestPredictionWebResource resource;

        NodeRuntime(PredictionHistoryRepositoryImpl repo, TrustManagerImpl trustManager,
                    PredictionValidatorImpl validator, PolicyEngineImpl policyEngine, TestPredictionWebResource resource) {
            this.repo = repo;
            this.trustManager = trustManager;
            this.validator = validator;
            this.policyEngine = policyEngine;
            this.resource = resource;
        }
    }

    private static final class TestPredictionWebResource extends PredictionWebResource {
        private final PredictionValidator validator;
        private final PredictionHistoryRepository repo;
        private final TrustManagerService trustManager;

        TestPredictionWebResource(PredictionValidator validator,
                                  PredictionHistoryRepository repo,
                                  TrustManagerService trustManager) {
            this.validator = validator;
            this.repo = repo;
            this.trustManager = trustManager;
        }

        @Override
        @SuppressWarnings("unchecked")
        public <T> T get(Class<T> serviceClass) {
            if (serviceClass == PredictionValidator.class) return (T) validator;
            if (serviceClass == PredictionHistoryRepository.class) return (T) repo;
            if (serviceClass == TrustManagerService.class) return (T) trustManager;
            return null;
        }
    }

    private static final class StorageServiceBridge implements StorageService {
        private final SharedClusterHarness harness;

        StorageServiceBridge(SharedClusterHarness harness) {
            this.harness = harness;
        }

        @Override
        @SuppressWarnings("unchecked")
        public <K, V> ConsistentMapBuilder<K, V> consistentMapBuilder() {
            return new ConsistentMapBuilder<K, V>() {
                private String mapName;

                @Override
                public ConsistentMapBuilder<K, V> withName(String name) {
                    this.mapName = name;
                    return this;
                }

                @Override
                public ConsistentMapBuilder<K, V> withSerializer(Serializer serializer) {
                    return this;
                }

                @Override
                public ConsistentMap<K, V> build() {
                    if (PredictionHistoryRepositoryImpl.PREDICTION_CLAIMS_MAP_NAME.equals(mapName)) {
                        return (ConsistentMap<K, V>) harness.predictionClaimsMap;
                    }
                    if (PredictionHistoryRepositoryImpl.SEQUENCE_CLAIMS_MAP_NAME.equals(mapName)) {
                        return (ConsistentMap<K, V>) harness.sequenceClaimsMap;
                    }
                    if (PredictionHistoryRepositoryImpl.HISTORY_MAP_NAME.equals(mapName)) {
                        return (ConsistentMap<K, V>) harness.historyMap;
                    }
                    if (PredictionHistoryRepositoryImpl.CLUSTER_CLOCK_MAP_NAME.equals(mapName)) {
                        return (ConsistentMap<K, V>) harness.clockMap;
                    }
                    return new InMemoryConsistentMap<>(mapName);
                }

                @Override
                public org.onosproject.store.service.AsyncConsistentMap<K, V> buildAsyncMap() {
                    throw new UnsupportedOperationException();
                }
            };
        }

        @Override
        public AtomicCounter getAtomicCounter(String name) {
            if (PredictionHistoryRepositoryImpl.LOGICAL_TICK_COUNTER_NAME.equals(name)) {
                return harness.logicalTickCounter;
            }
            if (PredictionHistoryRepositoryImpl.FENCE_SEQ_COUNTER_NAME.equals(name)) {
                return harness.fenceSeqCounter;
            }
            return new InMemoryAtomicCounter(name);
        }

        @Override public AtomicCounterBuilder atomicCounterBuilder() { throw new UnsupportedOperationException(); }
        @Override public <K, V> org.onosproject.store.service.EventuallyConsistentMapBuilder<K, V> eventuallyConsistentMapBuilder() { throw new UnsupportedOperationException(); }
        @Override public <V> org.onosproject.store.service.DocumentTreeBuilder<V> documentTreeBuilder() { throw new UnsupportedOperationException(); }
        @Override public <V> org.onosproject.store.service.ConsistentTreeMapBuilder<V> consistentTreeMapBuilder() { throw new UnsupportedOperationException(); }
        @Override public <K, V> org.onosproject.store.service.ConsistentMultimapBuilder<K, V> consistentMultimapBuilder() { throw new UnsupportedOperationException(); }
        @Override public <K> org.onosproject.store.service.AtomicCounterMapBuilder<K> atomicCounterMapBuilder() { throw new UnsupportedOperationException(); }
        @Override public <E> org.onosproject.store.service.DistributedSetBuilder<E> setBuilder() { throw new UnsupportedOperationException(); }
        @Override public org.onosproject.store.service.AtomicIdGeneratorBuilder atomicIdGeneratorBuilder() { throw new UnsupportedOperationException(); }
        @Override public <V> org.onosproject.store.service.AtomicValueBuilder<V> atomicValueBuilder() { throw new UnsupportedOperationException(); }
        @Override public org.onosproject.store.service.DistributedLockBuilder lockBuilder() { throw new UnsupportedOperationException(); }
        @Override public org.onosproject.store.service.LeaderElectorBuilder leaderElectorBuilder() { throw new UnsupportedOperationException(); }
        @Override public <T> org.onosproject.store.service.TopicBuilder<T> topicBuilder() { throw new UnsupportedOperationException(); }
        @Override public <E> org.onosproject.store.service.WorkQueueBuilder<E> workQueueBuilder() { throw new UnsupportedOperationException(); }
        @Override public org.onosproject.store.service.TransactionContextBuilder transactionContextBuilder() { throw new UnsupportedOperationException(); }
        @Override public <E> org.onosproject.store.service.WorkQueue<E> getWorkQueue(String n, Serializer s) { throw new UnsupportedOperationException(); }
        @Override public <V> org.onosproject.store.service.AsyncDocumentTree<V> getDocumentTree(String n, Serializer s) { throw new UnsupportedOperationException(); }
        @Override public <K, V> org.onosproject.store.service.AsyncConsistentMultimap<K, V> getAsyncSetMultimap(String n, Serializer s) { throw new UnsupportedOperationException(); }
        @Override public <V> org.onosproject.store.service.AsyncConsistentTreeMap<V> getAsyncTreeMap(String n, Serializer s) { throw new UnsupportedOperationException(); }
        @Override public <T> org.onosproject.store.service.Topic<T> getTopic(String n, Serializer s) { throw new UnsupportedOperationException(); }
    }

    private static final class StubClusterService implements ClusterService {
        private final ControllerNode localNode;
        private final Set<ControllerNode> allNodes;

        StubClusterService(String localNodeId, Set<ControllerNode> allNodes) {
            this.localNode = allNodes.stream()
                    .filter(n -> n.id().toString().equals(localNodeId))
                    .findFirst()
                    .orElse(new DefaultControllerNode(NodeId.nodeId(localNodeId), org.onlab.packet.IpAddress.valueOf("127.0.0.1")));
            this.allNodes = allNodes;
        }

        @Override public ControllerNode getLocalNode() { return localNode; }
        @Override public Set<ControllerNode> getNodes() { return Collections.unmodifiableSet(allNodes); }
        @Override public Set<org.onosproject.cluster.Node> getConsensusNodes() { return Collections.emptySet(); }
        @Override public ControllerNode getNode(NodeId nodeId) {
            return allNodes.stream().filter(n -> n.id().equals(nodeId)).findFirst().orElse(null);
        }
        @Override public ControllerNode.State getState(NodeId nodeId) { return ControllerNode.State.ACTIVE; }
        @Override public Version getVersion(NodeId nodeId) { return Version.version(2, 7, "0", null); }
        @Override public void addListener(ClusterEventListener listener) {}
        @Override public void removeListener(ClusterEventListener listener) {}
    }

    private static final class InMemoryAtomicCounter implements AtomicCounter {
        private final String name;
        private final AtomicLong value = new AtomicLong(0L);

        InMemoryAtomicCounter(String name) { this.name = name; }

        @Override public String name() { return name; }
        @Override public long incrementAndGet() { return value.incrementAndGet(); }
        @Override public long getAndIncrement() { return value.getAndIncrement(); }
        @Override public long getAndAdd(long delta) { return value.getAndAdd(delta); }
        @Override public long addAndGet(long delta) { return value.addAndGet(delta); }
        @Override public void set(long v) { value.set(v); }
        @Override public boolean compareAndSet(long expectedValue, long updateValue) { return value.compareAndSet(expectedValue, updateValue); }
        @Override public long get() { return value.get(); }
    }

    private static class DelegatingFailingStore implements SecurityStoreService {
        private final SecurityStoreImpl delegate;
        private final CountDownLatch entered;
        private final CountDownLatch release;

        DelegatingFailingStore(SecurityStoreImpl delegate, CountDownLatch entered, CountDownLatch release) {
            this.delegate = delegate;
            this.entered = entered;
            this.release = release;
        }

        @Override public HostSecurityRecord getHost(HostKey key) { return delegate.getHost(key); }
        @Override public HostSecurityRecord getHostByMac(String mac) { return delegate.getHostByMac(mac); }
        @Override public void putHost(HostKey key, HostSecurityRecord record) {}
        @Override public HostSecurityRecord registerOrUpdateLocation(org.sdnsentinel.security.model.HostLocationContext ctx) { return delegate.registerOrUpdateLocation(ctx); }
        @Override public HostSecurityRecord removeHost(HostKey key) { return delegate.removeHost(key); }
        @Override public List<HostSecurityRecord> getAllHosts() { return delegate.getAllHosts(); }
        @Override public HostSecurityRecord updateState(HostKey key, SecurityState s) { return delegate.updateState(key, s); }
        @Override public boolean applyPolicy(org.sdnsentinel.security.model.PolicyDecision d) { return delegate.applyPolicy(d); }
        @Override public int getHostCount() { return delegate.getHostCount(); }
        @Override public int getPolicyCount() { return delegate.getPolicyCount(); }
        @Override public Policy getPolicy(String id, int v) { return delegate.getPolicy(id, v); }
        @Override public void putPolicy(Policy p) { delegate.putPolicy(p); }
        @Override public List<Policy> getAllPolicies() { return delegate.getAllPolicies(); }
        @Override public ProtectedAsset getProtectedAsset(String id) { return delegate.getProtectedAsset(id); }
        @Override public void putProtectedAsset(ProtectedAsset a) { delegate.putProtectedAsset(a); }
        @Override public ProtectedAsset removeProtectedAsset(String id) { return delegate.removeProtectedAsset(id); }
        @Override public List<ProtectedAsset> getAllProtectedAssets() { return delegate.getAllProtectedAssets(); }
        @Override public void clearAndPutProtectedAssets(Map<String, ProtectedAsset> m) { delegate.clearAndPutProtectedAssets(m); }
        @Override public String runAcceptanceTests() { return "OK"; }
        @Override public HostSecurityRecord updateTrust(HostKey key, float t, float b, float r) { return null; }

        @Override
        public boolean putHostIfVersionMatches(HostKey key, HostSecurityRecord newRecord, long expectedVersion) {
            entered.countDown();
            try { release.await(5, TimeUnit.SECONDS); } catch (InterruptedException ignored) { Thread.currentThread().interrupt(); }
            return false;
        }
    }

    private static class NoOpAuditService implements AuditService {
        @Override public void logAudit(AuditEntry entry) {}
        @Override public List<AuditEntry> getRecentAuditEntries(int limit) { return Collections.emptyList(); }
        @Override public List<AuditEntry> getAuditEntriesByMac(String mac) { return Collections.emptyList(); }
        @Override public List<AuditEntry> getAuditEntriesByCorrelationId(String correlationId) { return Collections.emptyList(); }
    }

    private static class EventBusSecurityService implements SecurityService {
        private final List<SecurityListener> listeners = new CopyOnWriteArrayList<>();

        @Override public void addListener(SecurityListener listener) { if (listener != null) listeners.add(listener); }
        @Override public void removeListener(SecurityListener listener) { listeners.remove(listener); }
        @Override public org.sdnsentinel.security.model.EnforcementResponse submitEnforcement(org.sdnsentinel.security.model.EnforcementRequest r) { return null; }
        @Override public HostSecurityRecord getHostRecord(String mac) { return null; }
        @Override public List<HostSecurityRecord> getAllHostRecords() { return Collections.emptyList(); }
        @Override public boolean clearHostEnforcement(String mac) { return false; }
        @Override public int clearAllEnforcements() { return 0; }
        @Override public void publish(SecurityEvent event) {
            for (SecurityListener l : listeners) {
                l.event(event);
            }
        }
    }

    private static class InMemoryConsistentMap<K, V> implements ConsistentMap<K, V> {
        private final String mapName;
        private final Map<K, Versioned<V>> map = new ConcurrentHashMap<>();
        private final List<MapEventListener<K, V>> listeners = new CopyOnWriteArrayList<>();
        final AtomicBoolean failOperations = new AtomicBoolean(false);
        final AtomicBoolean suppressListeners = new AtomicBoolean(false);
        private long version = 1L;

        InMemoryConsistentMap(String mapName) {
            this.mapName = mapName;
        }

        private void checkHealthy() {
            if (failOperations.get()) {
                throw new StorageException("Simulated Atomix failure on " + mapName);
            }
        }

        private void notifyListeners(MapEvent.Type type, K key, Versioned<V> newVer, Versioned<V> oldVer) {
            if (suppressListeners.get()) {
                return;
            }
            MapEvent<K, V> ev = new MapEvent<>(mapName, key, newVer, oldVer);
            for (MapEventListener<K, V> l : listeners) {
                l.event(ev);
            }
        }

        @Override public String name() { return mapName; }
        @Override public DistributedPrimitive.Type primitiveType() { return DistributedPrimitive.Type.CONSISTENT_MAP; }
        @Override public int size() { checkHealthy(); return map.size(); }
        @Override public boolean isEmpty() { checkHealthy(); return map.isEmpty(); }
        @Override public boolean containsKey(K key) { checkHealthy(); return map.containsKey(key); }
        @Override public boolean containsValue(V value) { checkHealthy(); return false; }
        @Override public Versioned<V> get(K key) { checkHealthy(); return map.get(key); }
        @Override public Versioned<V> getOrDefault(K key, V defaultValue) { checkHealthy(); return map.getOrDefault(key, new Versioned<>(defaultValue, 0)); }

        @Override
        public synchronized Versioned<V> computeIfAbsent(K key, Function<? super K, ? extends V> fn) {
            checkHealthy();
            Versioned<V> cur = map.get(key);
            if (cur == null || cur.value() == null) {
                V next = fn.apply(key);
                if (next == null) return null;
                Versioned<V> ver = new Versioned<>(next, version++);
                map.put(key, ver);
                notifyListeners(MapEvent.Type.INSERT, key, ver, null);
                return ver;
            }
            return cur;
        }

        @Override
        public synchronized Versioned<V> compute(K key, BiFunction<? super K, ? super V, ? extends V> fn) {
            checkHealthy();
            Versioned<V> cur = map.get(key);
            V curVal = cur == null ? null : cur.value();
            V next = fn.apply(key, curVal);
            if (next == null) {
                if (cur != null) {
                    map.remove(key);
                    notifyListeners(MapEvent.Type.REMOVE, key, null, cur);
                }
                return null;
            }
            if (cur != null && next == curVal) {
                return cur;
            }
            Versioned<V> ver = new Versioned<>(next, version++);
            map.put(key, ver);
            notifyListeners(cur == null ? MapEvent.Type.INSERT : MapEvent.Type.UPDATE, key, ver, cur);
            return ver;
        }

        @Override
        public synchronized Versioned<V> computeIfPresent(K key, BiFunction<? super K, ? super V, ? extends V> fn) {
            checkHealthy();
            Versioned<V> cur = map.get(key);
            if (cur == null || cur.value() == null) return null;
            V next = fn.apply(key, cur.value());
            if (next == null) {
                map.remove(key);
                notifyListeners(MapEvent.Type.REMOVE, key, null, cur);
                return null;
            }
            if (next == cur.value()) {
                return cur;
            }
            Versioned<V> ver = new Versioned<>(next, version++);
            map.put(key, ver);
            notifyListeners(MapEvent.Type.UPDATE, key, ver, cur);
            return ver;
        }

        @Override public synchronized Versioned<V> computeIf(K key, Predicate<? super V> cond, BiFunction<? super K, ? super V, ? extends V> fn) {
            return compute(key, fn);
        }

        @Override public synchronized Versioned<V> put(K key, V value) {
            checkHealthy();
            Versioned<V> old = map.put(key, new Versioned<>(value, version++));
            notifyListeners(old == null ? MapEvent.Type.INSERT : MapEvent.Type.UPDATE, key, map.get(key), old);
            return old;
        }

        @Override public synchronized Versioned<V> putAndGet(K key, V value) {
            checkHealthy();
            Versioned<V> old = map.get(key);
            Versioned<V> v = new Versioned<>(value, version++);
            map.put(key, v);
            notifyListeners(old == null ? MapEvent.Type.INSERT : MapEvent.Type.UPDATE, key, v, old);
            return v;
        }

        @Override public synchronized Versioned<V> remove(K key) {
            checkHealthy();
            Versioned<V> old = map.remove(key);
            if (old != null) notifyListeners(MapEvent.Type.REMOVE, key, null, old);
            return old;
        }

        @Override public synchronized void clear() { checkHealthy(); map.clear(); }
        @Override public Set<K> keySet() { checkHealthy(); return map.keySet(); }
        @Override public Collection<Versioned<V>> values() { checkHealthy(); return map.values(); }
        @Override public Set<Map.Entry<K, Versioned<V>>> entrySet() { checkHealthy(); return map.entrySet(); }

        @Override
        public synchronized Versioned<V> putIfAbsent(K key, V value) {
            checkHealthy();
            Versioned<V> cur = map.get(key);
            if (cur != null) return cur;
            Versioned<V> ver = new Versioned<>(value, version++);
            map.put(key, ver);
            notifyListeners(MapEvent.Type.INSERT, key, ver, null);
            return null;
        }

        @Override
        public synchronized boolean remove(K key, V value) {
            checkHealthy();
            Versioned<V> c = map.get(key);
            if (c != null && Objects.equals(c.value(), value)) {
                map.remove(key);
                notifyListeners(MapEvent.Type.REMOVE, key, null, c);
                return true;
            }
            return false;
        }

        @Override
        public synchronized boolean remove(K key, long expectedVersion) {
            checkHealthy();
            Versioned<V> c = map.get(key);
            if (c != null && c.version() == expectedVersion) {
                map.remove(key);
                notifyListeners(MapEvent.Type.REMOVE, key, null, c);
                return true;
            }
            return false;
        }

        @Override
        public synchronized Versioned<V> replace(K key, V value) {
            checkHealthy();
            Versioned<V> cur = map.get(key);
            if (cur != null) {
                Versioned<V> ver = new Versioned<>(value, version++);
                map.put(key, ver);
                notifyListeners(MapEvent.Type.UPDATE, key, ver, cur);
                return cur;
            }
            return null;
        }

        @Override
        public synchronized boolean replace(K key, V oldValue, V newValue) {
            checkHealthy();
            Versioned<V> c = map.get(key);
            if (c != null && Objects.equals(c.value(), oldValue)) {
                Versioned<V> next = new Versioned<>(newValue, version++);
                map.put(key, next);
                notifyListeners(MapEvent.Type.UPDATE, key, next, c);
                return true;
            }
            return false;
        }

        @Override
        public synchronized boolean replace(K key, long oldVersion, V newValue) {
            checkHealthy();
            Versioned<V> c = map.get(key);
            if (c != null && c.version() == oldVersion) {
                Versioned<V> next = new Versioned<>(newValue, version++);
                map.put(key, next);
                notifyListeners(MapEvent.Type.UPDATE, key, next, c);
                return true;
            }
            return false;
        }

        @Override
        public Map<K, V> asJavaMap() {
            checkHealthy();
            Map<K, V> out = new HashMap<>();
            map.forEach((k, v) -> out.put(k, v.value()));
            return out;
        }

        @Override public Iterator<Map.Entry<K, Versioned<V>>> iterator() { checkHealthy(); return map.entrySet().iterator(); }
        @Override public void addListener(MapEventListener<K, V> listener, Executor executor) { if (listener != null) listeners.add(listener); }
        @Override public void addListener(MapEventListener<K, V> listener) { if (listener != null) listeners.add(listener); }
        @Override public void removeListener(MapEventListener<K, V> listener) { listeners.remove(listener); }
    }
}
