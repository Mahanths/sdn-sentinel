package org.sdnsentinel.security.impl;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.onosproject.cluster.ClusterService;
import org.onosproject.cluster.ControllerNode;
import org.onosproject.cluster.NodeId;
import org.onosproject.store.serializers.KryoNamespaces;
import org.onosproject.store.service.AtomicCounter;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.MapEvent;
import org.onosproject.store.service.MapEventListener;
import org.onosproject.store.service.Serializer;
import org.onosproject.store.service.StorageException;
import org.onosproject.store.service.StorageService;
import org.onosproject.store.service.Versioned;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.PredictionClaimLease;
import org.sdnsentinel.security.model.PredictionRecord;
import org.sdnsentinel.security.model.PredictionStatus;
import org.sdnsentinel.security.rest.dto.PredictionRequestDto;
import org.sdnsentinel.security.service.PredictionHistoryRepository;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/**
 * Distributed cluster-wide implementation of {@link PredictionHistoryRepository}.
 * Provisions six distributed primitives (4 ConsistentMaps + 2 AtomicCounters),
 * unifies majority-quorum clock leadership & fencing inside {@code sdn-sentinel-cluster-clock-v1},
 * enforces strictly committed logical ticks for marker pruning, and implements matrix R1-R12.
 */
@Component(immediate = true, service = PredictionHistoryRepository.class)
public class PredictionHistoryRepositoryImpl implements PredictionHistoryRepository {

    public static final String PREDICTION_CLAIMS_MAP_NAME = "sdn-sentinel-prediction-claims-v1";
    public static final String SEQUENCE_CLAIMS_MAP_NAME = "sdn-sentinel-sequence-claims-v1";
    public static final String HISTORY_MAP_NAME = "sdn-sentinel-prediction-history-v1";
    public static final String CLUSTER_CLOCK_MAP_NAME = "sdn-sentinel-cluster-clock-v1";
    public static final String LOGICAL_TICK_COUNTER_NAME = "sdn-sentinel-prediction-logical-tick";
    public static final String FENCE_SEQ_COUNTER_NAME = "sdn-sentinel-prediction-fence-seq";
    public static final String CLUSTER_CLOCK_KEY = "__CLUSTER_CLOCK_STATE__";

    public static final long DEFAULT_CLOCK_TICK_INTERVAL_MS = 1_000L;
    public static final long DEFAULT_CLOCK_OUTAGE_FAIL_CLOSED_MS = 5_000L;
    public static final long DEFAULT_BALLOT_ROUND_TIMEOUT_MS = 2_000L;
    public static final long WARNING_CLAIM_THRESHOLD = 500_000L;
    public static final long CRITICAL_CLAIM_THRESHOLD = 1_500_000L;
    public static final long CRITICAL_FREE_DISK_BYTES = 2L * 1024L * 1024L * 1024L;

    private static final int DEFAULT_MAX_RECORDS_PER_MAC = 256;
    private static final int DEFAULT_MAX_TRACKED_MACS = 4096;
    private static final Pattern STRICT_MAC_COLON = Pattern.compile("^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$");
    private static final Pattern STRICT_MAC_HYPHEN = Pattern.compile("^([0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2}$");
    private static final Pattern STRICT_VLAN_PATTERN = Pattern.compile("^[A-Za-z0-9._-]{1,32}$");
    private static final Pattern STRICT_PRED_ID_PATTERN = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$");

    private final Logger log = LoggerFactory.getLogger(getClass());
    private final ObjectMapper json = new ObjectMapper();

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected StorageService storageService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected ClusterService clusterService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC)
    protected volatile SecurityStoreService securityStoreService;

    private ConsistentMap<String, String> predictionClaimMap;
    private ConsistentMap<String, String> sequenceClaimMap;
    private ConsistentMap<String, String> historyMap;
    private ConsistentMap<String, String> clusterClockMap;
    private AtomicCounter logicalTickCounter;
    private AtomicCounter predictionFenceSeqCounter;

    private volatile boolean distributedMode = false;
    private volatile boolean clockStateLossDetected = false;
    private volatile String localFallbackNodeId = "local-node-" + UUID.randomUUID().toString().substring(0, 8);
    private volatile LongSupplier nanoTimeSource = System::nanoTime;
    private volatile long initialBootstrapConsensusMs = 100_000L;
    private volatile long clockTickIntervalMs = DEFAULT_CLOCK_TICK_INTERVAL_MS;
    private volatile long clockOutageFailClosedMs = DEFAULT_CLOCK_OUTAGE_FAIL_CLOSED_MS;
    private volatile long ballotRoundTimeoutMs = DEFAULT_BALLOT_ROUND_TIMEOUT_MS;
    private volatile boolean startBackgroundClockTicker = true;

    private final ClusterConsensusClock consensusClock = new ClusterConsensusClock();
    private final ClockLivenessMonitor livenessMonitor = new ClockLivenessMonitor();
    private final PredictionStorageMonitor storageMonitor = new PredictionStorageMonitor();
    private volatile ScheduledExecutorService clockExecutor;
    private volatile MapEventListener<String, String> clockMapListener;

    // Strictly for unactivated legacy single-JVM unit tests constructing new PredictionHistoryRepositoryImpl()
    private final Map<String, List<PredictionRecord>> legacyUnactivatedStore = new ConcurrentHashMap<>();
    private final Deque<String> macInsertionOrder = new ArrayDeque<>();
    private final Object macOrderLock = new Object();
    volatile int maxRecordsPerMac = DEFAULT_MAX_RECORDS_PER_MAC;
    volatile int maxTrackedMacs = DEFAULT_MAX_TRACKED_MACS;

    @Activate
    protected void activate() {
        if (storageService == null) {
            throw new IllegalStateException("Mandatory StorageService reference missing for PredictionHistoryRepositoryImpl");
        }
        try {
            Serializer apiSerializer = Serializer.using(KryoNamespaces.API);
            predictionClaimMap = storageService.<String, String>consistentMapBuilder()
                    .withName(PREDICTION_CLAIMS_MAP_NAME)
                    .withSerializer(apiSerializer)
                    .build();
            sequenceClaimMap = storageService.<String, String>consistentMapBuilder()
                    .withName(SEQUENCE_CLAIMS_MAP_NAME)
                    .withSerializer(apiSerializer)
                    .build();
            historyMap = storageService.<String, String>consistentMapBuilder()
                    .withName(HISTORY_MAP_NAME)
                    .withSerializer(apiSerializer)
                    .build();
            clusterClockMap = storageService.<String, String>consistentMapBuilder()
                    .withName(CLUSTER_CLOCK_MAP_NAME)
                    .withSerializer(apiSerializer)
                    .build();
            logicalTickCounter = storageService.getAtomicCounter(LOGICAL_TICK_COUNTER_NAME);
            predictionFenceSeqCounter = storageService.getAtomicCounter(FENCE_SEQ_COUNTER_NAME);
        } catch (Exception e) {
            throw new DistributedStorageUnavailableException("Failed provisioning distributed prediction primitives", e);
        }

        if (predictionClaimMap == null || sequenceClaimMap == null || historyMap == null
                || clusterClockMap == null || logicalTickCounter == null || predictionFenceSeqCounter == null) {
            throw new DistributedStorageUnavailableException("StorageService returned null distributed primitive");
        }

        livenessMonitor.resetForBoot(nanoTimeSource.getAsLong());
        consensusClock.clearLocalLeaderAuthority();
        clockStateLossDetected = false;
        distributedMode = true;

        clockMapListener = new MapEventListener<String, String>() {
            @Override
            public void event(MapEvent<String, String> event) {
                if (event != null && CLUSTER_CLOCK_KEY.equals(event.key()) && event.newValue() != null) {
                    ClusterClockState updated = parseClockStateQuietly(event.newValue().value());
                    if (updated != null) {
                        consensusClock.onExternalStateObserved(updated);
                    }
                }
            }
        };
        clusterClockMap.addListener(clockMapListener);

        if (startBackgroundClockTicker) {
            try {
                driveClockLifecycleStep();
            } catch (Exception e) {
                log.warn("Initial consensus clock lifecycle step deferred during startup: {}", e.getMessage());
            }
            clockExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "sdn-sentinel-consensus-clock");
                t.setDaemon(true);
                return t;
            });
            clockExecutor.scheduleAtFixedRate(() -> {
                try {
                    driveClockLifecycleStep();
                } catch (Throwable t) {
                    log.debug("Consensus clock ticker cycle encountered error: {}", t.getMessage());
                }
            }, clockTickIntervalMs, clockTickIntervalMs, TimeUnit.MILLISECONDS);
        }
        log.info("Started PredictionHistoryRepositoryImpl in distributed fail-closed mode (node={})", getLocalNodeId());
    }

    @Deactivate
    protected void deactivate() {
        distributedMode = false;
        consensusClock.clearLocalLeaderAuthority();
        if (clockExecutor != null) {
            clockExecutor.shutdownNow();
            clockExecutor = null;
        }
        if (clusterClockMap != null && clockMapListener != null) {
            try {
                clusterClockMap.removeListener(clockMapListener);
            } catch (Exception ignored) {
            }
            clockMapListener = null;
        }
        synchronized (macOrderLock) {
            legacyUnactivatedStore.clear();
            macInsertionOrder.clear();
        }
        log.info("Stopped PredictionHistoryRepositoryImpl");
    }

    // --- Test & DI configuration hooks ---

    public void setStorageService(StorageService storageService) { this.storageService = storageService; }
    public void setClusterService(ClusterService clusterService) { this.clusterService = clusterService; }
    public void setSecurityStoreService(SecurityStoreService securityStoreService) { this.securityStoreService = securityStoreService; }
    public void setLocalFallbackNodeId(String nodeId) { this.localFallbackNodeId = nodeId; }
    public void setNanoTimeSource(LongSupplier nanoTimeSource) { this.nanoTimeSource = Objects.requireNonNull(nanoTimeSource); }
    public void setInitialBootstrapConsensusMs(long ms) { this.initialBootstrapConsensusMs = ms; }
    public void setClockTickIntervalMs(long ms) { this.clockTickIntervalMs = ms; }
    public void setClockOutageFailClosedMs(long ms) { this.clockOutageFailClosedMs = ms; }
    public void setBallotRoundTimeoutMs(long ms) { this.ballotRoundTimeoutMs = ms; }
    public void setStartBackgroundClockTicker(boolean enabled) { this.startBackgroundClockTicker = enabled; }

    public PredictionStorageMonitor getStorageMonitor() { return storageMonitor; }

    public boolean isClockStateLossDetected() { return clockStateLossDetected; }

    public String getLocalNodeId() {
        if (clusterService != null && clusterService.getLocalNode() != null
                && clusterService.getLocalNode().id() != null) {
            return clusterService.getLocalNode().id().toString();
        }
        return localFallbackNodeId;
    }

    private int getTotalClusterNodes() {
        if (clusterService == null || clusterService.getNodes() == null || clusterService.getNodes().isEmpty()) {
            return 1;
        }
        return Math.max(1, clusterService.getNodes().size());
    }

    private int getQuorumSize() {
        return (getTotalClusterNodes() / 2) + 1;
    }

    // --- Canonical Identity & Grammar Helpers ---

    public static String canonicalizeValidMac(String rawMac) {
        if (rawMac == null) {
            return null;
        }
        String trimmed = rawMac.trim();
        if (!STRICT_MAC_COLON.matcher(trimmed).matches() && !STRICT_MAC_HYPHEN.matcher(trimmed).matches()) {
            return null;
        }
        String canon = trimmed.replace('-', ':').toUpperCase(Locale.ROOT);
        if ("00:00:00:00:00:00".equals(canon) || "FF:FF:FF:FF:FF:FF".equals(canon)) {
            return null;
        }
        return canon;
    }

    public static String canonicalizeVlanId(String rawVlanId) {
        if (rawVlanId == null) {
            return null;
        }
        String trimmed = rawVlanId.trim();
        if (trimmed.isEmpty()) {
            return null;
        }
        if (!STRICT_VLAN_PATTERN.matcher(trimmed).matches()) {
            return "";
        }
        return "NONE".equalsIgnoreCase(trimmed) ? "NONE" : trimmed.toUpperCase(Locale.ROOT);
    }

    public static String canonicalizePredictionId(String rawPredictionId) {
        if (rawPredictionId == null) {
            return null;
        }
        String trimmed = rawPredictionId.trim();
        if (trimmed.isEmpty() || !STRICT_PRED_ID_PATTERN.matcher(trimmed).matches()) {
            return null;
        }
        return trimmed;
    }

    public static String buildPredKey(HostKey hostKey, String trimmedPredictionId) {
        return hostKey.getMacAddress() + "|" + hostKey.getVlanId() + "|" + trimmedPredictionId;
    }

    public static String buildMarkerKey(String predKey) {
        return "pred:" + predKey;
    }

    public static String buildFenceKey(String predKey) {
        return "__pred_fence__:" + predKey;
    }

    public static String buildSeqKey(String collectorId, long sequenceNumber) {
        return collectorId.trim() + "|" + sequenceNumber;
    }

    public static String buildHostHistoryKey(HostKey hostKey) {
        return hostKey.getMacAddress() + "|" + hostKey.getVlanId();
    }

    // --- Distributed Lifecycle & Readiness ---

    @Override
    public boolean isDistributedReady() {
        return distributedMode;
    }

    private void requireDistributedMode() {
        if (!distributedMode) {
            throw new DistributedStorageUnavailableException("PredictionHistoryRepositoryImpl is not activated in distributed mode");
        }
    }

    @Override
    public ClockSnapshot currentClockSnapshot() {
        requireDistributedMode();
        return consensusClock.requireAvailableSnapshot();
    }

    private ClockSnapshot tryReadClockSnapshotQuietly() {
        if (!distributedMode) {
            return null;
        }
        try {
            return consensusClock.tryGetAvailableSnapshot();
        } catch (ClockUnavailableException | DistributedStorageUnavailableException e) {
            return null;
        }
    }

    @Override
    public StorageHealth getStorageHealth() {
        if (!distributedMode) {
            return StorageHealth.OK;
        }
        try {
            long totalEntries = (long) predictionClaimMap.size() + (long) sequenceClaimMap.size();
            return storageMonitor.evaluate(totalEntries);
        } catch (StorageException e) {
            return StorageHealth.CRITICAL;
        }
    }

    // --- Linearizable Quorum Clock Lifecycle Methods (also testable deterministically) ---

    public boolean driveClockLifecycleStep() {
        requireDistributedMode();
        long nowMono = nanoTimeSource.getAsLong();
        try {
            ClusterClockState cur = readClockStateFromMap();
            if (cur == null) {
                return tryInitializeCleanColdBoot(nowMono);
            }
            livenessMonitor.observe(cur, nowMono);
            String self = getLocalNodeId();

            if (cur.termActivated && self.equals(cur.electedLeaderId)
                    && consensusClock.matchesHeldAuthority(cur) && !cur.relinquished) {
                return advanceClockTick(clockTickIntervalMs);
            }
            if (!cur.termActivated && self.equals(cur.electedLeaderId)) {
                return activateElectedTerm(cur.currentTerm);
            }
            if (livenessMonitor.isStalledForBallot(cur, nowMono)) {
                return submitStallBallot(cur.currentTerm, cur.leaderEpoch, cur.heartbeatSeq);
            }
            return false;
        } catch (StorageException e) {
            throw new DistributedStorageUnavailableException("Cluster clock map unreachable", e);
        }
    }

    public boolean tryInitializeCleanColdBoot(long nowMono) {
        requireDistributedMode();
        if (!verifyAllColdBootStateLossDetectorsClean()) {
            clockStateLossDetected = true;
            log.error("CRITICAL: CLOCK_STATE_LOSS_DETECTED! Cluster clock state is absent while claim/history/counter/host artifacts remain.");
            return false;
        }
        String self = getLocalNodeId();
        int quorum = getQuorumSize();
        String proposedNonce = UUID.randomUUID().toString();
        String proposedToken = UUID.randomUUID().toString();
        String preferred = pickDeterministicCandidate(null, 0L);

        Versioned<String> resVer = clusterClockMap.compute(CLUSTER_CLOCK_KEY, (k, existingJson) -> {
            if (existingJson != null) {
                return existingJson;
            }
            ClusterClockState init = new ClusterClockState();
            init.schemaVersion = 1;
            init.clusterIdentityNonce = proposedNonce;
            init.consensusEpochMs = initialBootstrapConsensusMs;
            if (quorum <= 1) {
                init.currentTerm = 1L;
                init.electedLeaderId = self;
                init.electedFenceToken = proposedToken;
                init.termActivated = true;
                init.leaderEpoch = 1L;
                init.heartbeatSeq = 1L;
                init.committedLogicalTick = 1L;
                init.activeBallot = null;
            } else {
                init.currentTerm = 0L;
                init.electedLeaderId = null;
                init.electedFenceToken = null;
                init.termActivated = false;
                init.leaderEpoch = 0L;
                init.heartbeatSeq = 0L;
                init.committedLogicalTick = 0L;
                ActiveBallot ballot = new ActiveBallot();
                ballot.ballotSeq = 1L;
                ballot.observedTerm = 0L;
                ballot.observedEpoch = 0L;
                ballot.observedHeartbeat = 0L;
                ballot.candidateId = preferred != null ? preferred : self;
                ballot.voterNodeIds = new ArrayList<>();
                ballot.voterNodeIds.add(self);
                ballot.gracefulHandoff = true;
                init.activeBallot = ballot;
            }
            return encodeJsonUnchecked(init);
        });
        ClusterClockState committed = resVer != null ? parseClockStateQuietly(resVer.value()) : null;
        if (committed != null && committed.termActivated && self.equals(committed.electedLeaderId)
                && proposedToken.equals(committed.electedFenceToken)) {
            consensusClock.recordLocalActivation(committed);
            livenessMonitor.markLocalActivation(committed, nowMono);
            return true;
        }
        return committed != null && quorum > 1 && committed.activeBallot != null;
    }

    public boolean submitStallBallot(long snapshotTerm, long snapshotEpoch, long snapshotHb) {
        requireDistributedMode();
        long nowMono = nanoTimeSource.getAsLong();
        ClusterClockState pre = readClockStateFromMap();
        if (pre == null) {
            return false;
        }
        livenessMonitor.observe(pre, nowMono);
        if (!livenessMonitor.isStalledForBallot(pre, nowMono)) {
            return false;
        }
        if (pre.currentTerm != snapshotTerm || pre.leaderEpoch != snapshotEpoch || pre.heartbeatSeq != snapshotHb) {
            return false;
        }

        final String self = getLocalNodeId();
        final int quorum = getQuorumSize();
        final boolean timedOutExistingBallot = livenessMonitor.isActiveBallotTimedOut(pre, nowMono, ballotRoundTimeoutMs)
                || (pre.activeBallot != null && !isNodeActiveInCluster(pre.activeBallot.candidateId));
        final long nextBallotSeq = (pre.activeBallot != null ? pre.activeBallot.ballotSeq + 1L : 1L);
        final String fallbackCandidate = pickDeterministicCandidate(pre, timedOutExistingBallot ? nextBallotSeq : 0L);
        final String proposedSelfToken = UUID.randomUUID().toString();

        Versioned<String> resVer = clusterClockMap.compute(CLUSTER_CLOCK_KEY, (k, curJson) -> {
            if (curJson == null) {
                return null;
            }
            ClusterClockState cur = parseClockStateQuietly(curJson);
            if (cur == null) {
                return curJson;
            }
            if (cur.currentTerm != snapshotTerm || cur.leaderEpoch != snapshotEpoch || cur.heartbeatSeq != snapshotHb) {
                return curJson;
            }
            ActiveBallot ballot = cur.activeBallot;
            boolean sameBallotWindow = ballot != null
                    && ballot.observedTerm == snapshotTerm
                    && ballot.observedEpoch == snapshotEpoch
                    && ballot.observedHeartbeat == snapshotHb;

            if (sameBallotWindow && timedOutExistingBallot) {
                ballot = new ActiveBallot();
                ballot.ballotSeq = nextBallotSeq;
                ballot.observedTerm = snapshotTerm;
                ballot.observedEpoch = snapshotEpoch;
                ballot.observedHeartbeat = snapshotHb;
                ballot.candidateId = fallbackCandidate != null ? fallbackCandidate : self;
                ballot.voterNodeIds = new ArrayList<>();
                ballot.voterNodeIds.add(self);
                ballot.gracefulHandoff = cur.relinquished || snapshotTerm == 0L;
            } else if (sameBallotWindow) {
                if (ballot.voterNodeIds == null) {
                    ballot.voterNodeIds = new ArrayList<>();
                }
                if (ballot.voterNodeIds.contains(self)) {
                    if (ballot.voterNodeIds.size() < quorum) {
                        return curJson;
                    }
                } else {
                    ballot.voterNodeIds.add(self);
                }
            } else {
                ballot = new ActiveBallot();
                ballot.ballotSeq = nextBallotSeq;
                ballot.observedTerm = snapshotTerm;
                ballot.observedEpoch = snapshotEpoch;
                ballot.observedHeartbeat = snapshotHb;
                ballot.candidateId = cur.relinquished && isNodeActiveInCluster(cur.relinquishedPreferredSuccessor)
                        ? cur.relinquishedPreferredSuccessor
                        : (fallbackCandidate != null ? fallbackCandidate : self);
                ballot.voterNodeIds = new ArrayList<>();
                ballot.voterNodeIds.add(self);
                ballot.gracefulHandoff = cur.relinquished || snapshotTerm == 0L;
            }

            if (ballot.voterNodeIds.size() < quorum) {
                cur.activeBallot = ballot;
                return encodeJsonUnchecked(cur);
            }

            String electedWinner = ballot.candidateId;
            boolean isOutageRecovery = !ballot.gracefulHandoff;
            cur.currentTerm = cur.currentTerm + 1L;
            cur.electedLeaderId = electedWinner;
            cur.relinquished = false;
            cur.relinquishedPreferredSuccessor = null;
            cur.activeBallot = null;
            cur.pendingOutageLeap = isOutageRecovery;
            if (isOutageRecovery) {
                cur.stalledEpochSnapshot = cur.leaderEpoch;
                cur.stalledHeartbeatSnapshot = cur.heartbeatSeq;
            }

            if (self.equals(electedWinner)) {
                activateStateInPlace(cur, proposedSelfToken);
            } else {
                cur.termActivated = false;
                cur.electedFenceToken = null;
            }
            return encodeJsonUnchecked(cur);
        });

        ClusterClockState after = resVer != null ? parseClockStateQuietly(resVer.value()) : null;
        if (after != null) {
            livenessMonitor.observe(after, nowMono);
            if (after.currentTerm > snapshotTerm && self.equals(after.electedLeaderId)
                    && after.termActivated && proposedSelfToken.equals(after.electedFenceToken)) {
                consensusClock.recordLocalActivation(after);
                livenessMonitor.markLocalActivation(after, nowMono);
            }
            return after.currentTerm > snapshotTerm
                    || (after.activeBallot != null && after.activeBallot.voterNodeIds != null
                    && after.activeBallot.voterNodeIds.contains(self));
        }
        return false;
    }

    public boolean activateElectedTerm(long expectedTerm) {
        requireDistributedMode();
        String self = getLocalNodeId();
        String proposedToken = UUID.randomUUID().toString();
        long nowMono = nanoTimeSource.getAsLong();

        Versioned<String> resVer = clusterClockMap.compute(CLUSTER_CLOCK_KEY, (k, curJson) -> {
            if (curJson == null) {
                return null;
            }
            ClusterClockState cur = parseClockStateQuietly(curJson);
            if (cur == null || cur.termActivated || cur.currentTerm != expectedTerm
                    || !self.equals(cur.electedLeaderId)) {
                return curJson;
            }
            activateStateInPlace(cur, proposedToken);
            return encodeJsonUnchecked(cur);
        });

        ClusterClockState committed = resVer != null ? parseClockStateQuietly(resVer.value()) : null;
        if (committed != null && committed.termActivated && committed.currentTerm == expectedTerm
                && self.equals(committed.electedLeaderId) && proposedToken.equals(committed.electedFenceToken)) {
            consensusClock.recordLocalActivation(committed);
            livenessMonitor.markLocalActivation(committed, nowMono);
            return true;
        }
        return false;
    }

    public boolean advanceClockTick(long deltaConsensusMs) {
        requireDistributedMode();
        if (clockStateLossDetected) {
            return false;
        }
        long heldTerm = consensusClock.heldTerm;
        long heldEpoch = consensusClock.heldEpoch;
        String heldToken = consensusClock.heldToken;
        if (heldTerm <= 0L || heldEpoch <= 0L || heldToken == null) {
            return false;
        }
        String self = getLocalNodeId();
        long allocatedTick = logicalTickCounter.incrementAndGet();
        long safeDelta = Math.max(1L, deltaConsensusMs);
        long nowMono = nanoTimeSource.getAsLong();

        Versioned<String> resVer = clusterClockMap.compute(CLUSTER_CLOCK_KEY, (k, curJson) -> {
            if (curJson == null) {
                return null;
            }
            ClusterClockState cur = parseClockStateQuietly(curJson);
            if (cur == null || !cur.termActivated || cur.relinquished
                    || cur.currentTerm != heldTerm || cur.leaderEpoch != heldEpoch
                    || !self.equals(cur.electedLeaderId) || !heldToken.equals(cur.electedFenceToken)) {
                return curJson;
            }
            cur.heartbeatSeq = cur.heartbeatSeq + 1L;
            cur.consensusEpochMs = cur.consensusEpochMs + safeDelta;
            cur.committedLogicalTick = cur.committedLogicalTick + 1L;
            cur.lastAllocatedLogicalTickSeen = Math.max(cur.lastAllocatedLogicalTickSeen, allocatedTick);
            if (cur.activeBallot != null && cur.activeBallot.observedEpoch == cur.leaderEpoch
                    && cur.activeBallot.observedHeartbeat < cur.heartbeatSeq) {
                cur.activeBallot = null;
            }
            return encodeJsonUnchecked(cur);
        });

        ClusterClockState after = resVer != null ? parseClockStateQuietly(resVer.value()) : null;
        if (after != null && after.currentTerm == heldTerm && after.leaderEpoch == heldEpoch
                && heldToken.equals(after.electedFenceToken) && !after.relinquished) {
            livenessMonitor.observe(after, nowMono);
            return true;
        }
        consensusClock.clearLocalLeaderAuthority();
        return false;
    }

    public boolean relinquishClockLeadership(String preferredSuccessor) {
        requireDistributedMode();
        long heldTerm = consensusClock.heldTerm;
        long heldEpoch = consensusClock.heldEpoch;
        String heldToken = consensusClock.heldToken;
        if (heldTerm <= 0L || heldEpoch <= 0L || heldToken == null) {
            return false;
        }
        String self = getLocalNodeId();
        String chosenSuccessor = (preferredSuccessor != null && !preferredSuccessor.trim().isEmpty())
                ? preferredSuccessor.trim() : pickDeterministicCandidate(readClockStateFromMap(), 0L);

        Versioned<String> resVer = clusterClockMap.compute(CLUSTER_CLOCK_KEY, (k, curJson) -> {
            if (curJson == null) {
                return null;
            }
            ClusterClockState cur = parseClockStateQuietly(curJson);
            if (cur == null || !cur.termActivated || cur.currentTerm != heldTerm || cur.leaderEpoch != heldEpoch
                    || !self.equals(cur.electedLeaderId) || !heldToken.equals(cur.electedFenceToken)) {
                return curJson;
            }
            cur.relinquished = true;
            cur.electedFenceToken = null;
            cur.relinquishedPreferredSuccessor = chosenSuccessor;
            cur.pendingOutageLeap = false;
            ActiveBallot handoff = new ActiveBallot();
            handoff.ballotSeq = 1L;
            handoff.observedTerm = cur.currentTerm;
            handoff.observedEpoch = cur.leaderEpoch;
            handoff.observedHeartbeat = cur.heartbeatSeq;
            handoff.candidateId = chosenSuccessor != null ? chosenSuccessor : self;
            handoff.voterNodeIds = new ArrayList<>();
            handoff.voterNodeIds.add(self);
            handoff.gracefulHandoff = true;
            cur.activeBallot = handoff;
            return encodeJsonUnchecked(cur);
        });
        consensusClock.clearLocalLeaderAuthority();
        ClusterClockState after = resVer != null ? parseClockStateQuietly(resVer.value()) : null;
        return after != null && after.relinquished && after.electedFenceToken == null;
    }

    public boolean recoverClockFloorFromObservedState(long minRecoveredConsensusMs, long minRecoveredLogicalTick) {
        requireDistributedMode();
        String self = getLocalNodeId();
        String proposedNonce = UUID.randomUUID().toString();
        String proposedToken = UUID.randomUUID().toString();
        Versioned<String> resVer = clusterClockMap.compute(CLUSTER_CLOCK_KEY, (k, curJson) -> {
            ClusterClockState next = curJson != null ? parseClockStateQuietly(curJson) : new ClusterClockState();
            if (next == null) {
                next = new ClusterClockState();
            }
            next.schemaVersion = 1;
            if (next.clusterIdentityNonce == null) {
                next.clusterIdentityNonce = proposedNonce;
            }
            next.currentTerm = Math.max(1L, next.currentTerm + 1L);
            next.electedLeaderId = self;
            next.electedFenceToken = proposedToken;
            next.termActivated = true;
            next.leaderEpoch = Math.max(1L, next.leaderEpoch + 1L);
            next.heartbeatSeq = 1L;
            next.consensusEpochMs = Math.max(next.consensusEpochMs + 20_000L, minRecoveredConsensusMs);
            next.committedLogicalTick = Math.max(next.committedLogicalTick + 1L, minRecoveredLogicalTick);
            next.relinquished = false;
            next.pendingOutageLeap = false;
            next.activeBallot = null;
            return encodeJsonUnchecked(next);
        });
        ClusterClockState committed = resVer != null ? parseClockStateQuietly(resVer.value()) : null;
        if (committed != null && self.equals(committed.electedLeaderId) && proposedToken.equals(committed.electedFenceToken)) {
            clockStateLossDetected = false;
            consensusClock.recordLocalActivation(committed);
            livenessMonitor.markLocalActivation(committed, nanoTimeSource.getAsLong());
            return true;
        }
        return false;
    }

    public long allocateRawLogicalTickWithoutClockCommit() {
        requireDistributedMode();
        return logicalTickCounter.incrementAndGet();
    }

    public ClusterClockState getClusterClockState() {
        requireDistributedMode();
        return readClockStateFromMap();
    }

    public void forceClearInMemoryLeaderTokenForRestartTest() {
        consensusClock.clearLocalLeaderAuthority();
        livenessMonitor.resetForBoot(nanoTimeSource.getAsLong());
    }

    private void activateStateInPlace(ClusterClockState cur, String proposedToken) {
        boolean applyLeap = cur.pendingOutageLeap
                && (cur.lastRecoveredStalledEpoch != cur.stalledEpochSnapshot
                || cur.lastRecoveredStalledHeartbeat != cur.stalledHeartbeatSnapshot);
        long nextConsensus = applyLeap
                ? cur.consensusEpochMs + PredictionClaimLease.DEFAULT_LEASE_DURATION_MS + PredictionClaimLease.DEFAULT_MAX_CLOCK_SKEW_MS
                : (cur.leaderEpoch == 0L ? cur.consensusEpochMs : cur.consensusEpochMs + 1L);
        if (applyLeap) {
            cur.lastRecoveredStalledEpoch = cur.stalledEpochSnapshot;
            cur.lastRecoveredStalledHeartbeat = cur.stalledHeartbeatSnapshot;
        }
        cur.pendingOutageLeap = false;
        cur.termActivated = true;
        cur.electedFenceToken = proposedToken;
        cur.leaderEpoch = cur.leaderEpoch + 1L;
        cur.heartbeatSeq = 1L;
        cur.committedLogicalTick = cur.committedLogicalTick + 1L;
        cur.consensusEpochMs = nextConsensus;
        cur.relinquished = false;
    }

    private boolean verifyAllColdBootStateLossDetectorsClean() {
        try {
            if (!predictionClaimMap.isEmpty() || !sequenceClaimMap.isEmpty() || !historyMap.isEmpty()) {
                return false;
            }
            if (logicalTickCounter.get() > 0L || predictionFenceSeqCounter.get() > 0L) {
                return false;
            }
            SecurityStoreService store = this.securityStoreService;
            if (store != null) {
                List<HostSecurityRecord> hosts = store.getAllHosts();
                if (hosts != null) {
                    for (HostSecurityRecord host : hosts) {
                        if (host != null && host.getAppliedMutations() != null) {
                            for (String key : host.getAppliedMutations().keySet()) {
                                if (key != null && (key.startsWith("pred:") || key.startsWith("__pred_fence__:"))) {
                                    return false;
                                }
                            }
                        }
                    }
                }
            }
            return true;
        } catch (StorageException e) {
            throw new ClockUnavailableException("Failed state-loss cold boot check", e);
        }
    }

    private boolean isNodeActiveInCluster(String nodeId) {
        if (nodeId == null || nodeId.trim().isEmpty()) {
            return false;
        }
        if (clusterService == null) {
            return nodeId.equals(getLocalNodeId());
        }
        ControllerNode.State st = clusterService.getState(NodeId.nodeId(nodeId));
        return st == ControllerNode.State.ACTIVE || st == ControllerNode.State.READY;
    }

    private String pickDeterministicCandidate(ClusterClockState cur, long rotationOffset) {
        String currentLeader = cur != null ? cur.electedLeaderId : null;
        if (clusterService == null || clusterService.getNodes() == null || clusterService.getNodes().isEmpty()) {
            return getLocalNodeId();
        }
        List<String> active = new ArrayList<>();
        List<String> nonLeaderActive = new ArrayList<>();
        for (ControllerNode node : clusterService.getNodes()) {
            if (node == null || node.id() == null) {
                continue;
            }
            ControllerNode.State st = clusterService.getState(node.id());
            if (st == ControllerNode.State.ACTIVE || st == ControllerNode.State.READY) {
                String idStr = node.id().toString();
                active.add(idStr);
                if (!idStr.equals(currentLeader)) {
                    nonLeaderActive.add(idStr);
                }
            }
        }
        List<String> pool = !nonLeaderActive.isEmpty() ? nonLeaderActive : active;
        if (pool.isEmpty()) {
            return getLocalNodeId();
        }
        Collections.sort(pool);
        int idx = (int) (Math.abs(rotationOffset) % pool.size());
        return pool.get(idx);
    }

    private ClusterClockState readClockStateFromMap() {
        Versioned<String> ver = clusterClockMap.get(CLUSTER_CLOCK_KEY);
        return (ver != null && ver.value() != null) ? parseClockStateQuietly(ver.value()) : null;
    }

    // --- Distributed Reconciliation (Matrix R1-R12) & Claim Reservation ---

    @Override
    public ReconcileOrClaimOutcome checkAndReconcileConflict(HostKey hostKey,
                                                            HostSecurityRecord hostRecord,
                                                            String predictionId,
                                                            String collectorId,
                                                            Long sequenceNumber) {
        requireDistributedMode();
        if (hostKey == null || predictionId == null || predictionId.trim().isEmpty()) {
            return new ReconcileOrClaimOutcome(ClaimOutcomeAction.PROCEED_VALIDATION, null, null, hostKey, null, null, null);
        }
        final String trimmedId = predictionId.trim();
        final String predKey = buildPredKey(hostKey, trimmedId);
        final String markerKey = buildMarkerKey(predKey);
        final String seqKey = (collectorId != null && !collectorId.trim().isEmpty() && sequenceNumber != null)
                ? buildSeqKey(collectorId, sequenceNumber) : null;

        try {
            // 1. Host "pred:" Marker inspection (R1, R2, R3, R12)
            if (hostRecord != null && hostRecord.hasAppliedMutation(markerKey)) {
                return reconcileFromExistingHostMarker(hostKey, hostRecord, predKey, markerKey, seqKey);
            }

            // 2. PredictionClaimMap inspection (R4, R5, R5a, R6, R9, R10)
            Versioned<String> predVer = predictionClaimMap.get(predKey);
            if (predVer != null && predVer.value() != null) {
                PredictionClaimLease predClaim = parseClaimQuietly(predVer.value());
                if (predClaim != null) {
                    if (PredictionClaimLease.STATE_APPLIED.equals(predClaim.getState())) {
                        backfillHistoryFromClaim(hostKey, predClaim);
                        if (seqKey != null) {
                            Versioned<String> seqVer = sequenceClaimMap.get(seqKey);
                            PredictionClaimLease seqClaim = seqVer != null ? parseClaimQuietly(seqVer.value()) : null;
                            if (seqClaim == null || (predKey.equals(seqClaim.getPredKey())
                                    && PredictionClaimLease.STATE_IN_PROGRESS.equals(seqClaim.getState()))) {
                                promoteSequenceClaimAppliedForOwner(seqKey, predKey, predClaim);
                            } else if (!predKey.equals(seqClaim.getPredKey())) {
                                log.error("CRITICAL R5a SEQUENCE_OWNERSHIP_ANOMALY: applied predKey={} seqKey={} owned by {}",
                                        predKey, seqKey, seqClaim.getPredKey());
                            }
                        }
                        return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CONFLICT_APPLIED, predClaim, null,
                                hostKey, null, predClaim.getFinalTrust(), "Already APPLIED");
                    }

                    if (PredictionClaimLease.STATE_REJECTED.equals(predClaim.getState())) {
                        ClockSnapshot snap = tryReadClockSnapshotQuietly();
                        Long nowConsensusMs = snap != null ? snap.getConsensusEpochMs() : null;
                        if (!PredictionClaimLease.isRejectedExpired(predClaim, nowConsensusMs)) {
                            if (seqKey != null) {
                                releaseSequenceIfOwnedByPred(seqKey, predKey);
                            }
                            return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CONFLICT_REJECTED, predClaim, null,
                                    hostKey, null, null, predClaim.getRejectionReason() != null
                                    ? predClaim.getRejectionReason() : "Prediction previously REJECTED");
                        }
                        // R10 expired: allow re-validation
                    }

                    if (PredictionClaimLease.STATE_IN_PROGRESS.equals(predClaim.getState())) {
                        ClockSnapshot snap = tryReadClockSnapshotQuietly();
                        if (snap == null || !PredictionClaimLease.isExpired(predClaim, snap.getConsensusEpochMs())) {
                            return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CONFLICT_IN_PROGRESS, predClaim, null,
                                    hostKey, predKey, null, "Prediction claim currently IN_PROGRESS");
                        }
                        // R7 expired: falls through unless sequence owned by another predKey
                    }
                }
            }

            // 3. SequenceClaimMap inspection for different predKey (R11a, R11b, R11c)
            if (seqKey != null) {
                ReconcileOrClaimOutcome seqOutcome = inspectAndReconcileSequenceCollision(seqKey, predKey);
                if (seqOutcome != null) {
                    return seqOutcome;
                }
            }

            return new ReconcileOrClaimOutcome(ClaimOutcomeAction.PROCEED_VALIDATION, null, null, hostKey, null, null, null);
        } catch (PredictionClaimLease.MarkerVerificationException mve) {
            log.error("CRITICAL MARKER_INTEGRITY_ERROR for {}: {}", predKey, mve.getMessage());
            return new ReconcileOrClaimOutcome(ClaimOutcomeAction.MARKER_INTEGRITY_ERROR, null, null,
                    hostKey, null, null, "Marker integrity verification failed: " + mve.getMessage());
        } catch (StorageException e) {
            throw new DistributedStorageUnavailableException("Atomix storage failure during reconciliation", e);
        }
    }

    @Override
    public ReconcileOrClaimOutcome tryClaimPrediction(HostKey hostKey,
                                                      HostSecurityRecord hostRecord,
                                                      String predictionId,
                                                      String collectorId,
                                                      Long sequenceNumber,
                                                      boolean allowNullSequence) {
        requireDistributedMode();
        if (hostKey == null || predictionId == null || predictionId.trim().isEmpty()) {
            throw new IllegalArgumentException("hostKey and predictionId are required for distributed claim");
        }
        final String trimmedId = predictionId.trim();
        final String predKey = buildPredKey(hostKey, trimmedId);
        final boolean hasCollector = collectorId != null && !collectorId.trim().isEmpty();
        final boolean hasSeq = sequenceNumber != null;
        if (hasCollector != hasSeq) {
            return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CONFLICT_REJECTED, null, null,
                    hostKey, null, null, "Partial collectorId/sequenceNumber rejected");
        }
        if (!allowNullSequence && !hasCollector) {
            return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CONFLICT_REJECTED, null, null,
                    hostKey, null, null, "Missing collectorId/sequenceNumber");
        }
        final String seqKey = hasCollector ? buildSeqKey(collectorId, sequenceNumber) : null;

        // Always inspect existing state & R1-R12 conflicts BEFORE gating on CRITICAL capacity (APPLIED replays must keep succeeding!)
        ReconcileOrClaimOutcome preCheck = checkAndReconcileConflict(hostKey, hostRecord, trimmedId, collectorId, sequenceNumber);
        if (preCheck.getAction() != ClaimOutcomeAction.PROCEED_VALIDATION) {
            return preCheck;
        }

        if (getStorageHealth() == StorageHealth.CRITICAL) {
            return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CAPACITY_EXHAUSTED, null, null,
                    hostKey, null, null, "Prediction claim store at CRITICAL capacity");
        }

        final ClockSnapshot clock;
        try {
            clock = currentClockSnapshot();
        } catch (ClockUnavailableException cue) {
            return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CLOCK_UNAVAILABLE, null, null,
                    hostKey, null, null, cue.getMessage());
        }

        try {
            final long nowConsensusMs = clock.getConsensusEpochMs();
            final long nowTick = clock.getCommittedLogicalTick();
            final long newFencingEpoch = predictionFenceSeqCounter.incrementAndGet();
            final String claimToken = UUID.randomUUID().toString();
            final String selfNode = getLocalNodeId();

            final PredictionClaimLease candidate = new PredictionClaimLease();
            candidate.setState(PredictionClaimLease.STATE_IN_PROGRESS);
            candidate.setClaimToken(claimToken);
            candidate.setFencingEpoch(newFencingEpoch);
            candidate.setOwnerNodeId(selfNode);
            candidate.setPredKey(predKey);
            candidate.setMac(hostKey.getMacAddress());
            candidate.setVlanId(hostKey.getVlanId());
            candidate.setPredictionId(trimmedId);
            candidate.setCollectorId(hasCollector ? collectorId.trim() : null);
            candidate.setSequenceNumber(sequenceNumber);
            candidate.setClaimedAtConsensusMs(nowConsensusMs);
            candidate.setClaimedCommittedLogicalTick(nowTick);
            candidate.setLastRenewedConsensusMs(nowConsensusMs);
            candidate.setLeaseDurationMs(PredictionClaimLease.DEFAULT_LEASE_DURATION_MS);
            candidate.setExpiresAtConsensusMs(nowConsensusMs + PredictionClaimLease.DEFAULT_LEASE_DURATION_MS);
            candidate.setMaxClockSkewMs(PredictionClaimLease.DEFAULT_MAX_CLOCK_SKEW_MS);
            candidate.setHeartbeatCount(0L);
            candidate.setReason("IN_PROGRESS");

            final String candidateJson = encodeJsonUnchecked(candidate);
            final boolean[] wasTakeover = new boolean[]{false};

            Versioned<String> claimResult = predictionClaimMap.compute(predKey, (k, existingJson) -> {
                wasTakeover[0] = false;
                if (existingJson == null) {
                    return candidateJson;
                }
                PredictionClaimLease existing = parseClaimQuietly(existingJson);
                if (existing == null) {
                    return candidateJson;
                }
                if (PredictionClaimLease.STATE_APPLIED.equals(existing.getState())) {
                    return existingJson;
                }
                if (PredictionClaimLease.STATE_IN_PROGRESS.equals(existing.getState())) {
                    if (PredictionClaimLease.isExpired(existing, nowConsensusMs)) {
                        wasTakeover[0] = true;
                        return candidateJson;
                    }
                    return existingJson;
                }
                if (PredictionClaimLease.STATE_REJECTED.equals(existing.getState())) {
                    if (PredictionClaimLease.isRejectedExpired(existing, nowConsensusMs)) {
                        return candidateJson;
                    }
                    return existingJson;
                }
                return existingJson;
            });

            PredictionClaimLease storedClaim = claimResult != null ? parseClaimQuietly(claimResult.value()) : null;
            if (storedClaim == null || !claimToken.equals(storedClaim.getClaimToken())
                    || storedClaim.getFencingEpoch() != newFencingEpoch) {
                return checkAndReconcileConflict(hostKey, hostRecord, trimmedId, collectorId, sequenceNumber);
            }

            if (seqKey != null) {
                Versioned<String> seqResult = sequenceClaimMap.compute(seqKey, (k, existingSeqJson) -> {
                    if (existingSeqJson == null) {
                        return candidateJson;
                    }
                    PredictionClaimLease existingSeq = parseClaimQuietly(existingSeqJson);
                    if (existingSeq == null) {
                        return candidateJson;
                    }
                    if (predKey.equals(existingSeq.getPredKey())
                            && !PredictionClaimLease.STATE_APPLIED.equals(existingSeq.getState())) {
                        return candidateJson;
                    }
                    return existingSeqJson;
                });

                PredictionClaimLease storedSeq = seqResult != null ? parseClaimQuietly(seqResult.value()) : null;
                if (storedSeq == null || !claimToken.equals(storedSeq.getClaimToken())
                        || !predKey.equals(storedSeq.getPredKey())) {
                    // Concurrent sequence collision! Roll back ONLY this caller's unapplied IN_PROGRESS prediction claim.
                    rollbackOwnPredictionClaimIfMatching(predKey, claimToken, newFencingEpoch);
                    ReconcileOrClaimOutcome collision = inspectAndReconcileSequenceCollision(seqKey, predKey);
                    if (collision != null) {
                        return collision;
                    }
                    return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CONFLICT_SEQUENCE_IN_PROGRESS, storedSeq, null,
                            hostKey, storedSeq != null ? storedSeq.getPredKey() : null, null,
                            "Sequence reservation lost to concurrent owner");
                }
            }

            return new ReconcileOrClaimOutcome(
                    wasTakeover[0] ? ClaimOutcomeAction.CLAIMED_TAKEOVER_R7 : ClaimOutcomeAction.CLAIMED_FRESH,
                    storedClaim, null, hostKey, predKey, null, null);
        } catch (StorageException e) {
            throw new DistributedStorageUnavailableException("Atomix storage error during tryClaimPrediction", e);
        }
    }

    @Override
    public boolean renewClaimLease(HostKey hostKey, String predictionId, String collectorId, Long sequenceNumber,
                                   String claimToken, long fencingEpoch) {
        if (!distributedMode || hostKey == null || predictionId == null || claimToken == null) {
            return false;
        }
        ClockSnapshot clock = tryReadClockSnapshotQuietly();
        if (clock == null) {
            return false;
        }
        String predKey = buildPredKey(hostKey, predictionId.trim());
        long nowMs = clock.getConsensusEpochMs();

        Versioned<String> res = predictionClaimMap.computeIfPresent(predKey, (k, curJson) -> {
            PredictionClaimLease cur = parseClaimQuietly(curJson);
            if (cur == null || !PredictionClaimLease.STATE_IN_PROGRESS.equals(cur.getState())
                    || !claimToken.equals(cur.getClaimToken()) || cur.getFencingEpoch() != fencingEpoch) {
                return curJson;
            }
            cur.setLastRenewedConsensusMs(nowMs);
            cur.setExpiresAtConsensusMs(nowMs + cur.getLeaseDurationMs());
            cur.setHeartbeatCount(cur.getHeartbeatCount() + 1L);
            return encodeJsonUnchecked(cur);
        });
        PredictionClaimLease renewed = res != null ? parseClaimQuietly(res.value()) : null;
        if (renewed == null || !claimToken.equals(renewed.getClaimToken()) || renewed.getLastRenewedConsensusMs() != nowMs) {
            return false;
        }
        if (collectorId != null && !collectorId.trim().isEmpty() && sequenceNumber != null) {
            String seqKey = buildSeqKey(collectorId, sequenceNumber);
            sequenceClaimMap.computeIfPresent(seqKey, (k, curJson) -> {
                PredictionClaimLease cur = parseClaimQuietly(curJson);
                if (cur == null || !PredictionClaimLease.STATE_IN_PROGRESS.equals(cur.getState())
                        || !claimToken.equals(cur.getClaimToken()) || !predKey.equals(cur.getPredKey())) {
                    return curJson;
                }
                cur.setLastRenewedConsensusMs(nowMs);
                cur.setExpiresAtConsensusMs(nowMs + cur.getLeaseDurationMs());
                return encodeJsonUnchecked(cur);
            });
        }
        return true;
    }

    @Override
    public boolean completePredictionClaim(HostKey hostKey,
                                           PredictionClaimLease.DurablePredictionMarker marker,
                                           String claimToken,
                                           long fencingEpoch,
                                           String reason,
                                           PredictionRecord recordForHistory) {
        requireDistributedMode();
        if (hostKey == null || marker == null || claimToken == null) {
            return false;
        }
        String predKey = marker.getPredKey();
        PredictionClaimLease committedClaim = buildAppliedClaimFromMarker(hostKey, marker, reason);
        String appliedJson = encodeJsonUnchecked(committedClaim);

        try {
            Versioned<String> res = predictionClaimMap.compute(predKey, (k, curJson) -> {
                if (curJson != null) {
                    PredictionClaimLease cur = parseClaimQuietly(curJson);
                    if (cur != null && PredictionClaimLease.STATE_APPLIED.equals(cur.getState())) {
                        return curJson;
                    }
                    if (cur != null && PredictionClaimLease.STATE_IN_PROGRESS.equals(cur.getState())
                            && cur.getFencingEpoch() > fencingEpoch) {
                        return curJson;
                    }
                }
                return appliedJson;
            });

            if (marker.getCollectorId() != null && !marker.getCollectorId().trim().isEmpty()
                    && marker.getSequenceNumber() != null) {
                writeAppliedSequenceClaimIfOwner(buildSeqKey(marker.getCollectorId(), marker.getSequenceNumber()), predKey, appliedJson);
            }

            if (recordForHistory != null) {
                saveForHost(hostKey, recordForHistory);
            }
            PredictionClaimLease after = res != null ? parseClaimQuietly(res.value()) : null;
            return after != null && PredictionClaimLease.STATE_APPLIED.equals(after.getState());
        } catch (StorageException e) {
            throw new DistributedStorageUnavailableException("Atomix storage failure completing prediction claim", e);
        }
    }

    @Override
    public void recordValidationRejection(HostKey hostKey, String predictionId, String rejectionReason) {
        if (!distributedMode || hostKey == null || predictionId == null || predictionId.trim().isEmpty()) {
            return;
        }
        ClockSnapshot clock = tryReadClockSnapshotQuietly();
        if (clock == null) {
            return;
        }
        String trimmedId = predictionId.trim();
        String predKey = buildPredKey(hostKey, trimmedId);
        if (getStorageHealth() == StorageHealth.CRITICAL) {
            return;
        }
        long nowMs = clock.getConsensusEpochMs();
        long tick = clock.getCommittedLogicalTick();
        PredictionClaimLease rej = new PredictionClaimLease();
        rej.setState(PredictionClaimLease.STATE_REJECTED);
        rej.setClaimToken(UUID.randomUUID().toString());
        rej.setOwnerNodeId(getLocalNodeId());
        rej.setPredKey(predKey);
        rej.setMac(hostKey.getMacAddress());
        rej.setVlanId(hostKey.getVlanId());
        rej.setPredictionId(trimmedId);
        rej.setClaimedAtConsensusMs(nowMs);
        rej.setCommittedLogicalTick(tick);
        rej.setRejectedUntilConsensusMs(nowMs + PredictionClaimLease.REJECTED_RETENTION_CONSENSUS_MS);
        rej.setRejectionReason(rejectionReason);
        String rejJson = encodeJsonUnchecked(rej);

        try {
            predictionClaimMap.compute(predKey, (k, curJson) -> {
                if (curJson != null) {
                    PredictionClaimLease cur = parseClaimQuietly(curJson);
                    if (cur != null && (PredictionClaimLease.STATE_APPLIED.equals(cur.getState())
                            || PredictionClaimLease.STATE_IN_PROGRESS.equals(cur.getState()))) {
                        return curJson;
                    }
                    if (cur != null && PredictionClaimLease.STATE_REJECTED.equals(cur.getState())
                            && !PredictionClaimLease.isRejectedExpired(cur, nowMs)) {
                        return curJson;
                    }
                }
                return rejJson;
            });
        } catch (StorageException e) {
            throw new DistributedStorageUnavailableException("Failed recording validation rejection", e);
        }
    }

    @Override
    public void releaseTransientPredictionClaimIfUnapplied(HostKey hostKey,
                                                           String predictionId,
                                                           String collectorId,
                                                           Long sequenceNumber,
                                                           String claimToken,
                                                           long fencingEpoch,
                                                           HostSecurityRecord latestHostRecord) {
        if (!distributedMode || hostKey == null || predictionId == null || claimToken == null) {
            return;
        }
        String trimmedId = predictionId.trim();
        String predKey = buildPredKey(hostKey, trimmedId);
        String markerKey = buildMarkerKey(predKey);
        // Forward-reconcile host win FIRST if Host CAS actually committed despite downstream error!
        if (latestHostRecord != null && latestHostRecord.hasAppliedMutation(markerKey)) {
            try {
                reconcileFromExistingHostMarker(hostKey, latestHostRecord, predKey, markerKey,
                        (collectorId != null && !collectorId.trim().isEmpty() && sequenceNumber != null)
                                ? buildSeqKey(collectorId, sequenceNumber) : null);
                return;
            } catch (Exception e) {
                log.debug("Forward-reconciliation during claim release deferred for {}: {}", predKey, e.getMessage());
                return;
            }
        }
        if (collectorId != null && !collectorId.trim().isEmpty() && sequenceNumber != null) {
            String seqKey = buildSeqKey(collectorId, sequenceNumber);
            sequenceClaimMap.computeIfPresent(seqKey, (k, curJson) -> {
                PredictionClaimLease cur = parseClaimQuietly(curJson);
                if (cur != null && PredictionClaimLease.STATE_IN_PROGRESS.equals(cur.getState())
                        && predKey.equals(cur.getPredKey())
                        && claimToken.equals(cur.getClaimToken())
                        && cur.getFencingEpoch() == fencingEpoch) {
                    return null;
                }
                return curJson;
            });
        }
        rollbackOwnPredictionClaimIfMatching(predKey, claimToken, fencingEpoch);
    }

    @Override
    public Set<String> selectPrunableMarkerKeys(HostKey hostKey, Map<String, byte[]> appliedMutations) {
        if (!distributedMode || hostKey == null || appliedMutations == null || appliedMutations.isEmpty()) {
            return Collections.emptySet();
        }
        ClockSnapshot clock = tryReadClockSnapshotQuietly();
        if (clock == null) {
            // Fail closed under CLOCK_UNAVAILABLE: zero markers pruned!
            return Collections.emptySet();
        }
        long nowMs = clock.getConsensusEpochMs();
        long nowCommittedTick = clock.getCommittedLogicalTick();
        Set<String> prunable = new LinkedHashSet<>();
        for (Map.Entry<String, byte[]> entry : appliedMutations.entrySet()) {
            String key = entry.getKey();
            if (key == null || !key.startsWith("pred:")) {
                continue;
            }
            String predKey = key.substring("pred:".length());
            PredictionClaimLease.DurablePredictionMarker marker;
            try {
                marker = PredictionClaimLease.DurablePredictionMarker.parseAndVerify(json, hostKey, predKey, entry.getValue());
            } catch (PredictionClaimLease.MarkerVerificationException bad) {
                // Never prune corrupted markers
                continue;
            }
            Versioned<String> predVer = predictionClaimMap.get(predKey);
            PredictionClaimLease predClaim = predVer != null ? parseClaimQuietly(predVer.value()) : null;
            if (predClaim == null || !PredictionClaimLease.isPruneEligible(predClaim, marker, nowMs, nowCommittedTick)) {
                continue;
            }
            if (marker.getCollectorId() != null && !marker.getCollectorId().trim().isEmpty()
                    && marker.getSequenceNumber() != null) {
                String seqKey = buildSeqKey(marker.getCollectorId(), marker.getSequenceNumber());
                Versioned<String> seqVer = sequenceClaimMap.get(seqKey);
                PredictionClaimLease seqClaim = seqVer != null ? parseClaimQuietly(seqVer.value()) : null;
                if (seqClaim == null || !PredictionClaimLease.STATE_APPLIED.equals(seqClaim.getState())
                        || !predKey.equals(seqClaim.getPredKey())) {
                    continue;
                }
            }
            prunable.add(key);
            String fenceKey = buildFenceKey(predKey);
            if (appliedMutations.containsKey(fenceKey)) {
                prunable.add(fenceKey);
            }
        }
        return prunable;
    }

    @Override
    public boolean hasRetainedPredictionMarker(HostKey hostKey, HostSecurityRecord record, String predictionId) {
        if (hostKey == null || record == null || predictionId == null || predictionId.trim().isEmpty()) {
            return false;
        }
        return record.hasAppliedMutation(buildMarkerKey(buildPredKey(hostKey, predictionId.trim())));
    }

    // --- Reconciliation Private Helpers (executed strictly outside map callbacks) ---

    private ReconcileOrClaimOutcome reconcileFromExistingHostMarker(HostKey hostKey,
                                                                    HostSecurityRecord hostRecord,
                                                                    String predKey,
                                                                    String markerKey,
                                                                    String seqKey) {
        byte[] raw = hostRecord.getMutationPayload(markerKey);
        PredictionClaimLease.DurablePredictionMarker marker =
                PredictionClaimLease.DurablePredictionMarker.parseAndVerify(json, hostKey, predKey, raw);

        PredictionClaimLease healed = buildAppliedClaimFromMarker(hostKey, marker, "Reconciled from verified Host CAS marker");
        String healedJson = encodeJsonUnchecked(healed);

        Versioned<String> existingPred = predictionClaimMap.get(predKey);
        PredictionClaimLease existingPredClaim = existingPred != null ? parseClaimQuietly(existingPred.value()) : null;
        if (existingPredClaim == null || !PredictionClaimLease.STATE_APPLIED.equals(existingPredClaim.getState())) {
            if (existingPredClaim != null && PredictionClaimLease.STATE_REJECTED.equals(existingPredClaim.getState())) {
                log.warn("CRITICAL ANOMALY R3: Host marker committed for {} while predictionClaim was REJECTED; promoting APPLIED", predKey);
            }
            predictionClaimMap.compute(predKey, (k, curJson) -> {
                if (curJson != null) {
                    PredictionClaimLease cur = parseClaimQuietly(curJson);
                    if (cur != null && PredictionClaimLease.STATE_APPLIED.equals(cur.getState())) {
                        return curJson;
                    }
                }
                return healedJson;
            });
        }

        String effectiveSeqKey = seqKey;
        if (effectiveSeqKey == null && marker.getCollectorId() != null
                && !marker.getCollectorId().trim().isEmpty() && marker.getSequenceNumber() != null) {
            effectiveSeqKey = buildSeqKey(marker.getCollectorId(), marker.getSequenceNumber());
        }
        if (effectiveSeqKey != null) {
            Versioned<String> seqVer = sequenceClaimMap.get(effectiveSeqKey);
            PredictionClaimLease existingSeq = seqVer != null ? parseClaimQuietly(seqVer.value()) : null;
            if (existingSeq != null && !predKey.equals(existingSeq.getPredKey())) {
                log.error("CRITICAL R5a SEQUENCE_OWNERSHIP_ANOMALY: Host marker {} committed while seqKey={} owned by {}",
                        predKey, effectiveSeqKey, existingSeq.getPredKey());
            } else if (existingSeq == null || !PredictionClaimLease.STATE_APPLIED.equals(existingSeq.getState())) {
                promoteSequenceClaimAppliedForOwner(effectiveSeqKey, predKey, healed);
            }
        }

        backfillHistoryFromMarker(hostKey, marker);
        return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CONFLICT_APPLIED, healed, marker,
                hostKey, null, marker.getFinalTrust(), "Already APPLIED (reconciled from host marker)");
    }

    private ReconcileOrClaimOutcome inspectAndReconcileSequenceCollision(String seqKey, String incomingPredKey) {
        for (int attempt = 0; attempt < 3; attempt++) {
            Versioned<String> seqVer = sequenceClaimMap.get(seqKey);
            if (seqVer == null || seqVer.value() == null) {
                return null;
            }
            PredictionClaimLease seqClaim = parseClaimQuietly(seqVer.value());
            if (seqClaim == null || incomingPredKey.equals(seqClaim.getPredKey())) {
                return null;
            }
            String ownerPredKey = seqClaim.getPredKey();
            HostKey ownerHostKey = HostKey.of(seqClaim.getMac(), seqClaim.getVlanId());
            String ownerMarkerKey = buildMarkerKey(ownerPredKey);

            SecurityStoreService store = this.securityStoreService;
            HostSecurityRecord ownerHost = store != null ? store.getHost(ownerHostKey) : null;
            if (ownerHost != null && ownerHost.hasAppliedMutation(ownerMarkerKey)) {
                // Throws MarkerVerificationException -> R12 if owner's marker itself is corrupted!
                reconcileFromExistingHostMarker(ownerHostKey, ownerHost, ownerPredKey, ownerMarkerKey, seqKey);
                return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CONFLICT_SEQUENCE_APPLIED, seqClaim, null,
                        ownerHostKey, ownerPredKey, null, "Duplicate sequence number already applied by " + ownerPredKey);
            }

            Versioned<String> ownerPredVer = predictionClaimMap.get(ownerPredKey);
            PredictionClaimLease ownerPred = ownerPredVer != null ? parseClaimQuietly(ownerPredVer.value()) : null;
            if (PredictionClaimLease.STATE_APPLIED.equals(seqClaim.getState())
                    || (ownerPred != null && PredictionClaimLease.STATE_APPLIED.equals(ownerPred.getState()))) {
                if (ownerPred != null && PredictionClaimLease.STATE_APPLIED.equals(ownerPred.getState())) {
                    promoteSequenceClaimAppliedForOwner(seqKey, ownerPredKey, ownerPred);
                    backfillHistoryFromClaim(ownerHostKey, ownerPred);
                }
                return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CONFLICT_SEQUENCE_APPLIED, seqClaim, null,
                        ownerHostKey, ownerPredKey, null, "Duplicate sequence number already applied by " + ownerPredKey);
            }

            if (ownerPred != null && PredictionClaimLease.STATE_IN_PROGRESS.equals(ownerPred.getState())) {
                // R11b: seqKey held by otherPredKey in IN_PROGRESS; NEVER promote incomingPredKey
                return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CONFLICT_SEQUENCE_IN_PROGRESS, ownerPred, null,
                        ownerHostKey, ownerPredKey, null, "Duplicate sequence number IN_PROGRESS for " + ownerPredKey);
            }

            // R11c: Proven unapplied orphan (otherHost lacks "pred:" AND otherPred absent or REJECTED) -> version-guarded remove!
            if (sequenceClaimMap.remove(seqKey, seqVer.version())) {
                return null;
            }
        }
        return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CONFLICT_SEQUENCE_IN_PROGRESS, null, null,
                null, null, null, "Concurrent sequence ownership contention on " + seqKey);
    }

    private void rollbackOwnPredictionClaimIfMatching(String predKey, String claimToken, long fencingEpoch) {
        predictionClaimMap.computeIfPresent(predKey, (k, curJson) -> {
            PredictionClaimLease cur = parseClaimQuietly(curJson);
            if (cur != null && PredictionClaimLease.STATE_IN_PROGRESS.equals(cur.getState())
                    && claimToken.equals(cur.getClaimToken()) && cur.getFencingEpoch() == fencingEpoch) {
                return null;
            }
            return curJson;
        });
    }

    private void releaseSequenceIfOwnedByPred(String seqKey, String predKey) {
        sequenceClaimMap.computeIfPresent(seqKey, (k, curJson) -> {
            PredictionClaimLease cur = parseClaimQuietly(curJson);
            if (cur != null && PredictionClaimLease.STATE_IN_PROGRESS.equals(cur.getState())
                    && predKey.equals(cur.getPredKey())) {
                return null;
            }
            return curJson;
        });
    }

    private void promoteSequenceClaimAppliedForOwner(String seqKey, String ownerPredKey, PredictionClaimLease ownerApplied) {
        PredictionClaimLease copy = new PredictionClaimLease();
        copy.setState(PredictionClaimLease.STATE_APPLIED);
        copy.setClaimToken(ownerApplied.getClaimToken());
        copy.setFencingEpoch(ownerApplied.getFencingEpoch());
        copy.setOwnerNodeId(ownerApplied.getOwnerNodeId());
        copy.setPredKey(ownerPredKey);
        copy.setMac(ownerApplied.getMac());
        copy.setVlanId(ownerApplied.getVlanId());
        copy.setPredictionId(ownerApplied.getPredictionId());
        copy.setCollectorId(ownerApplied.getCollectorId());
        copy.setSequenceNumber(ownerApplied.getSequenceNumber());
        copy.setClaimedAtConsensusMs(ownerApplied.getClaimedAtConsensusMs());
        copy.setCommittedAtConsensusMs(ownerApplied.getCommittedAtConsensusMs());
        copy.setCommittedLogicalTick(ownerApplied.getCommittedLogicalTick());
        copy.setReason(ownerApplied.getReason());
        copy.setFinalTrust(ownerApplied.getFinalTrust());
        String appliedJson = encodeJsonUnchecked(copy);
        writeAppliedSequenceClaimIfOwner(seqKey, ownerPredKey, appliedJson);
    }

    private void writeAppliedSequenceClaimIfOwner(String seqKey, String ownerPredKey, String appliedJson) {
        sequenceClaimMap.compute(seqKey, (k, curJson) -> {
            if (curJson != null) {
                PredictionClaimLease cur = parseClaimQuietly(curJson);
                if (cur != null && (!ownerPredKey.equals(cur.getPredKey())
                        || PredictionClaimLease.STATE_APPLIED.equals(cur.getState()))) {
                    return curJson;
                }
            }
            return appliedJson;
        });
    }

    private PredictionClaimLease buildAppliedClaimFromMarker(HostKey hostKey,
                                                             PredictionClaimLease.DurablePredictionMarker marker,
                                                             String reason) {
        PredictionClaimLease claim = new PredictionClaimLease();
        claim.setState(PredictionClaimLease.STATE_APPLIED);
        claim.setClaimToken(marker.getClaimToken());
        claim.setFencingEpoch(marker.getFencingEpoch());
        claim.setOwnerNodeId(getLocalNodeId());
        claim.setPredKey(marker.getPredKey());
        claim.setMac(hostKey.getMacAddress());
        claim.setVlanId(hostKey.getVlanId());
        claim.setPredictionId(marker.getPredictionId());
        claim.setCollectorId(marker.getCollectorId());
        claim.setSequenceNumber(marker.getSequenceNumber());
        claim.setCommittedAtConsensusMs(marker.getAppliedAtConsensusMs());
        claim.setCommittedLogicalTick(marker.getAppliedLogicalTick());
        claim.setFinalTrust(marker.getFinalTrust());
        claim.setReason(reason);
        return claim;
    }

    private void backfillHistoryFromMarker(HostKey hostKey, PredictionClaimLease.DurablePredictionMarker marker) {
        if (hasPredictionForHost(hostKey, marker.getPredictionId())) {
            return;
        }
        PredictionRequestDto dto = new PredictionRequestDto();
        dto.setPredictionId(marker.getPredictionId());
        dto.setMac(marker.getMac());
        dto.setVlanId(marker.getVlanId());
        dto.setCollectorId(marker.getCollectorId());
        dto.setSequenceNumber(marker.getSequenceNumber());
        dto.setPredictedClass(marker.getPredictedClass());
        dto.setConfidence(marker.getConfidence());
        dto.setTimestamp(marker.getRecordTimestampMs());
        dto.setFinal(true);
        PredictionRecord rec = new PredictionRecord(dto);
        rec.setStatus(PredictionStatus.TRUST_UPDATED);
        rec.setConfidence((float) marker.getConfidence());
        rec.setSeverityWeight((float) marker.getSeverity());
        rec.setFinalTrust(marker.getFinalTrust());
        rec.setTrustPenalty(Math.max(0.0f, marker.getPreviousTrust() - marker.getFinalTrust()));
        rec.setReason("Reconciled from verified host marker");
        saveForHost(hostKey, rec);
    }

    private void backfillHistoryFromClaim(HostKey hostKey, PredictionClaimLease claim) {
        if (hasPredictionForHost(hostKey, claim.getPredictionId())) {
            return;
        }
        PredictionRequestDto dto = new PredictionRequestDto();
        dto.setPredictionId(claim.getPredictionId());
        dto.setMac(claim.getMac());
        dto.setVlanId(claim.getVlanId());
        dto.setCollectorId(claim.getCollectorId());
        dto.setSequenceNumber(claim.getSequenceNumber());
        dto.setFinal(true);
        PredictionRecord rec = new PredictionRecord(dto);
        rec.setStatus(PredictionStatus.TRUST_UPDATED);
        if (claim.getFinalTrust() != null) {
            rec.setFinalTrust(claim.getFinalTrust());
        }
        rec.setReason(claim.getReason() != null ? claim.getReason() : "Reconciled from APPLIED claim");
        saveForHost(hostKey, rec);
    }

    private boolean hasPredictionForHost(HostKey hostKey, String predictionId) {
        if (hostKey == null || predictionId == null) {
            return false;
        }
        List<PredictionRecord> recs = getByHost(hostKey.getMacAddress(), hostKey.getVlanId());
        for (PredictionRecord r : recs) {
            if (r != null && r.getPrediction() != null && predictionId.equals(r.getPrediction().getPredictionId())) {
                return true;
            }
        }
        return false;
    }

    // --- History Persistence (Distributed ConsistentMap OR Unactivated Legacy Test Fallback) ---

    @Override
    public void save(PredictionRecord record) {
        if (record == null || record.getPrediction() == null) {
            return;
        }
        String rawMac = record.getPrediction().getMac();
        if (rawMac == null || rawMac.trim().isEmpty()) {
            return;
        }
        if (!distributedMode) {
            saveUnactivatedLegacy(record, rawMac.trim().toUpperCase(Locale.ROOT));
            return;
        }
        String canonMac = canonicalizeValidMac(rawMac);
        if (canonMac == null) {
            canonMac = rawMac.trim().toUpperCase(Locale.ROOT);
        }
        String canonVlan = canonicalizeVlanId(record.getPrediction().getVlanId());
        if (canonVlan == null || canonVlan.isEmpty()) {
            canonVlan = "NONE";
        }
        saveForHost(HostKey.of(canonMac, canonVlan), record);
    }

    @Override
    public void saveForHost(HostKey hostKey, PredictionRecord record) {
        if (hostKey == null || record == null || record.getPrediction() == null) {
            return;
        }
        if (!distributedMode) {
            saveUnactivatedLegacy(record, hostKey.getMacAddress());
            return;
        }
        final int perHostCap = Math.max(1, maxRecordsPerMac);
        final String historyKey = buildHostHistoryKey(hostKey);
        final HistoryRecordEntry entry = HistoryRecordEntry.fromRecord(record);
        final String entryPredId = record.getPrediction().getPredictionId() != null
                ? record.getPrediction().getPredictionId().trim() : null;

        try {
            historyMap.compute(historyKey, (k, existingJson) -> {
                List<HistoryRecordEntry> entries = parseHistoryListQuietly(existingJson);
                if (entryPredId != null && !entryPredId.isEmpty()) {
                    for (int i = entries.size() - 1; i >= 0; i--) {
                        HistoryRecordEntry cur = entries.get(i);
                        if (cur != null && cur.prediction != null
                                && entryPredId.equals(cur.prediction.getPredictionId())
                                && PredictionHistoryRepository.isCommittedStatus(cur.status)
                                && !PredictionHistoryRepository.isCommittedStatus(entry.status)) {
                            return existingJson;
                        }
                        if (cur != null && cur.prediction != null
                                && entryPredId.equals(cur.prediction.getPredictionId())) {
                            entries.remove(i);
                        }
                    }
                }
                entries.add(entry);
                while (entries.size() > perHostCap) {
                    entries.remove(0);
                }
                return encodeJsonUnchecked(entries);
            });
        } catch (StorageException e) {
            throw new DistributedStorageUnavailableException("Failed persisting distributed prediction history", e);
        }
    }

    @Override
    public List<PredictionRecord> getByHost(String mac, String vlanId) {
        if (mac == null || mac.trim().isEmpty()) {
            return Collections.emptyList();
        }
        if (!distributedMode) {
            return getUnactivatedByMac(mac.trim().toUpperCase(Locale.ROOT));
        }
        String normMac = mac.trim().toUpperCase(Locale.ROOT);
        String canonVlan = canonicalizeVlanId(vlanId);
        if (canonVlan == null || canonVlan.isEmpty()) {
            canonVlan = "NONE";
        }
        try {
            Versioned<String> ver = historyMap.get(normMac + "|" + canonVlan);
            if (ver == null || ver.value() == null) {
                return Collections.emptyList();
            }
            return Collections.unmodifiableList(toPredictionRecords(parseHistoryListQuietly(ver.value())));
        } catch (StorageException e) {
            throw new DistributedStorageUnavailableException("Failed reading distributed host history", e);
        }
    }

    @Override
    public List<PredictionRecord> getByMac(String mac) {
        if (mac == null || mac.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String normMac = mac.trim().toUpperCase(Locale.ROOT);
        if (!distributedMode) {
            return getUnactivatedByMac(normMac);
        }
        String prefix = normMac + "|";
        try {
            List<PredictionRecord> aggregated = new ArrayList<>();
            for (Map.Entry<String, Versioned<String>> entry : historyMap.entrySet()) {
                if (entry.getKey() != null && (entry.getKey().startsWith(prefix) || entry.getKey().equals(normMac))
                        && entry.getValue() != null && entry.getValue().value() != null) {
                    aggregated.addAll(toPredictionRecords(parseHistoryListQuietly(entry.getValue().value())));
                }
            }
            return Collections.unmodifiableList(aggregated);
        } catch (StorageException e) {
            throw new DistributedStorageUnavailableException("Failed querying distributed MAC history", e);
        }
    }

    @Override
    public List<PredictionRecord> getAll() {
        if (!distributedMode) {
            List<PredictionRecord> all = new ArrayList<>();
            for (List<PredictionRecord> list : legacyUnactivatedStore.values()) {
                synchronized (list) {
                    all.addAll(list);
                }
            }
            return Collections.unmodifiableList(all);
        }
        try {
            List<PredictionRecord> all = new ArrayList<>();
            for (Versioned<String> ver : historyMap.values()) {
                if (ver != null && ver.value() != null) {
                    all.addAll(toPredictionRecords(parseHistoryListQuietly(ver.value())));
                }
            }
            return Collections.unmodifiableList(all);
        } catch (StorageException e) {
            throw new DistributedStorageUnavailableException("Failed reading all distributed history", e);
        }
    }

    @Override
    public boolean hasPrediction(String predictionId) {
        if (predictionId == null || predictionId.trim().isEmpty()) {
            return false;
        }
        String trimmedId = predictionId.trim();
        for (PredictionRecord r : getAll()) {
            if (r != null && r.getPrediction() != null && trimmedId.equals(r.getPrediction().getPredictionId())) {
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean hasSequence(String collectorId, long sequenceNumber) {
        if (collectorId == null || collectorId.trim().isEmpty()) {
            return false;
        }
        if (distributedMode) {
            try {
                Versioned<String> ver = sequenceClaimMap.get(buildSeqKey(collectorId, sequenceNumber));
                if (ver != null && ver.value() != null) {
                    return true;
                }
            } catch (StorageException e) {
                throw new DistributedStorageUnavailableException("Failed reading sequence claim", e);
            }
        }
        for (PredictionRecord r : getAll()) {
            if (r != null && r.getPrediction() != null && collectorId.equals(r.getPrediction().getCollectorId())
                    && sequenceNumber == r.getPrediction().getSequenceNumber()) {
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean hasCommittedSequenceForOtherPrediction(String collectorId, long sequenceNumber,
                                                          String mac, String predictionId) {
        if (collectorId == null || collectorId.trim().isEmpty()) {
            return false;
        }
        if (distributedMode) {
            try {
                Versioned<String> ver = sequenceClaimMap.get(buildSeqKey(collectorId, sequenceNumber));
                if (ver != null && ver.value() != null) {
                    PredictionClaimLease claim = parseClaimQuietly(ver.value());
                    if (claim != null && PredictionClaimLease.STATE_APPLIED.equals(claim.getState())) {
                        String normMac = mac != null ? mac.trim().replace('-', ':').toUpperCase(Locale.ROOT) : "";
                        String trimmedId = predictionId != null ? predictionId.trim() : "";
                        return !(normMac.equals(claim.getMac()) && trimmedId.equals(claim.getPredictionId()));
                    }
                }
            } catch (StorageException e) {
                throw new DistributedStorageUnavailableException("Failed checking distributed sequence collision", e);
            }
        }
        return PredictionHistoryRepository.super.hasCommittedSequenceForOtherPrediction(
                collectorId, sequenceNumber, mac, predictionId);
    }

    // --- Unactivated legacy unit-test helpers ---

    private void saveUnactivatedLegacy(PredictionRecord record, String normMac) {
        List<PredictionRecord> records = legacyUnactivatedStore.get(normMac);
        if (records == null) {
            synchronized (macOrderLock) {
                records = legacyUnactivatedStore.get(normMac);
                if (records == null) {
                    int maxMacs = Math.max(1, maxTrackedMacs);
                    while (legacyUnactivatedStore.size() >= maxMacs && !macInsertionOrder.isEmpty()) {
                        String eldest = macInsertionOrder.pollFirst();
                        if (eldest != null) {
                            legacyUnactivatedStore.remove(eldest);
                        }
                    }
                    records = Collections.synchronizedList(new ArrayList<>());
                    legacyUnactivatedStore.put(normMac, records);
                    macInsertionOrder.addLast(normMac);
                }
            }
        }
        int perCap = Math.max(1, maxRecordsPerMac);
        synchronized (records) {
            for (PredictionRecord existing : records) {
                if (existing == record) {
                    return;
                }
            }
            records.add(record);
            while (records.size() > perCap) {
                records.remove(0);
            }
        }
    }

    private List<PredictionRecord> getUnactivatedByMac(String normMac) {
        List<PredictionRecord> recs = legacyUnactivatedStore.get(normMac);
        if (recs == null) {
            return Collections.emptyList();
        }
        synchronized (recs) {
            return Collections.unmodifiableList(new ArrayList<>(recs));
        }
    }

    // --- JSON Serialization Helpers ---

    private String encodeJsonUnchecked(Object obj) {
        try {
            return json.writeValueAsString(obj);
        } catch (Exception e) {
            throw new IllegalStateException("JSON serialization failed", e);
        }
    }

    private ClusterClockState parseClockStateQuietly(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        try {
            return json.readValue(raw, ClusterClockState.class);
        } catch (Exception e) {
            return null;
        }
    }

    private PredictionClaimLease parseClaimQuietly(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        try {
            return json.readValue(raw, PredictionClaimLease.class);
        } catch (Exception e) {
            return null;
        }
    }

    private List<HistoryRecordEntry> parseHistoryListQuietly(String raw) {
        if (raw == null || raw.isEmpty()) {
            return new ArrayList<>();
        }
        try {
            return json.readValue(raw, json.getTypeFactory().constructCollectionType(List.class, HistoryRecordEntry.class));
        } catch (Exception e) {
            return new ArrayList<>();
        }
    }

    private List<PredictionRecord> toPredictionRecords(List<HistoryRecordEntry> entries) {
        List<PredictionRecord> out = new ArrayList<>(entries.size());
        for (HistoryRecordEntry e : entries) {
            if (e != null && e.prediction != null) {
                out.add(e.toRecord());
            }
        }
        return out;
    }

    // --- Nested Subsystems: Clock, Liveness Monitor, Storage Monitor & Schema POJOs ---

    private final class ClusterConsensusClock {
        volatile long heldTerm = 0L;
        volatile long heldEpoch = 0L;
        volatile String heldToken = null;

        void recordLocalActivation(ClusterClockState state) {
            if (state == null) {
                return;
            }
            this.heldTerm = state.currentTerm;
            this.heldEpoch = state.leaderEpoch;
            this.heldToken = state.electedFenceToken;
        }

        void clearLocalLeaderAuthority() {
            this.heldTerm = 0L;
            this.heldEpoch = 0L;
            this.heldToken = null;
        }

        boolean matchesHeldAuthority(ClusterClockState state) {
            return state != null && heldToken != null
                    && state.currentTerm == heldTerm
                    && state.leaderEpoch == heldEpoch
                    && heldToken.equals(state.electedFenceToken);
        }

        void onExternalStateObserved(ClusterClockState state) {
            livenessMonitor.observe(state, nanoTimeSource.getAsLong());
            if (!getLocalNodeId().equals(state.electedLeaderId)
                    || state.currentTerm != heldTerm
                    || state.leaderEpoch != heldEpoch
                    || state.relinquished
                    || (heldToken != null && !heldToken.equals(state.electedFenceToken))) {
                clearLocalLeaderAuthority();
            }
        }

        ClockSnapshot requireAvailableSnapshot() {
            if (clockStateLossDetected) {
                throw new ClockUnavailableException("CLOCK_STATE_LOSS_DETECTED");
            }
            ClusterClockState state;
            try {
                state = readClockStateFromMap();
            } catch (StorageException e) {
                throw new ClockUnavailableException("Cluster clock map unavailable", e);
            }
            long nowMono = nanoTimeSource.getAsLong();
            livenessMonitor.observe(state, nowMono);
            if (!livenessMonitor.isAvailable(state, nowMono)) {
                throw new ClockUnavailableException("ClusterConsensusClock unavailable or stalled");
            }
            return new ClockSnapshot(state.consensusEpochMs, state.committedLogicalTick,
                    state.currentTerm, state.leaderEpoch, state.electedLeaderId);
        }

        ClockSnapshot tryGetAvailableSnapshot() {
            if (clockStateLossDetected) {
                return null;
            }
            try {
                ClusterClockState state = readClockStateFromMap();
                long nowMono = nanoTimeSource.getAsLong();
                livenessMonitor.observe(state, nowMono);
                if (!livenessMonitor.isAvailable(state, nowMono)) {
                    return null;
                }
                return new ClockSnapshot(state.consensusEpochMs, state.committedLogicalTick,
                        state.currentTerm, state.leaderEpoch, state.electedLeaderId);
            } catch (StorageException e) {
                return null;
            }
        }
    }

    public final class ClockLivenessMonitor {
        private volatile boolean initializedFromRead = false;
        private volatile boolean freshTickObserved = false;
        private volatile long lastSeenTerm = 0L;
        private volatile long lastSeenEpoch = 0L;
        private volatile long lastSeenHb = 0L;
        private volatile long lastAdvanceMonoNanos = 0L;
        private volatile long observedBallotTerm = -1L;
        private volatile long observedBallotSeq = -1L;
        private volatile long ballotFirstSeenMonoNanos = 0L;

        public synchronized void resetForBoot(long nowMonoNanos) {
            this.initializedFromRead = false;
            this.freshTickObserved = false;
            this.lastSeenTerm = 0L;
            this.lastSeenEpoch = 0L;
            this.lastSeenHb = 0L;
            this.lastAdvanceMonoNanos = nowMonoNanos;
            this.observedBallotTerm = -1L;
            this.observedBallotSeq = -1L;
            this.ballotFirstSeenMonoNanos = nowMonoNanos;
        }

        public synchronized void markLocalActivation(ClusterClockState state, long nowMonoNanos) {
            if (state == null) {
                return;
            }
            this.initializedFromRead = true;
            this.freshTickObserved = state.termActivated && state.currentTerm > 0L && state.leaderEpoch > 0L;
            this.lastSeenTerm = state.currentTerm;
            this.lastSeenEpoch = state.leaderEpoch;
            this.lastSeenHb = state.heartbeatSeq;
            this.lastAdvanceMonoNanos = nowMonoNanos;
            this.observedBallotTerm = -1L;
            this.observedBallotSeq = -1L;
        }

        public synchronized void observe(ClusterClockState state, long nowMonoNanos) {
            if (state == null) {
                resetForBoot(nowMonoNanos);
                return;
            }
            trackBallotAge(state, nowMonoNanos);
            if (!initializedFromRead) {
                initializedFromRead = true;
                lastSeenTerm = state.currentTerm;
                lastSeenEpoch = state.leaderEpoch;
                lastSeenHb = state.heartbeatSeq;
                lastAdvanceMonoNanos = nowMonoNanos;
                // Newly booted/restarted nodes stay in AWAITING_FRESH_TICK conservatively
                freshTickObserved = false;
                return;
            }
            boolean advanced = (state.currentTerm > lastSeenTerm)
                    || (state.currentTerm == lastSeenTerm && state.leaderEpoch > lastSeenEpoch)
                    || (state.currentTerm == lastSeenTerm && state.leaderEpoch == lastSeenEpoch && state.heartbeatSeq > lastSeenHb);
            if (advanced) {
                lastSeenTerm = state.currentTerm;
                lastSeenEpoch = state.leaderEpoch;
                lastSeenHb = state.heartbeatSeq;
                lastAdvanceMonoNanos = nowMonoNanos;
                if (state.termActivated && state.currentTerm > 0L && state.leaderEpoch > 0L) {
                    freshTickObserved = true;
                }
            }
        }

        public synchronized boolean isAvailable(ClusterClockState state, long nowMonoNanos) {
            if (state == null || clockStateLossDetected || !state.termActivated
                    || state.currentTerm <= 0L || state.leaderEpoch <= 0L || state.relinquished) {
                return false;
            }
            if (!freshTickObserved) {
                return false;
            }
            long elapsedMs = Math.max(0L, (nowMonoNanos - lastAdvanceMonoNanos) / 1_000_000L);
            return elapsedMs < clockOutageFailClosedMs;
        }

        public synchronized boolean isStalledForBallot(ClusterClockState cur, long nowMonoNanos) {
            if (cur == null || clockStateLossDetected) {
                return false;
            }
            if (cur.relinquished) {
                return true;
            }
            if (cur.currentTerm == 0L && cur.activeBallot != null && cur.activeBallot.gracefulHandoff) {
                return true;
            }
            if (!initializedFromRead) {
                return false;
            }
            if (cur.currentTerm != lastSeenTerm || cur.leaderEpoch != lastSeenEpoch || cur.heartbeatSeq != lastSeenHb) {
                return false;
            }
            long elapsedMs = Math.max(0L, (nowMonoNanos - lastAdvanceMonoNanos) / 1_000_000L);
            return elapsedMs >= clockOutageFailClosedMs;
        }

        public synchronized boolean isActiveBallotTimedOut(ClusterClockState cur, long nowMonoNanos, long timeoutMs) {
            if (cur == null || cur.activeBallot == null) {
                return false;
            }
            if (observedBallotTerm != cur.currentTerm || observedBallotSeq != cur.activeBallot.ballotSeq) {
                return false;
            }
            long ageMs = Math.max(0L, (nowMonoNanos - ballotFirstSeenMonoNanos) / 1_000_000L);
            return ageMs >= timeoutMs;
        }

        public synchronized boolean isAwaitingFreshTick() {
            return !freshTickObserved;
        }

        private void trackBallotAge(ClusterClockState state, long nowMonoNanos) {
            if (state.activeBallot == null) {
                observedBallotTerm = -1L;
                observedBallotSeq = -1L;
                ballotFirstSeenMonoNanos = nowMonoNanos;
            } else if (observedBallotTerm != state.currentTerm || observedBallotSeq != state.activeBallot.ballotSeq) {
                observedBallotTerm = state.currentTerm;
                observedBallotSeq = state.activeBallot.ballotSeq;
                ballotFirstSeenMonoNanos = nowMonoNanos;
            }
        }
    }

    public static final class PredictionStorageMonitor {
        private volatile Long testClaimCountOverride;
        private volatile Double testHeapPercentOverride;
        private volatile Double testDiskPercentOverride;
        private volatile Long testFreeDiskBytesOverride;

        public void setTestClaimCountOverride(Long count) { this.testClaimCountOverride = count; }
        public void setTestHeapPercentOverride(Double pct) { this.testHeapPercentOverride = pct; }
        public void setTestDiskPercentOverride(Double pct) { this.testDiskPercentOverride = pct; }
        public void setTestFreeDiskBytesOverride(Long bytes) { this.testFreeDiskBytesOverride = bytes; }

        public void clearTestOverrides() {
            this.testClaimCountOverride = null;
            this.testHeapPercentOverride = null;
            this.testDiskPercentOverride = null;
            this.testFreeDiskBytesOverride = null;
        }

        public StorageHealth evaluate(long observedClaimCount) {
            long entries = testClaimCountOverride != null ? testClaimCountOverride : observedClaimCount;
            double heapPct = testHeapPercentOverride != null ? testHeapPercentOverride : measureHeapUsagePercent();
            double diskPct = testDiskPercentOverride != null ? testDiskPercentOverride : measureDiskUsagePercent();
            long freeDisk = testFreeDiskBytesOverride != null ? testFreeDiskBytesOverride : new File(".").getUsableSpace();

            if (entries >= CRITICAL_CLAIM_THRESHOLD || heapPct >= 88.0 || diskPct >= 85.0
                    || (freeDisk > 0L && freeDisk < CRITICAL_FREE_DISK_BYTES)) {
                return StorageHealth.CRITICAL;
            }
            if (entries >= WARNING_CLAIM_THRESHOLD || heapPct >= 75.0 || diskPct >= 70.0) {
                return StorageHealth.WARNING;
            }
            return StorageHealth.OK;
        }

        private static double measureHeapUsagePercent() {
            Runtime rt = Runtime.getRuntime();
            long maxMem = rt.maxMemory();
            if (maxMem <= 0L || maxMem == Long.MAX_VALUE) {
                return 0.0;
            }
            long used = rt.totalMemory() - rt.freeMemory();
            return (used * 100.0) / maxMem;
        }

        private static double measureDiskUsagePercent() {
            File cwd = new File(".");
            long total = cwd.getTotalSpace();
            long usable = cwd.getUsableSpace();
            if (total <= 0L) {
                return 0.0;
            }
            return ((total - usable) * 100.0) / total;
        }
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class ClusterClockState {
        public int schemaVersion = 1;
        public String clusterIdentityNonce;
        public long currentTerm;
        public String electedLeaderId;
        public String electedFenceToken;
        public boolean termActivated;
        public long leaderEpoch;
        public long heartbeatSeq;
        public long consensusEpochMs;
        public long committedLogicalTick;
        public long lastAllocatedLogicalTickSeen;
        public boolean relinquished;
        public String relinquishedPreferredSuccessor;
        public boolean pendingOutageLeap;
        public long stalledEpochSnapshot;
        public long stalledHeartbeatSnapshot;
        public long lastRecoveredStalledEpoch;
        public long lastRecoveredStalledHeartbeat;
        public ActiveBallot activeBallot;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class ActiveBallot {
        public long ballotSeq;
        public long observedTerm;
        public long observedEpoch;
        public long observedHeartbeat;
        public String candidateId;
        public List<String> voterNodeIds;
        public boolean gracefulHandoff;
    }

    @JsonIgnoreProperties(ignoreUnknown = true)
    private static class HistoryRecordEntry {
        public PredictionRequestDto prediction;
        public PredictionStatus status;
        public long receivedAt;
        public float trustPenalty;
        public float trustRecovery;
        public float severityWeight;
        public float confidence;
        public float anomalyScore;
        public float finalTrust;
        public String reason;
        public String rejectionReason;

        @SuppressWarnings("unused")
        public HistoryRecordEntry() {
        }

        static HistoryRecordEntry fromRecord(PredictionRecord r) {
            HistoryRecordEntry e = new HistoryRecordEntry();
            e.prediction = r.getPrediction();
            e.status = r.getStatus();
            e.receivedAt = r.getReceivedAt();
            e.trustPenalty = r.getTrustPenalty();
            e.trustRecovery = r.getTrustRecovery();
            e.severityWeight = r.getSeverityWeight();
            e.confidence = r.getConfidence();
            e.anomalyScore = r.getAnomalyScore();
            e.finalTrust = r.getFinalTrust();
            e.reason = r.getReason();
            e.rejectionReason = r.getRejectionReason();
            return e;
        }

        PredictionRecord toRecord() {
            PredictionRecord r = new PredictionRecord(prediction);
            r.setStatus(status != null ? status : PredictionStatus.RECEIVED);
            r.setTrustPenalty(trustPenalty);
            r.setTrustRecovery(trustRecovery);
            r.setSeverityWeight(severityWeight);
            r.setConfidence(confidence);
            r.setAnomalyScore(anomalyScore);
            r.setFinalTrust(finalTrust);
            r.setReason(reason);
            r.setRejectionReason(rejectionReason);
            return r;
        }
    }
}
