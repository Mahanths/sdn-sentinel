package org.sdnsentinel.security.impl;

import org.onosproject.cluster.ClusterService;
import org.onosproject.cluster.ControllerNode;
import org.onosproject.cluster.NodeId;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.onosproject.store.service.AtomicCounter;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.Serializer;
import org.onosproject.store.service.StorageService;
import org.onosproject.store.service.Versioned;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MigrationClusterState;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.service.HealthService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.util.SecurityKryoNamespace;
import org.sdnsentinel.security.util.StateTransitionValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.Phaser;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Distributed backend implementation of SecurityStoreService and HealthService using ONOS ConsistentMap.
 * Supports generational routing (V2 -> V3), deterministic Phaser-based write barrier,
 * consensus-backed cluster migration state, and live health diagnostics.
 */
@Component(immediate = true, service = {SecurityStoreService.class, HealthService.class})
public class SecurityStoreImpl implements SecurityStoreService, HealthService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    public static final String HOST_MAP_NAME = "sdn-sentinel-hosts-v2";
    public static final String HOST_MAP_V3_NAME = "sdn-sentinel-hosts-v3";
    public static final String POLICY_MAP_NAME = "sdn-sentinel-policies-v2";
    public static final String ASSET_MAP_NAME = "sdn-sentinel-protected-assets-v2";
    public static final String META_MAP_NAME = "sdn-sentinel-meta-v1";
    public static final String PENDING_INTENT_MAP_NAME = "sdn-sentinel-pending-manual-intents-v1";
    public static final String PENDING_INTENT_SLOTS_COUNTER_NAME = "sdn-sentinel-pending-intent-slots-v1";
    public static final String PENDING_INTENT_GEN_COUNTER_NAME = "sdn-sentinel-pending-intent-gen-v1";
    private static final ObjectMapper INTENT_MAPPER = new ObjectMapper();
    public static final String SERIALIZER_VERSION = "SDN-Sentinel-v3";

    public enum BarrierState {
        OPEN,
        DRAINING,
        SEALED,
        ABORTED,
        REOPENING
    }

    /**
     * Deterministic Write Barrier using Java Phaser.
     * Guarantees fail-closed semantics, timed drain, and permanent single-root party lifecycle.
     */
    public static class DeterministicWriteBarrier {
        private final AtomicReference<BarrierState> state = new AtomicReference<>(BarrierState.OPEN);
        // Root party registered permanently at initialization
        private final Phaser phaser = new Phaser(1);
        private volatile int currentDrainPhase = -1;

        public boolean enterWrite() {
            if (state.get() != BarrierState.OPEN) {
                return false;
            }
            phaser.register();
            // Double-check to eliminate race with concurrent initiateDrain()
            if (state.get() != BarrierState.OPEN) {
                phaser.arriveAndDeregister();
                return false;
            }
            return true;
        }

        public void exitWrite() {
            phaser.arriveAndDeregister();
        }

        public boolean initiateDrain(long timeoutMs) {
            if (!state.compareAndSet(BarrierState.OPEN, BarrierState.DRAINING)) {
                return state.get() == BarrierState.SEALED;
            }
            try {
                // Root party arrives: phase advances once all registered in-flight writers deregister
                currentDrainPhase = phaser.arrive();
                if (timeoutMs > 0) {
                    phaser.awaitAdvanceInterruptibly(currentDrainPhase, timeoutMs, TimeUnit.MILLISECONDS);
                } else {
                    phaser.awaitAdvanceInterruptibly(currentDrainPhase);
                }
                state.set(BarrierState.SEALED);
                return true;
            } catch (TimeoutException | InterruptedException e) {
                state.set(BarrierState.ABORTED);
                return false;
            }
        }

        /**
         * Safely resets barrier to OPEN state from SEALED or ABORTED.
         * Verifies lingering writers have departed without adding redundant root parties.
         */
        public boolean safeResetToOpen(long maxWaitMs) {
            BarrierState cur = state.get();
            if (cur != BarrierState.ABORTED && cur != BarrierState.SEALED) {
                return cur == BarrierState.OPEN;
            }

            if (!state.compareAndSet(cur, BarrierState.REOPENING)) {
                return state.get() == BarrierState.OPEN;
            }

            try {
                if (!phaser.isTerminated() && phaser.getPhase() == currentDrainPhase) {
                    phaser.awaitAdvanceInterruptibly(currentDrainPhase, maxWaitMs, TimeUnit.MILLISECONDS);
                }

                if (phaser.getRegisteredParties() != 1) {
                    state.set(BarrierState.ABORTED);
                    return false;
                }

                state.set(BarrierState.OPEN);
                return true;
            } catch (TimeoutException | InterruptedException e) {
                state.set(BarrierState.ABORTED);
                return false;
            }
        }

        public BarrierState getState() {
            return state.get();
        }

        public int getPhase() {
            return phaser.getPhase();
        }

        public int getRegisteredParties() {
            return phaser.getRegisteredParties();
        }
    }

    private final DeterministicWriteBarrier writeBarrier = new DeterministicWriteBarrier();
    private volatile String activeGeneration = HOST_MAP_NAME;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected StorageService storageService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected ClusterService clusterService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile ProtectedAssetsRegistryService protectedAssetsRegistry;

    public void setProtectedAssetsRegistry(ProtectedAssetsRegistryService protectedAssetsRegistry) {
        this.protectedAssetsRegistry = protectedAssetsRegistry;
    }

    private boolean isProtectedIdentity(String mac, String ip, String vlan) {
        String cleanIp = ip != null ? ip.trim() : "";
        String cleanMac = mac != null ? mac.trim().toUpperCase() : "";
        if (org.sdnsentinel.security.SecurityConstants.isProtectedFallbackIdentity(cleanMac, cleanIp)) {
            return true;
        }
        if (protectedAssetsRegistry != null) {
            if (!cleanMac.isEmpty() && protectedAssetsRegistry.isProtected(cleanMac, vlan != null ? vlan : "None")) {
                return true;
            }
            if (!cleanIp.isEmpty() && !"Unknown".equalsIgnoreCase(cleanIp) && protectedAssetsRegistry.isProtectedIp(cleanIp)) {
                return true;
            }
        }
        if (assetMap != null) {
            for (ProtectedAsset asset : getAllProtectedAssets()) {
                if (asset == null) continue;
                if (!cleanIp.isEmpty() && !"Unknown".equalsIgnoreCase(cleanIp)
                        && asset.getIpAddress() != null && cleanIp.equals(asset.getIpAddress().trim())) {
                    return true;
                }
                if (!cleanMac.isEmpty() && asset.getMacAddress() != null
                        && cleanMac.equalsIgnoreCase(asset.getMacAddress().trim())) {
                    return true;
                }
            }
        }
        return false;
    }

    private ConsistentMap<HostKey, HostSecurityRecord> hostMapV2;
    private ConsistentMap<HostKey, HostSecurityRecord> hostMapV3;
    private ConsistentMap<String, MigrationClusterState> metaMap;
    private ConsistentMap<String, Policy> policyMap;
    private ConsistentMap<String, ProtectedAsset> assetMap;
    private ConsistentMap<String, String> pendingIntentMap;
    private AtomicCounter pendingIntentSlotCounter;
    private AtomicCounter pendingIntentGenCounter;

    @Activate
    protected void activate() {
        try {
            log.info("Activating SecurityStoreImpl (ONOS ConsistentMap Generational Backend)...");

            Serializer serializer = Serializer.using(SecurityKryoNamespace.INSTANCE);

            hostMapV2 = storageService.<HostKey, HostSecurityRecord>consistentMapBuilder()
                    .withName(HOST_MAP_NAME)
                    .withSerializer(serializer)
                    .build();

            hostMapV3 = storageService.<HostKey, HostSecurityRecord>consistentMapBuilder()
                    .withName(HOST_MAP_V3_NAME)
                    .withSerializer(serializer)
                    .build();

            metaMap = storageService.<String, MigrationClusterState>consistentMapBuilder()
                    .withName(META_MAP_NAME)
                    .withSerializer(serializer)
                    .build();

            policyMap = storageService.<String, Policy>consistentMapBuilder()
                    .withName(POLICY_MAP_NAME)
                    .withSerializer(serializer)
                    .build();

            assetMap = storageService.<String, ProtectedAsset>consistentMapBuilder()
                    .withName(ASSET_MAP_NAME)
                    .withSerializer(serializer)
                    .build();

            // A1.1.4 OB-2 Part B: String/JSON map + Raft AtomicCounters (zero Kryo schema / HostSecurityRecord changes)
            pendingIntentMap = storageService.<String, String>consistentMapBuilder()
                    .withName(PENDING_INTENT_MAP_NAME)
                    .withSerializer(serializer)
                    .build();
            pendingIntentSlotCounter = storageService.getAtomicCounter(PENDING_INTENT_SLOTS_COUNTER_NAME);
            pendingIntentGenCounter = storageService.getAtomicCounter(PENDING_INTENT_GEN_COUNTER_NAME);

            // Pre-Flight Store Gate: Inspect cluster migration consensus record
            Versioned<MigrationClusterState> migrationStateVer = metaMap.get("CLUSTER_MIGRATION_STATE");
            if (migrationStateVer != null && migrationStateVer.value() != null) {
                MigrationClusterState cState = migrationStateVer.value();
                if (cState.getPhase() == MigrationClusterState.MigrationPhase.COMMITTED ||
                    HOST_MAP_V3_NAME.equals(cState.getActiveGeneration())) {
                    log.info("[PRE-FLIGHT GATE] Active generation in metaMap is V3 (COMMITTED). Routing writes to V3.");
                    activeGeneration = HOST_MAP_V3_NAME;
                } else if (cState.getPhase() == MigrationClusterState.MigrationPhase.DRAINING ||
                           cState.getPhase() == MigrationClusterState.MigrationPhase.MIGRATING) {
                    log.warn("[PRE-FLIGHT GATE] Cluster migration in progress ({}); sealing local write barrier.", cState.getPhase());
                    writeBarrier.initiateDrain(0);
                }
            }

            log.info("SecurityStoreImpl activated. Active Gen: {}, HostsV2: {}, HostsV3: {}, Policies: {}, Assets: {}",
                    activeGeneration, hostMapV2.size(), hostMapV3.size(), policyMap.size(), assetMap.size());

            // Execute Checkpoint 2A Acceptance Tests A, B, C, F, G
            log.info("Running Checkpoint 2A Self-Test Suite...\n{}", runAcceptanceTests());

            // Cleanup legacy mock identity if present
            HostKey persistentKey1 = HostKey.of("00:11:22:33:44:55", "VLAN-100");
            HostKey persistentKey2 = HostKey.of("00:11:22:33:44:55", "NONE");
            if (getHost(persistentKey1) != null) {
                removeHost(persistentKey1);
                log.info("[CLEANUP] Removed legacy mock identity (VLAN-100) from SecurityStore.");
            }
            if (getHost(persistentKey2) != null) {
                removeHost(persistentKey2);
                log.info("[CLEANUP] Removed legacy mock identity (NONE) from SecurityStore.");
            }
        } catch (Throwable t) {
            log.error("CRITICAL FATAL EXCEPTION during SecurityStoreImpl activation!", t);
        }
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating SecurityStoreImpl...");
        hostMapV2 = null;
        hostMapV3 = null;
        metaMap = null;
        policyMap = null;
        assetMap = null;
        pendingIntentMap = null;
        pendingIntentSlotCounter = null;
        pendingIntentGenCounter = null;
        log.info("SecurityStoreImpl deactivated.");
    }

    // Setters for testing
    public void setStorageService(StorageService storageService) {
        this.storageService = storageService;
    }

    public void setClusterService(ClusterService clusterService) {
        this.clusterService = clusterService;
    }

    public void setHostMapV2(ConsistentMap<HostKey, HostSecurityRecord> hostMapV2) {
        this.hostMapV2 = hostMapV2;
    }

    public void setHostMapV3(ConsistentMap<HostKey, HostSecurityRecord> hostMapV3) {
        this.hostMapV3 = hostMapV3;
    }

    public void setMetaMap(ConsistentMap<String, MigrationClusterState> metaMap) {
        this.metaMap = metaMap;
    }

    public void setPolicyMap(ConsistentMap<String, Policy> policyMap) {
        this.policyMap = policyMap;
    }

    public void setAssetMap(ConsistentMap<String, ProtectedAsset> assetMap) {
        this.assetMap = assetMap;
    }

    public void setPendingIntentMap(ConsistentMap<String, String> pendingIntentMap) {
        this.pendingIntentMap = pendingIntentMap;
    }

    public void setPendingIntentSlotCounter(AtomicCounter pendingIntentSlotCounter) {
        this.pendingIntentSlotCounter = pendingIntentSlotCounter;
    }

    public void setPendingIntentGenCounter(AtomicCounter pendingIntentGenCounter) {
        this.pendingIntentGenCounter = pendingIntentGenCounter;
    }

    @Override
    public boolean isPendingManualIntentStoreReady() {
        return pendingIntentMap != null && pendingIntentSlotCounter != null && pendingIntentGenCounter != null;
    }

    @Override
    public long nextPendingManualIntentGeneration() {
        AtomicCounter gen = this.pendingIntentGenCounter;
        if (gen == null) {
            return 0L;
        }
        return gen.incrementAndGet();
    }

    @Override
    public String getPendingManualIntent(String mac) {
        ConsistentMap<String, String> map = this.pendingIntentMap;
        if (map == null || mac == null || mac.trim().isEmpty()) {
            return null;
        }
        Versioned<String> ver = map.get(mac.trim().toUpperCase());
        return ver != null ? ver.value() : null;
    }

    @Override
    public Map<String, String> getAllPendingManualIntents() {
        ConsistentMap<String, String> map = this.pendingIntentMap;
        if (map == null) {
            return java.util.Collections.emptyMap();
        }
        Map<String, String> snapshot = new java.util.HashMap<>();
        map.asJavaMap().forEach((k, v) -> {
            if (k != null && v != null) {
                snapshot.put(k, v);
            }
        });
        return snapshot;
    }

    @Override
    public PendingIntentWriteResult putOrReplacePendingManualIntent(
            String mac, String newJson, Long expectedGeneration, String expectedCommandId, int maxCapacity) {
        ConsistentMap<String, String> map = this.pendingIntentMap;
        AtomicCounter slots = this.pendingIntentSlotCounter;
        if (map == null || slots == null) {
            return PendingIntentWriteResult.unavailable("Pending manual intent store or slot counter unavailable");
        }
        if (mac == null || mac.trim().isEmpty() || newJson == null || newJson.trim().isEmpty()) {
            return PendingIntentWriteResult.unavailable("Invalid MAC or empty pending manual intent JSON");
        }
        final String macUpper = mac.trim().toUpperCase();
        final int cap = maxCapacity > 0 ? maxCapacity : MAX_PENDING_MANUAL_INTENTS;
        final long incomingGen = extractIntentLong(newJson, "intentGeneration");

        try {
            for (int outer = 0; outer < 8; outer++) {
                // Step 1: Existing-MAC fast path (NEVER inserts without a reserved global slot!)
                Versioned<String> curVer = map.get(macUpper);
                if (curVer != null && curVer.value() != null) {
                    final boolean[] matched = {false};
                    final boolean[] conflict = {false};
                    final String[] prevValue = {null};
                    // computeIfPresent guarantees an entry concurrently removed between get() and compute()
                    // will NEVER be re-inserted without falling back to Step 2 slotCounter CAS reservation.
                    Versioned<String> updated = map.computeIfPresent(macUpper, (k, existing) -> {
                        if (existing == null) {
                            return null;
                        }
                        long actualGen = extractIntentLong(existing, "intentGeneration");
                        if (expectedGeneration != null && actualGen != expectedGeneration) {
                            conflict[0] = true;
                            return existing;
                        }
                        // A1.1.4.1 R-01: Monotonic generation guard for new-intent writes (expectedGeneration == null)
                        if (expectedGeneration == null && incomingGen > 0L && actualGen >= incomingGen) {
                            conflict[0] = true;
                            return existing;
                        }
                        if (expectedCommandId != null) {
                            String actualCmd = extractIntentString(existing, "commandId");
                            if (!expectedCommandId.equals(actualCmd)) {
                                conflict[0] = true;
                                return existing;
                            }
                        }
                        prevValue[0] = existing;
                        matched[0] = true;
                        return newJson;
                    });
                    if (updated == null) {
                        // Entry disappeared between get() and computeIfPresent(); fall through to Step 2!
                    } else if (conflict[0]) {
                        return PendingIntentWriteResult.conflict(updated.value(),
                                "Pending intent generation/commandId mismatch for mac=" + macUpper);
                    } else if (matched[0]) {
                        return PendingIntentWriteResult.updated(prevValue[0]);
                    }
                }

                // Step 2: New-MAC admission — Raft-linearized global AtomicCounter CAS reservation BEFORE putIfAbsent
                boolean reserved = false;
                boolean sawFull = false;
                for (int r = 0; r < 16; r++) {
                    long cur = slots.get();
                    if (cur < 0L) {
                        cur = 0L;
                    }
                    if (cur >= cap) {
                        sawFull = true;
                        break;
                    }
                    if (slots.compareAndSet(cur, cur + 1L)) {
                        reserved = true;
                        break;
                    }
                }
                if (!reserved) {
                    if (sawFull) {
                        // Re-check once whether macUpper appeared concurrently while we checked capacity
                        Versioned<String> raceCheck = map.get(macUpper);
                        if (raceCheck != null && raceCheck.value() != null) {
                            continue;
                        }
                        return PendingIntentWriteResult.capacityExhausted(
                                "Pending manual intent capacity exhausted (" + cap + ")");
                    }
                    return PendingIntentWriteResult.unavailable(
                            "Failed to reserve pending manual intent slot under contention for mac=" + macUpper);
                }

                // Step 3: Conditional insert under reserved slot
                try {
                    Versioned<String> prior = map.putIfAbsent(macUpper, newJson);
                    if (prior == null) {
                        return PendingIntentWriteResult.stored();
                    }
                    // Concurrent writer inserted macUpper first — release redundant slot and retry Step 1
                    releasePendingIntentSlot(slots);
                } catch (RuntimeException ex) {
                    // Ambiguous outcome: release slot ONLY if confirmed absent (conservative / fail-closed)
                    try {
                        Versioned<String> probe = map.get(macUpper);
                        if (probe == null || probe.value() == null) {
                            releasePendingIntentSlot(slots);
                        }
                    } catch (RuntimeException ignored) {
                        // Leave slot reserved conservatively so PendingIntentCount can never exceed cap
                    }
                    return PendingIntentWriteResult.unavailable(
                            "Pending manual intent persistence failed for mac=" + macUpper + ": " + ex.getMessage());
                }
            }
            return PendingIntentWriteResult.unavailable(
                    "Exceeded bounded retry attempts persisting pending manual intent for mac=" + macUpper);
        } catch (RuntimeException ex) {
            return PendingIntentWriteResult.unavailable(
                    "Pending manual intent store error for mac=" + macUpper + ": " + ex.getMessage());
        }
    }

    @Override
    public boolean removePendingManualIntentIfMatches(String mac, String expectedCommandId, long expectedGeneration) {
        ConsistentMap<String, String> map = this.pendingIntentMap;
        AtomicCounter slots = this.pendingIntentSlotCounter;
        if (map == null || mac == null || mac.trim().isEmpty() || expectedCommandId == null) {
            return false;
        }
        String macUpper = mac.trim().toUpperCase();
        final boolean[] removed = {false};
        try {
            map.computeIfPresent(macUpper, (k, existing) -> {
                if (existing == null) {
                    return null;
                }
                String actualCmd = extractIntentString(existing, "commandId");
                long actualGen = extractIntentLong(existing, "intentGeneration");
                if (expectedCommandId.equals(actualCmd) && actualGen == expectedGeneration) {
                    removed[0] = true;
                    return null;
                }
                return existing;
            });
            if (removed[0] && slots != null) {
                releasePendingIntentSlot(slots);
            }
            return removed[0];
        } catch (RuntimeException ex) {
            log.warn("[PendingIntent] Conditional removal failed for mac={} cmd={} gen={}: {}",
                    macUpper, expectedCommandId, expectedGeneration, ex.getMessage());
            return false;
        }
    }

    @Override
    public boolean restorePendingManualIntentIfMatches(
            String mac, String expectedCommandId, long expectedGeneration, String previousIntentJson) {
        ConsistentMap<String, String> map = this.pendingIntentMap;
        if (map == null || mac == null || mac.trim().isEmpty()
                || expectedCommandId == null || previousIntentJson == null || previousIntentJson.trim().isEmpty()) {
            return false;
        }
        String macUpper = mac.trim().toUpperCase();
        final boolean[] restored = {false};
        try {
            // In-place replacement via computeIfPresent: never inserts a missing entry and never touches slotCounter.
            map.computeIfPresent(macUpper, (k, existing) -> {
                if (existing == null) {
                    return null;
                }
                String actualCmd = extractIntentString(existing, "commandId");
                long actualGen = extractIntentLong(existing, "intentGeneration");
                if (expectedCommandId.equals(actualCmd) && actualGen == expectedGeneration) {
                    restored[0] = true;
                    return previousIntentJson;
                }
                return existing;
            });
            return restored[0];
        } catch (RuntimeException ex) {
            log.warn("[PendingIntent] Conditional restore failed for mac={} cmd={} gen={}: {}",
                    macUpper, expectedCommandId, expectedGeneration, ex.getMessage());
            return false;
        }
    }

    @Override
    public long getPendingManualIntentSlotCount() {
        AtomicCounter slots = this.pendingIntentSlotCounter;
        return slots != null ? slots.get() : 0L;
    }

    /**
     * Quiescent/operator-only slot counter recovery: reconciles both overcount (leaked slots) and
     * undercount (drift below map size) to the exact observed map size.
     * Caller MUST guarantee zero concurrent map or slot-counter mutations of any kind during execution
     * (no admissions, replacements, conditional removals, raw removals, reservations, or decrements).
     */
    @Override
    public boolean reconcilePendingManualIntentSlotCountQuiescent() {
        ConsistentMap<String, String> map = this.pendingIntentMap;
        AtomicCounter slots = this.pendingIntentSlotCounter;
        if (map == null || slots == null) {
            return false;
        }
        try {
            long actualSize = map.size();
            for (int i = 0; i < 16; i++) {
                long cur = slots.get();
                if (cur == actualSize) {
                    return true;
                }
                String direction = cur > actualSize ? "overcount" : "undercount";
                if (slots.compareAndSet(cur, actualSize)) {
                    log.info("[PendingIntent Recovery] Reconciled {} slot counter from {} to actual map size {}",
                            direction, cur, actualSize);
                    return true;
                }
            }
            return false;
        } catch (RuntimeException ex) {
            log.warn("[PendingIntent Recovery] Slot counter reconciliation failed: {}", ex.getMessage());
            return false;
        }
    }

    private static void releasePendingIntentSlot(AtomicCounter slots) {
        for (int i = 0; i < 16; i++) {
            long cur = slots.get();
            if (cur <= 0L) {
                return;
            }
            if (slots.compareAndSet(cur, cur - 1L)) {
                return;
            }
        }
    }

    private static String extractIntentString(String json, String field) {
        try {
            JsonNode node = INTENT_MAPPER.readTree(json);
            if (node != null && node.hasNonNull(field)) {
                return node.get(field).asText();
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    private static long extractIntentLong(String json, String field) {
        try {
            JsonNode node = INTENT_MAPPER.readTree(json);
            if (node != null && node.has(field) && node.get(field).canConvertToLong()) {
                return node.get(field).asLong();
            }
        } catch (Exception ignored) {
        }
        return -1L;
    }

    public DeterministicWriteBarrier getWriteBarrier() {
        return writeBarrier;
    }

    private ConsistentMap<HostKey, HostSecurityRecord> getActiveHostMap() {
        return HOST_MAP_V3_NAME.equals(activeGeneration) ? hostMapV3 : hostMapV2;
    }

    // --- SecurityStoreService Implementation ---

    @Override
    public String getActiveGeneration() {
        return activeGeneration;
    }

    @Override
    public boolean isWriteBarrierActive() {
        return writeBarrier.getState() != BarrierState.OPEN;
    }

    @Override
    public MigrationClusterState getMigrationState() {
        if (metaMap == null) {
            return null;
        }
        Versioned<MigrationClusterState> ver = metaMap.get("CLUSTER_MIGRATION_STATE");
        return ver != null ? ver.value() : null;
    }

    @Override
    public HostSecurityRecord getHostFromGeneration(String generation, HostKey key) {
        if (key == null) return null;
        ConsistentMap<HostKey, HostSecurityRecord> targetMap =
                (HOST_MAP_V3_NAME.equals(generation) || "v3".equalsIgnoreCase(generation)) ? hostMapV3 : hostMapV2;
        if (targetMap == null) return null;
        Versioned<HostSecurityRecord> ver = targetMap.get(key);
        return ver != null ? ver.value() : null;
    }

    @Override
    public boolean activateWriteBarrier(long drainTimeoutMs) {
        log.info("Activating write barrier with drainTimeout {} ms...", drainTimeoutMs);
        return writeBarrier.initiateDrain(drainTimeoutMs);
    }

    @Override
    public boolean resetWriteBarrier(long maxWaitMs) {
        log.info("Resetting write barrier to OPEN with maxWait {} ms...", maxWaitMs);
        return writeBarrier.safeResetToOpen(maxWaitMs);
    }

    @Override
    public boolean cutoverToGeneration(String generationName) {
        if (generationName == null) return false;
        log.info("Cutting over active storage generation from {} to {}", activeGeneration, generationName);
        if (HOST_MAP_V3_NAME.equals(generationName) || "v3".equalsIgnoreCase(generationName)) {
            this.activeGeneration = HOST_MAP_V3_NAME;
            return true;
        } else if (HOST_MAP_NAME.equals(generationName) || "v2".equalsIgnoreCase(generationName)) {
            this.activeGeneration = HOST_MAP_NAME;
            return true;
        }
        return false;
    }

    @Override
    public HostSecurityRecord getHost(HostKey key) {
        ConsistentMap<HostKey, HostSecurityRecord> map = getActiveHostMap();
        if (map == null || key == null) return null;
        Versioned<HostSecurityRecord> versioned = map.get(key);
        return versioned != null ? versioned.value() : null;
    }

    @Override
    public HostSecurityRecord getHostByMac(String mac) {
        if (mac == null || mac.trim().isEmpty()) return null;
        return getHost(HostKey.of(mac));
    }

    @Override
    public void putHost(HostKey key, HostSecurityRecord record) {
        if (!writeBarrier.enterWrite()) {
            log.warn("putHost rejected: write barrier active ({})", writeBarrier.getState());
            return;
        }
        try {
            ConsistentMap<HostKey, HostSecurityRecord> map = getActiveHostMap();
            if (map != null && key != null && record != null) {
                map.put(key, record);
            }
        } finally {
            writeBarrier.exitWrite();
        }
    }

    @Override
    public HostSecurityRecord registerOrUpdateLocation(HostLocationContext context) {
        if (!writeBarrier.enterWrite()) {
            log.warn("registerOrUpdateLocation rejected: write barrier active ({})", writeBarrier.getState());
            return null;
        }
        try {
            ConsistentMap<HostKey, HostSecurityRecord> map = getActiveHostMap();
            if (map == null || context == null || context.getHostKey() == null) return null;
            Versioned<HostSecurityRecord> updated = map.compute(context.getHostKey(), (k, existing) -> {
                HostSecurityRecord base = existing == null
                        ? new HostSecurityRecord(context)
                        : existing.withUpdatedLocation(context);
                if (isProtectedIdentity(base.getMac(), base.getIp(), k.getVlanId())) {
                    boolean needsInfraNormalization = existing == null
                            || Float.compare(base.getTrustScore(), 100.0f) != 0
                            || base.getCurrentState() != SecurityState.TRUSTED
                            || !PolicyCatalog.INFRA_TRUSTED_ID.equals(base.getAssignedPolicyId());
                    if (needsInfraNormalization) {
                        return base.withManualTrustAndPolicy(
                                100.0f, 100.0f, 0.0f,
                                PolicyCatalog.INFRA_TRUSTED_ID,
                                SecurityState.TRUSTED,
                                "Gateway",
                                "Infrastructure"
                        );
                    }
                }
                return base;
            });
            return updated != null ? updated.value() : null;
        } finally {
            writeBarrier.exitWrite();
        }
    }

    @Override
    public boolean putHostIfVersionMatches(HostKey key, HostSecurityRecord newRecord, long expectedVersion) {
        if (!writeBarrier.enterWrite()) {
            log.warn("putHostIfVersionMatches rejected: write barrier active ({})", writeBarrier.getState());
            return false;
        }
        try {
            ConsistentMap<HostKey, HostSecurityRecord> map = getActiveHostMap();
            if (map == null || key == null || newRecord == null) return false;
            Versioned<HostSecurityRecord> current = map.get(key);
            if (current == null) {
                return expectedVersion == 0 && map.putIfAbsent(key, newRecord) == null;
            }
            if (current.value() != null && current.value().getVersion() == expectedVersion) {
                return map.replace(key, current.version(), newRecord);
            }
            return false;
        } finally {
            writeBarrier.exitWrite();
        }
    }

    @Override
    public HostSecurityRecord removeHost(HostKey key) {
        if (!writeBarrier.enterWrite()) {
            log.warn("removeHost rejected: write barrier active ({})", writeBarrier.getState());
            return null;
        }
        try {
            ConsistentMap<HostKey, HostSecurityRecord> map = getActiveHostMap();
            if (map == null || key == null) return null;
            Versioned<HostSecurityRecord> removed = map.remove(key);
            return removed != null ? removed.value() : null;
        } finally {
            writeBarrier.exitWrite();
        }
    }

    @Override
    public List<HostSecurityRecord> getAllHosts() {
        ConsistentMap<HostKey, HostSecurityRecord> map = getActiveHostMap();
        if (map == null) return new ArrayList<>();
        List<HostSecurityRecord> list = new ArrayList<>();
        map.asJavaMap().values().forEach(list::add);
        return list;
    }

    private void runFallbackPerKeyScan(
            ConsistentMap<HostKey, HostSecurityRecord> map,
            List<HostSecurityRecord> decoded,
            Map<HostKey, HostSecurityRecord> keyedDecoded,
            List<String> failures,
            java.util.Set<String> seenKeys,
            boolean[] unavailableOut) {
        try {
            java.util.Set<HostKey> keys = map.keySet();
            if (keys != null) {
                int idx = 0;
                for (HostKey k : keys) {
                    String keyDiag = k != null ? (k.getMacAddress() + "/" + k.getVlanId()) : "null";
                    if (seenKeys.contains(keyDiag)) {
                        idx++;
                        continue;
                    }
                    try {
                        Versioned<HostSecurityRecord> v = map.get(k);
                        if (v == null || v.value() == null) {
                            failures.add("NULL_VALUE[idx=" + idx + ",key=" + keyDiag + "]");
                        } else {
                            HostSecurityRecord val = v.value();
                            HostKey effKey = k != null ? k : HostKey.of(val.getMac(), "NONE");
                            decoded.add(val);
                            keyedDecoded.put(effKey, val);
                            seenKeys.add(effKey.getMacAddress() + "/" + effKey.getVlanId());
                        }
                    } catch (RuntimeException ex) {
                        String msg = "KEY_DECODE_ERROR[idx=" + idx + ",key=" + keyDiag + "]:" + ex.getClass().getSimpleName() + ":" + ex.getMessage();
                        log.warn("[R09-01] Isolated host hydration decode failure on fallback scan (record preserved): {}", msg);
                        failures.add(msg);
                    }
                    idx++;
                }
            }
        } catch (RuntimeException ex) {
            String msg = "HOST_MAP_FALLBACK_SCAN_ERROR:" + ex.getClass().getSimpleName() + ":" + ex.getMessage();
            log.warn("[R09-01] Host map fallback scan failed (staying partial/degraded, records untouched): {}", msg);
            failures.add(msg);
            unavailableOut[0] = true;
        }
    }

    @Override
    public HostHydrationSnapshot getAllHostsForHydration() {
        ConsistentMap<HostKey, HostSecurityRecord> map = getActiveHostMap();
        if (map == null) {
            return new HostHydrationSnapshot(
                    java.util.Collections.emptyList(),
                    java.util.Collections.singletonList("HOST_MAP_UNAVAILABLE"),
                    true);
        }
        List<HostSecurityRecord> decoded = new ArrayList<>();
        Map<HostKey, HostSecurityRecord> keyedDecoded = new java.util.TreeMap<>();
        List<String> failures = new ArrayList<>();
        java.util.Set<String> seenKeys = new java.util.HashSet<>();
        boolean[] unavailable = new boolean[]{false};
        final int maxConsecutiveIterErrors = 3;
        boolean needFallback = false;
        try {
            java.util.Set<Map.Entry<HostKey, Versioned<HostSecurityRecord>>> entries = map.entrySet();
            if (entries != null) {
                java.util.Iterator<Map.Entry<HostKey, Versioned<HostSecurityRecord>>> it = entries.iterator();
                int idx = 0;
                int consecutiveIterErrors = 0;
                while (true) {
                    boolean hasNext;
                    try {
                        hasNext = it.hasNext();
                    } catch (UnsupportedOperationException uoe) {
                        needFallback = true;
                        break;
                    } catch (RuntimeException ex) {
                        String msg = "ENTRY_ITER_ERROR[idx=" + idx + "]:" + ex.getClass().getSimpleName() + ":" + ex.getMessage();
                        log.warn("[R09-01] Host hydration iterator failure: {}", msg);
                        failures.add(msg);
                        needFallback = true;
                        break;
                    }
                    if (!hasNext) {
                        break;
                    }
                    try {
                        Map.Entry<HostKey, Versioned<HostSecurityRecord>> entry = it.next();
                        consecutiveIterErrors = 0;
                        if (entry == null) {
                            failures.add("NULL_ENTRY[idx=" + idx + "]");
                        } else if (entry.getValue() == null || entry.getValue().value() == null) {
                            HostKey k = entry.getKey();
                            String keyDiag = k != null ? (k.getMacAddress() + "/" + k.getVlanId()) : "null";
                            failures.add("NULL_VALUE[idx=" + idx + ",key=" + keyDiag + "]");
                        } else {
                            HostSecurityRecord val = entry.getValue().value();
                            HostKey k = entry.getKey();
                            HostKey effKey = k != null ? k : HostKey.of(val.getMac(), "NONE");
                            String keyDiag = effKey.getMacAddress() + "/" + effKey.getVlanId();
                            decoded.add(val);
                            keyedDecoded.put(effKey, val);
                            seenKeys.add(keyDiag);
                        }
                    } catch (UnsupportedOperationException uoe) {
                        needFallback = true;
                        break;
                    } catch (RuntimeException ex) {
                        consecutiveIterErrors++;
                        String msg = "ENTRY_DECODE_ERROR[idx=" + idx + "]:" + ex.getClass().getSimpleName() + ":" + ex.getMessage();
                        log.warn("[R09-01] Isolated host hydration decode failure (record preserved, not deleted): {}", msg);
                        failures.add(msg);
                        if (consecutiveIterErrors >= maxConsecutiveIterErrors) {
                            String abortMsg = "ITER_BAILOUT_NON_ADVANCING[consecutive=" + consecutiveIterErrors + ",idx=" + idx + "]";
                            log.error("[R10-H1] Aborting host hydration iterator after {} consecutive errors to prevent infinite loop/OOM", consecutiveIterErrors);
                            failures.add(abortMsg);
                            unavailable[0] = true;
                            break;
                        }
                    }
                    idx++;
                }
            }
        } catch (UnsupportedOperationException uoe) {
            needFallback = true;
        } catch (RuntimeException ex) {
            String msg = "HOST_MAP_SCAN_ERROR:" + ex.getClass().getSimpleName() + ":" + ex.getMessage();
            log.warn("[R09-01 / R10-H1] Host map entrySet() failed; attempting per-key fault-isolated rescue (records untouched): {}", msg);
            failures.add(msg);
            needFallback = true;
        }
        if (needFallback) {
            runFallbackPerKeyScan(map, decoded, keyedDecoded, failures, seenKeys, unavailable);
        }
        return new HostHydrationSnapshot(decoded, keyedDecoded, failures, unavailable[0]);
    }

    @Override
    public DurableExportSnapshot exportDurableState() {
        HostHydrationSnapshot h = getAllHostsForHydration();
        Map<String, String> intents = java.util.Collections.emptyMap();
        List<String> failures = new ArrayList<>(h.getDecodeFailures());
        boolean unavailable = h.isStoreUnavailable();
        // R10-H5: Never report an export complete when pending manual-intent store is uninitialized.
        if (!isPendingManualIntentStoreReady()) {
            failures.add("PENDING_INTENT_STORE_NOT_READY");
            unavailable = true;
        } else {
            try {
                Map<String, String> read = getAllPendingManualIntents();
                intents = read != null ? read : java.util.Collections.emptyMap();
            } catch (RuntimeException ex) {
                intents = java.util.Collections.emptyMap();
                failures.add("INTENT_MAP_READ_ERROR:" + ex.getClass().getSimpleName() + ":" + ex.getMessage());
                unavailable = true;
            }
        }
        String exportedAt = java.time.Instant.now().toString();
        if (h.hasKeyedHosts()) {
            String checksum = org.sdnsentinel.security.util.DurableStateExportUtil.computeKeyedChecksum(
                    intents, h.getKeyedHosts(), failures);
            return new DurableExportSnapshot(
                    intents, h.getKeyedHosts(), h.getHosts(), failures, unavailable, checksum, exportedAt);
        }
        String checksum = org.sdnsentinel.security.util.DurableStateExportUtil.computeChecksum(intents, h.getHosts(), failures);
        return new DurableExportSnapshot(
                intents, h.getHosts(), failures, unavailable, checksum, exportedAt);
    }

    @Override
    public HostSecurityRecord updateTrust(HostKey key, float trustScore, float behaviourScore, float riskScore) {
        if (!writeBarrier.enterWrite()) {
            log.warn("updateTrust rejected: write barrier active ({})", writeBarrier.getState());
            return null;
        }
        try {
            ConsistentMap<HostKey, HostSecurityRecord> map = getActiveHostMap();
            if (map == null || key == null) return null;
            Versioned<HostSecurityRecord> updated = map.computeIfPresent(key, (k, current) -> {
                if (current == null) return null;
                if (isProtectedIdentity(current.getMac(), current.getIp(), k.getVlanId())) {
                    return current.withManualTrustAndPolicy(
                            100.0f, 100.0f, 0.0f,
                            PolicyCatalog.INFRA_TRUSTED_ID,
                            SecurityState.TRUSTED,
                            "Gateway",
                            "Infrastructure"
                    );
                }
                return current.withUpdatedScores(trustScore, behaviourScore, riskScore);
            });
            return updated != null ? updated.value() : null;
        } finally {
            writeBarrier.exitWrite();
        }
    }

    public static boolean isValidStateTransition(SecurityState current, SecurityState next) {
        return StateTransitionValidator.isValidTransition(current, next);
    }

    @Override
    public HostSecurityRecord updateState(HostKey key, SecurityState newState) {
        if (!writeBarrier.enterWrite()) {
            log.warn("updateState rejected: write barrier active ({})", writeBarrier.getState());
            return null;
        }
        try {
            ConsistentMap<HostKey, HostSecurityRecord> map = getActiveHostMap();
            if (map == null || key == null || newState == null) return null;
            Versioned<HostSecurityRecord> updated = map.computeIfPresent(key, (k, current) -> {
                if (current != null) {
                    if (!isValidStateTransition(current.getCurrentState(), newState)) {
                        log.warn("Rejected illegal SecurityState transition from {} to {} for host {}",
                                 current.getCurrentState(), newState, key);
                        return current;
                    }
                    if (current.getCurrentState() == newState) {
                        return current;
                    }
                    return current.withStateTransition(newState, null);
                }
                return null;
            });
            return updated != null ? updated.value() : null;
        } finally {
            writeBarrier.exitWrite();
        }
    }

    @Override
    public boolean applyPolicy(PolicyDecision decision) {
        if (!writeBarrier.enterWrite()) {
            log.warn("applyPolicy rejected: write barrier active ({})", writeBarrier.getState());
            return false;
        }
        try {
            ConsistentMap<HostKey, HostSecurityRecord> map = getActiveHostMap();
            if (map == null || decision == null || decision.getMacAddress() == null) {
                return false;
            }
            String requestedVlan = (decision.getVlanId() != null && !decision.getVlanId().trim().isEmpty())
                    ? decision.getVlanId()
                    : "None";
            HostKey key = HostKey.of(decision.getMacAddress(), requestedVlan);
            Versioned<HostSecurityRecord> currentVer = map.get(key);
            if ((currentVer == null || currentVer.value() == null) && "None".equalsIgnoreCase(requestedVlan)) {
                HostKey vlanFallback = HostKey.of(decision.getMacAddress(), "VLAN-1");
                Versioned<HostSecurityRecord> fallbackVer = map.get(vlanFallback);
                if (fallbackVer != null && fallbackVer.value() != null) {
                    key = vlanFallback;
                    currentVer = fallbackVer;
                }
            }
            if (currentVer == null || currentVer.value() == null) {
                return false;
            }
            HostSecurityRecord current = currentVer.value();
            Float requestedTrust = decision.getTargetTrustScore();
            boolean protectedHost = isProtectedIdentity(current.getMac(), current.getIp(), key.getVlanId());
            if (protectedHost && !PolicyCatalog.INFRA_TRUSTED_ID.equals(decision.getPolicyId())) {
                log.warn("applyPolicy: Blocked non-infrastructure policy {} ({}) for protected asset {}",
                        decision.getPolicyId(), decision.getTargetState(), key);
                return false;
            }
            boolean trustDiffers = requestedTrust != null && Float.compare(requestedTrust, current.getTrustScore()) != 0;
            boolean protectedNeedsHeal = protectedHost && (Float.compare(current.getTrustScore(), 100.0f) != 0
                    || current.getCurrentState() != SecurityState.TRUSTED
                    || !PolicyCatalog.INFRA_TRUSTED_ID.equals(current.getAssignedPolicyId()));
            boolean policyMatches = Objects.equals(decision.getPolicyId(), current.getAssignedPolicyId());
            boolean stateMatches = current.getCurrentState() == SecurityState.OFFLINE
                    || decision.getTargetState() == current.getCurrentState();
            boolean releaseNeedsClear = isReleaseDecision(decision) && current.hasDurableManualOverride();
            boolean rateDiffers = decision.getCustomRateKbps() != null
                    && !Objects.equals(decision.getCustomRateKbps(), HostSecurityRecord.extractCustomRateKbps(current.getCurrentPolicy()));
            boolean overrideDiffers = isManualLockDecision(decision) && !current.hasDurableManualOverride();
            if (policyMatches && stateMatches && !trustDiffers && !protectedNeedsHeal && !rateDiffers && !overrideDiffers && !releaseNeedsClear) {
                log.debug("applyPolicy: Host {} already assigned to policy {} and state {}. Suppressing write/version increment.",
                          key, decision.getPolicyId(), decision.getTargetState());
                return false;
            }
            final HostKey targetKey = key;
            final boolean[] mutated = new boolean[] { false };
            final HostSecurityRecord[] beforeInLambda = new HostSecurityRecord[1];
            Versioned<HostSecurityRecord> updated = map.computeIfPresent(targetKey, (k, rec) -> {
                mutated[0] = false;
                beforeInLambda[0] = rec;
                if (rec == null) return null;
                boolean isRecProtected = isProtectedIdentity(rec.getMac(), rec.getIp(), k.getVlanId());
                if (isRecProtected) {
                    if (!PolicyCatalog.INFRA_TRUSTED_ID.equals(decision.getPolicyId())) {
                        return rec;
                    }
                    HostSecurityRecord healed = rec.withManualTrustAndPolicy(
                            100.0f, 100.0f, 0.0f,
                            PolicyCatalog.INFRA_TRUSTED_ID,
                            SecurityState.TRUSTED,
                            "Gateway",
                            "Infrastructure"
                    );
                    mutated[0] = healed.getVersion() > rec.getVersion();
                    return healed;
                }
                boolean isReleaseReason = isReleaseDecision(decision);
                boolean isExplicitReleaseDecision = isReleaseReason
                        || decision.isOverrideCurrent();
                boolean hostIsOffline = rec.getCurrentState() == SecurityState.OFFLINE;
                // R19: Suppress autonomous policy updates on OFFLINE hosts, but NEVER silently drop
                // an authorized manual trust-sync command (ALLOW=80, 5M=75, 1M=65, 512K=55), which carries
                // requestedTrust != null. Keep currentState=OFFLINE until ONOS presence reactivates the host.
                boolean isAuthorizedManualTrustSync = requestedTrust != null;
                if (hostIsOffline && !isManualLockDecision(decision) && !isReleaseReason && !isAuthorizedManualTrustSync) {
                    log.debug("applyPolicy: Suppressing autonomous policy {} ({}) for OFFLINE host {}; only ONOS presence may reactivate OFFLINE hosts",
                             decision.getPolicyId(), decision.getTargetState(), targetKey);
                    return rec;
                }
                boolean hostHasDurableManualLock = rec.hasDurableManualOverride();
                if (hostHasDurableManualLock && !isExplicitReleaseDecision) {
                    log.warn("applyPolicy: Blocked non-override policy {} ({}) for host {} under durable manual lock {}",
                             decision.getPolicyId(), decision.getTargetState(), targetKey, rec.getAssignedPolicyId());
                    return rec;
                }
                boolean samePolicy = Objects.equals(decision.getPolicyId(), rec.getAssignedPolicyId());
                boolean sameState = hostIsOffline || decision.getTargetState() == rec.getCurrentState();
                boolean sameTrust = requestedTrust == null || Float.compare(requestedTrust, rec.getTrustScore()) == 0;
                boolean sameRate = decision.getCustomRateKbps() == null
                        || Objects.equals(decision.getCustomRateKbps(), HostSecurityRecord.extractCustomRateKbps(rec.getCurrentPolicy()));
                boolean sameOverrideFlag = !isManualLockDecision(decision) || rec.hasDurableManualOverride();
                boolean clearOverrideNeeded = isReleaseReason && rec.hasDurableManualOverride();
                if (samePolicy && sameState && sameTrust && sameRate && sameOverrideFlag && !clearOverrideNeeded) {
                    return rec;
                }
                SecurityState effectiveTargetState = hostIsOffline
                        ? SecurityState.OFFLINE
                        : (decision.getTargetState() != null ? decision.getTargetState() : rec.getCurrentState());
                if (effectiveTargetState != rec.getCurrentState()) {
                    if (!isValidStateTransition(rec.getCurrentState(), effectiveTargetState)
                            && !decision.isOverrideCurrent()
                            && requestedTrust == null) {
                        log.warn("applyPolicy: Rejected state transition from {} to {} for host {}",
                                 rec.getCurrentState(), effectiveTargetState, targetKey);
                        return rec;
                    }
                }
                HostSecurityRecord next = rec;
                Policy effectivePolicy = buildPersistedPolicy(decision, rec, isReleaseReason);
                if (requestedTrust != null) {
                    next = rec.withManualTrustAndPolicy(
                            requestedTrust,
                            rec.getBehaviourScore(),
                            rec.getRiskScore(),
                            decision.getPolicyId() != null ? decision.getPolicyId() : rec.getAssignedPolicyId(),
                            effectiveTargetState,
                            null,
                            null
                    );
                    if (effectivePolicy != null) {
                        next = next.withPolicy(effectivePolicy, Math.max(1, rec.getPolicyVersion() + 1));
                    }
                } else if (effectivePolicy != null) {
                    int nextPolVer = Math.max(1, rec.getPolicyVersion() + 1);
                    next = rec.withPolicyApplied(
                            decision.getPolicyId() != null ? decision.getPolicyId() : rec.getAssignedPolicyId(),
                            effectivePolicy,
                            nextPolVer,
                            effectiveTargetState,
                            null
                    );
                } else {
                    if (!samePolicy && decision.getPolicyId() != null) {
                        next = next.withAssignedPolicy(decision.getPolicyId());
                    }
                    if (effectiveTargetState != null && effectiveTargetState != next.getCurrentState()) {
                        next = next.withStateTransition(effectiveTargetState, null);
                    }
                }
                mutated[0] = next != rec && next.getVersion() > rec.getVersion();
                return next;
            });
            return updated != null && mutated[0] && beforeInLambda[0] != null
                    && updated.value() != null
                    && updated.value().getVersion() > beforeInLambda[0].getVersion();
        } finally {
            writeBarrier.exitWrite();
        }
    }

    private static boolean isReleaseDecision(PolicyDecision decision) {
        if (decision == null) {
            return false;
        }
        String pid = decision.getPolicyId();
        boolean releasePrefix = pid != null && (pid.startsWith("POLICY_ADVISORY_")
                || pid.startsWith("POLICY_MANUAL_RELEASE")
                || "POLICY_RELEASE".equals(pid));
        boolean releaseReason = decision.getReason() != null
                && (decision.getReason().startsWith("Explicit override release")
                        || decision.getReason().startsWith("Manual release"));
        return releasePrefix || releaseReason;
    }

    private static boolean isManualLockDecision(PolicyDecision decision) {
        if (decision == null || isReleaseDecision(decision)) {
            return false;
        }
        String pid = decision.getPolicyId();
        if (PolicyCatalog.INFRA_TRUSTED_ID.equals(pid)) {
            return false;
        }
        return decision.isOverrideCurrent()
                || (pid != null && pid.startsWith("POLICY_MANUAL_"));
    }

    private static Policy buildPersistedPolicy(PolicyDecision decision, HostSecurityRecord existing, boolean isRelease) {
        if (decision == null) {
            return null;
        }
        boolean manualLock = !isRelease && isManualLockDecision(decision);
        if (!manualLock && decision.getActionProfile() == null && decision.getCustomRateKbps() == null && !isRelease) {
            return null;
        }
        String policyId = decision.getPolicyId() != null
                ? decision.getPolicyId()
                : (existing != null ? existing.getAssignedPolicyId() : PolicyCatalog.DEFAULT_MONITORED_ID);
        SecurityState targetState = decision.getTargetState() != null
                ? decision.getTargetState()
                : (existing != null ? existing.getCurrentState() : SecurityState.MONITORED);
        int nextVer = existing != null ? Math.max(1, existing.getPolicyVersion() + 1) : 1;
        StringBuilder desc = new StringBuilder();
        desc.append("manualOverride=").append(manualLock);
        if (decision.getCustomRateKbps() != null) {
            desc.append(";rateKbps=").append(decision.getCustomRateKbps());
        }
        if (decision.getReason() != null) {
            desc.append(";").append(decision.getReason());
        }
        return new Policy(
                policyId,
                nextVer,
                targetState,
                decision.getActionProfile(),
                decision.getMeterProfile(),
                0.0f,
                100.0f,
                decision.getTimestamp() > 0 ? decision.getTimestamp() : System.currentTimeMillis(),
                desc.toString()
        );
    }

    @Override
    public int getHostCount() {
        ConsistentMap<HostKey, HostSecurityRecord> map = getActiveHostMap();
        return map != null ? map.size() : 0;
    }

    @Override
    public int getPolicyCount() {
        return policyMap != null ? policyMap.size() : 0;
    }

    @Override
    public Policy getPolicy(String policyId, int version) {
        if (policyMap == null || policyId == null) return null;
        String key = policyId + "-" + version;
        Versioned<Policy> versioned = policyMap.get(key);
        return versioned != null ? versioned.value() : null;
    }

    @Override
    public void putPolicy(Policy policy) {
        if (policyMap != null && policy != null && policy.getPolicyId() != null) {
            String key = policy.getPolicyId() + "-" + policy.getVersion();
            policyMap.put(key, policy);
        }
    }

    @Override
    public List<Policy> getAllPolicies() {
        if (policyMap == null) return new ArrayList<>();
        List<Policy> list = new ArrayList<>();
        policyMap.asJavaMap().values().forEach(list::add);
        return list;
    }

    @Override
    public ProtectedAsset getProtectedAsset(String assetId) {
        if (assetMap == null || assetId == null) return null;
        Versioned<ProtectedAsset> versioned = assetMap.get(assetId);
        return versioned != null ? versioned.value() : null;
    }

    @Override
    public void putProtectedAsset(ProtectedAsset asset) {
        if (assetMap != null && asset != null && asset.getAssetId() != null) {
            assetMap.put(asset.getAssetId(), asset);
        }
    }

    @Override
    public ProtectedAsset removeProtectedAsset(String assetId) {
        if (assetMap == null || assetId == null) return null;
        Versioned<ProtectedAsset> removed = assetMap.remove(assetId);
        return removed != null ? removed.value() : null;
    }

    @Override
    public List<ProtectedAsset> getAllProtectedAssets() {
        if (assetMap == null) return new ArrayList<>();
        List<ProtectedAsset> list = new ArrayList<>();
        assetMap.asJavaMap().values().forEach(list::add);
        return list;
    }

    @Override
    public void clearAndPutProtectedAssets(Map<String, ProtectedAsset> newAssets) {
        if (assetMap != null && newAssets != null) {
            assetMap.clear();
            newAssets.forEach(assetMap::put);
        }
    }

    // --- HealthService Implementation ---

    @Override
    public boolean isStorageHealthy() {
        return (hostMapV2 != null || hostMapV3 != null) && policyMap != null && assetMap != null;
    }

    @Override
    public boolean isMapsReady() {
        return isStorageHealthy() && storageService != null;
    }

    @Override
    public boolean isSerializerReady() {
        return SecurityKryoNamespace.INSTANCE != null;
    }

    @Override
    public boolean isClusterReady() {
        return clusterService != null && clusterService.getLocalNode() != null;
    }

    @Override
    public String getStorageBackend() {
        return "Atomix ConsistentMap (Distributed Generational)";
    }

    @Override
    public int getClusterNodeCount() {
        return clusterService != null && clusterService.getNodes() != null ? clusterService.getNodes().size() : 1;
    }

    @Override
    public String getCurrentNodeId() {
        if (clusterService != null && clusterService.getLocalNode() != null) {
            NodeId nodeId = clusterService.getLocalNode().id();
            return nodeId != null ? nodeId.toString() : "local";
        }
        return "local";
    }

    @Override
    public String getLeaderStatus() {
        if (clusterService != null && clusterService.getLocalNode() != null) {
            ControllerNode local = clusterService.getLocalNode();
            ControllerNode.State state = clusterService.getState(local.id());
            return state != null ? state.toString() : "ACTIVE";
        }
        return "STANDALONE";
    }

    @Override
    public String getSerializerVersion() {
        return SERIALIZER_VERSION;
    }

    @Override
    public String getStoreVersion() {
        return "v3.0-Phase1";
    }

    @Override
    public String getHealthReport() {
        StringBuilder sb = new StringBuilder();
        sb.append("=== SDN Sentinel Security Store Health Report ===\n");
        sb.append("Storage Healthy:   ").append(isStorageHealthy()).append("\n");
        sb.append("Maps Ready:        ").append(isMapsReady()).append("\n");
        sb.append("Active Generation: ").append(activeGeneration).append("\n");
        sb.append("Write Barrier:     ").append(writeBarrier.getState()).append(" (Phase: ").append(writeBarrier.getPhase()).append(")\n");
        sb.append("Serializer:        ").append(getSerializerVersion()).append(" (Ready: ").append(isSerializerReady()).append(")\n");
        sb.append("Backend:           ").append(getStorageBackend()).append("\n");
        sb.append("Cluster Status:    Node ").append(getCurrentNodeId()).append(" [").append(getLeaderStatus()).append("] (").append(getClusterNodeCount()).append(" nodes total)\n");
        sb.append("Active Records:    Hosts=").append(getHostCount()).append(", Policies=").append(getPolicyCount()).append(", ProtectedAssets=").append(assetMap != null ? assetMap.size() : 0).append("\n");
        sb.append("=================================================");
        return sb.toString();
    }

    @Override
    public String runAcceptanceTests() {
        StringBuilder sb = new StringBuilder();
        sb.append("=== Executing Checkpoint 2A Acceptance Test Suite (Tests A, B, C, F, G) ===\n");
        boolean allPassed = true;

        // Test A: Put -> Get -> Equal
        try {
            HostKey keyA = HostKey.of("AA:AA:AA:AA:AA:01", "VLAN-1");
            HostSecurityRecord recA = new HostSecurityRecord(keyA.getMacAddress(), "10.0.0.1", System.currentTimeMillis());
            putHost(keyA, recA);
            HostSecurityRecord retrievedA = getHost(keyA);
            if (retrievedA != null && retrievedA.equals(recA) && retrievedA.getVersion() == 1L) {
                sb.append("[PASS] Test A (Put -> Get -> Equal): Exact record & version=1 preserved.\n");
            } else {
                sb.append("[FAIL] Test A: Retrieved record mismatch.\n");
                allPassed = false;
            }
        } catch (Exception e) {
            sb.append("[FAIL] Test A exception: ").append(e.getMessage()).append("\n");
            allPassed = false;
        }

        // Test B: Update -> Read -> Version increased
        try {
            HostKey keyA = HostKey.of("AA:AA:AA:AA:AA:01", "VLAN-1");
            HostSecurityRecord updatedB = updateTrust(keyA, 85.0f, 90.0f, 10.0f);
            HostSecurityRecord retrievedB = getHost(keyA);
            if (retrievedB != null && retrievedB.getTrustScore() == 85.0f && retrievedB.getVersion() == 2L && retrievedB.getUpdatedAt() >= retrievedB.getCreatedAt()) {
                sb.append("[PASS] Test B (Update -> Read -> Version increased): Version incremented to 2 with updated scores.\n");
            } else {
                sb.append("[FAIL] Test B: Version or score mismatch.\n");
                allPassed = false;
            }
        } catch (Exception e) {
            sb.append("[FAIL] Test B exception: ").append(e.getMessage()).append("\n");
            allPassed = false;
        }

        // Test C: Delete -> Null
        try {
            HostKey keyA = HostKey.of("AA:AA:AA:AA:AA:01", "VLAN-1");
            removeHost(keyA);
            HostSecurityRecord retrievedC = getHost(keyA);
            if (retrievedC == null) {
                sb.append("[PASS] Test C (Delete -> Null): Record cleanly removed.\n");
            } else {
                sb.append("[FAIL] Test C: Record still present after delete.\n");
                allPassed = false;
            }
        } catch (Exception e) {
            sb.append("[FAIL] Test C exception: ").append(e.getMessage()).append("\n");
            allPassed = false;
        }

        // Test F: Concurrent Update
        try {
            HostKey keyF = HostKey.of("AA:AA:AA:AA:AA:02", "VLAN-1");
            HostSecurityRecord recF = new HostSecurityRecord(keyF.getMacAddress(), "10.0.0.2", System.currentTimeMillis());
            putHost(keyF, recF);
            java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(2);
            java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(2);
            pool.submit(() -> {
                for (int i = 0; i < 5; i++) {
                    updateTrust(keyF, 80.0f, 80.0f, 20.0f);
                }
                latch.countDown();
            });
            pool.submit(() -> {
                for (int i = 0; i < 5; i++) {
                    updateState(keyF, SecurityState.MONITORED);
                }
                latch.countDown();
            });
            latch.await(5, java.util.concurrent.TimeUnit.SECONDS);
            pool.shutdown();
            pool.awaitTermination(2, java.util.concurrent.TimeUnit.SECONDS);
            HostSecurityRecord retrievedF = getHost(keyF);
            if (retrievedF != null && retrievedF.getVersion() == 7L) {
                sb.append("[PASS] Test F (Concurrent update): 10 concurrent updates across 2 threads (with 4 idempotent state skips) incremented version exactly to 7 with zero lost updates.\n");
            } else {
                sb.append("[FAIL] Test F: Version expected 7, got ").append(retrievedF != null ? retrievedF.getVersion() : "null").append("\n");
                allPassed = false;
            }
            removeHost(keyF);
        } catch (Exception e) {
            sb.append("[FAIL] Test F exception: ").append(e.getMessage()).append("\n");
            allPassed = false;
        }

        // Test G: Duplicate Key / Idempotent Put
        try {
            HostKey keyG = HostKey.of("AA:AA:AA:AA:AA:03", "VLAN-1");
            HostSecurityRecord recG1 = new HostSecurityRecord(keyG.getMacAddress(), "10.0.0.3", System.currentTimeMillis());
            putHost(keyG, recG1);
            int count1 = getHostCount();
            HostSecurityRecord recG2 = recG1.withUpdatedScores(95.0f, 95.0f, 5.0f);
            putHost(keyG, recG2);
            int count2 = getHostCount();
            HostSecurityRecord retrievedG = getHost(keyG);
            if (count1 == count2 && retrievedG != null && retrievedG.getVersion() == 2L && retrievedG.getTrustScore() == 95.0f) {
                sb.append("[PASS] Test G (Duplicate key / Idempotent put): Put existing key updated record (version=2) without inflating host count (count=").append(count2).append(").\n");
            } else {
                sb.append("[FAIL] Test G: Count or version check failed (count1=").append(count1).append(", count2=").append(count2).append(")\n");
                allPassed = false;
            }
            removeHost(keyG);
        } catch (Exception e) {
            sb.append("[FAIL] Test G exception: ").append(e.getMessage()).append("\n");
            allPassed = false;
        }

        sb.append("=== Test Suite Summary: ").append(allPassed ? "ALL 5 AUTOMATED TESTS PASSED (100% OK)" : "TEST FAILED").append(" ===");
        return sb.toString();
    }
}
