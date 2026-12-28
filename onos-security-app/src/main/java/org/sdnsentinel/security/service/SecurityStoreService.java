package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MigrationClusterState;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.SecurityState;

import java.util.List;
import java.util.Map;

/**
 * Service interface managing persistent, distributed storage of endpoint security profiles
 * and versioned policies across the controller cluster using ONOS StorageService (ConsistentMap).
 * Completely encapsulates the underlying map primitives behind key-typed domain methods.
 */
public interface SecurityStoreService {

    /**
     * Retrieves the host security record for a given immutable HostKey.
     *
     * @param key HostKey identifier
     * @return HostSecurityRecord if found, or null
     */
    HostSecurityRecord getHost(HostKey key);

    /**
     * Retrieves the host security record by MAC address string (using default VLAN slot).
     *
     * @param mac MAC address string
     * @return HostSecurityRecord if found, or null
     */
    HostSecurityRecord getHostByMac(String mac);

    /**
     * Persists or updates a host security record in the distributed store.
     *
     * @param key HostKey identifier
     * @param record HostSecurityRecord to save
     */
    void putHost(HostKey key, HostSecurityRecord record);

    /**
     * Atomically registers a newly discovered host or updates the location of an existing host
     * in the underlying ConsistentMap using optimistic concurrency.
     *
     * @param context HostLocationContext containing normalized discovery attributes
     * @return resulting or updated HostSecurityRecord
     */
    HostSecurityRecord registerOrUpdateLocation(HostLocationContext context);

    /**
     * Atomically updates a host security record only if the existing record's version matches expectedVersion.
     *
     * @param key HostKey identifier
     * @param newRecord new HostSecurityRecord to save
     * @param expectedVersion expected current version number
     * @return true if update succeeded, false if version mismatch or key missing
     */
    boolean putHostIfVersionMatches(HostKey key, HostSecurityRecord newRecord, long expectedVersion);

    /**
     * Removes a host security record from storage.
     *
     * @param key HostKey identifier
     * @return removed record or null
     */
    HostSecurityRecord removeHost(HostKey key);

    /**
     * Retrieves all tracked host security records across the network.
     *
     * @return list of all records
     */
    List<HostSecurityRecord> getAllHosts();

    /**
     * Domain helper to atomically update security scores and recalculate trend on a stored host.
     *
     * @param key HostKey identifier
     * @param trustScore new trust score
     * @param behaviourScore new behaviour score
     * @param riskScore new risk score
     * @return updated HostSecurityRecord or null if host not found
     */
    HostSecurityRecord updateTrust(HostKey key, float trustScore, float behaviourScore, float riskScore);

    /**
     * Domain helper to atomically update the security state of a stored host.
     *
     * @param key HostKey identifier
     * @param newState new security state
     * @return updated HostSecurityRecord or null if host not found
     */
    HostSecurityRecord updateState(HostKey key, SecurityState newState);

    /**
     * Atomically applies an evaluated PolicyDecision to a stored host record.
     * If the host record already has the identical assignedPolicyId and state, the update
     * is suppressed to prevent unnecessary version increments and duplicate events.
     *
     * @param decision PolicyDecision to apply
     * @return true if state/policy changed and record was updated, false if suppressed or host missing
     */
    boolean applyPolicy(PolicyDecision decision);

    /**
     * Retrieves the total count of host records stored in the consistent map.
     *
     * @return total host count
     */
    int getHostCount();

    /**
     * Retrieves the total count of versioned policies stored in the consistent map.
     *
     * @return total policy count
     */
    int getPolicyCount();

    /**
     * Retrieves a versioned policy by ID and version number.
     *
     * @param policyId policy identifier
     * @param version policy version number
     * @return Policy if found, or null
     */
    Policy getPolicy(String policyId, int version);

    /**
     * Persists a new or updated policy definition.
     *
     * @param policy Policy to save
     */
    void putPolicy(Policy policy);

    /**
     * Retrieves all active policies across all versions.
     *
     * @return list of policies
     */
    List<Policy> getAllPolicies();

    /**
     * Retrieves a protected asset by its ID from the distributed store.
     *
     * @param assetId asset identifier
     * @return ProtectedAsset if found, or null
     */
    ProtectedAsset getProtectedAsset(String assetId);

    /**
     * Persists or updates a protected asset in the distributed store.
     *
     * @param asset ProtectedAsset to save
     */
    void putProtectedAsset(ProtectedAsset asset);

    /**
     * Removes a protected asset from the distributed store by its ID.
     *
     * @param assetId asset identifier
     * @return removed ProtectedAsset or null if not found
     */
    ProtectedAsset removeProtectedAsset(String assetId);

    /**
     * Retrieves all protected assets across the network from the distributed store.
     *
     * @return list of all protected assets
     */
    List<ProtectedAsset> getAllProtectedAssets();

    /**
     * Atomically clears existing protected assets and replaces them with a new validated set.
     *
     * @param newAssets map of asset ID to ProtectedAsset
     */
    void clearAndPutProtectedAssets(Map<String, ProtectedAsset> newAssets);

    /**
     * Executes internal Checkpoint 2A Acceptance Tests A, B, C, F, G against the live ConsistentMap storage.
     *
     * @return test report string indicating pass/fail status
     */
    String runAcceptanceTests();

    /**
     * Retrieves the identifier of the active storage generation (e.g. "sdn-sentinel-hosts-v2" or "sdn-sentinel-hosts-v3").
     *
     * @return active generation name
     */
    default String getActiveGeneration() {
        return "sdn-sentinel-hosts-v2";
    }

    /**
     * Checks whether the write barrier is currently active (draining, sealed, or reopening).
     *
     * @return true if write barrier is active, false if open to writes
     */
    default boolean isWriteBarrierActive() {
        return false;
    }

    /**
     * Retrieves the authoritative cluster migration state from the distributed store.
     *
     * @return MigrationClusterState or null if not yet initialized
     */
    default MigrationClusterState getMigrationState() {
        return null;
    }

    /**
     * Retrieves a host record from a specified generation map without altering active routing.
     *
     * @param generation target generation identifier
     * @param key HostKey identifier
     * @return HostSecurityRecord if found, or null
     */
    default HostSecurityRecord getHostFromGeneration(String generation, HostKey key) {
        return getHost(key);
    }

    /**
     * Initiates the write barrier drain for migration.
     *
     * @param drainTimeoutMs timeout in milliseconds for inflight mutations to drain
     * @return true if drained and sealed cleanly, false if timed out or aborted
     */
    default boolean activateWriteBarrier(long drainTimeoutMs) {
        return false;
    }

    /**
     * Safely resets the write barrier back to OPEN state, verifying lingering writers have departed.
     *
     * @param maxWaitMs maximum wait time in milliseconds
     * @return true if successfully reset to OPEN, false if lingering writers timed out
     */
    default boolean resetWriteBarrier(long maxWaitMs) {
        return false;
    }

    /**
     * Atomically switches write routing to the specified storage generation.
     *
     * @param generationName target generation name (e.g. "sdn-sentinel-hosts-v3")
     * @return true if cutover succeeded, false otherwise
     */
    default boolean cutoverToGeneration(String generationName) {
        return false;
    }

    /**
     * Hard global cap on unresolved durable pending manual intents (A1.1.4 OB-2 Part B).
     * Never evict existing unresolved intents; reject new MACs fail-closed at capacity.
     */
    int MAX_PENDING_MANUAL_INTENTS = 1024;

    enum PendingIntentWriteStatus {
        STORED,
        UPDATED,
        CAPACITY_EXHAUSTED,
        UNAVAILABLE,
        CONFLICT
    }

    final class PendingIntentWriteResult {
        private final PendingIntentWriteStatus status;
        private final String existingValue;
        private final String message;

        public PendingIntentWriteResult(PendingIntentWriteStatus status, String existingValue, String message) {
            this.status = status;
            this.existingValue = existingValue;
            this.message = message;
        }

        public PendingIntentWriteStatus getStatus() { return status; }
        public String getExistingValue() { return existingValue; }
        public String getMessage() { return message; }
        public boolean isSuccess() {
            return status == PendingIntentWriteStatus.STORED || status == PendingIntentWriteStatus.UPDATED;
        }

        public static PendingIntentWriteResult stored() {
            return new PendingIntentWriteResult(PendingIntentWriteStatus.STORED, null, "Stored");
        }
        public static PendingIntentWriteResult updated(String previousValue) {
            return new PendingIntentWriteResult(PendingIntentWriteStatus.UPDATED, previousValue, "Updated");
        }
        public static PendingIntentWriteResult capacityExhausted(String message) {
            return new PendingIntentWriteResult(PendingIntentWriteStatus.CAPACITY_EXHAUSTED, null, message);
        }
        public static PendingIntentWriteResult unavailable(String message) {
            return new PendingIntentWriteResult(PendingIntentWriteStatus.UNAVAILABLE, null, message);
        }
        public static PendingIntentWriteResult conflict(String existingValue, String message) {
            return new PendingIntentWriteResult(PendingIntentWriteStatus.CONFLICT, existingValue, message);
        }
    }

    /**
     * Returns true iff the distributed pending manual intent store and slot counter are initialized.
     */
    default boolean isPendingManualIntentStoreReady() {
        return false;
    }

    /**
     * Allocates the next globally monotonic intent generation via Raft-backed AtomicCounter.
     */
    default long nextPendingManualIntentGeneration() {
        return 0L;
    }

    /**
     * Reads the persisted JSON pending manual intent for a normalized MAC, or null if none exists.
     */
    default String getPendingManualIntent(String mac) {
        return null;
    }

    /**
     * Snapshots all persisted pending manual intents (key = uppercase MAC, value = JSON).
     */
    default Map<String, String> getAllPendingManualIntents() {
        return java.util.Collections.emptyMap();
    }

    /**
     * Atomically stores a new pending manual intent under a Raft-linearized global slot reservation
     * (guaranteeing PendingIntentCount <= maxCapacity) or updates an existing MAC's intent via
     * computeIfPresent (never inserting without a reserved slot if concurrently removed).
     */
    default PendingIntentWriteResult putOrReplacePendingManualIntent(
            String mac, String newJson, Long expectedGeneration, String expectedCommandId, int maxCapacity) {
        return PendingIntentWriteResult.unavailable("Pending manual intent store unavailable");
    }

    /**
     * Conditionally removes a pending manual intent iff its commandId and intentGeneration both match.
     * Releases one global reservation slot strictly if this call transitioned the entry non-null -> null.
     */
    default boolean removePendingManualIntentIfMatches(String mac, String expectedCommandId, long expectedGeneration) {
        return false;
    }

    /**
     * Conditionally restores a prior pending manual intent in-place iff the current entry exists and
     * both its commandId and intentGeneration match the rejected command. Never inserts a missing entry
     * and never modifies the global slot counter.
     */
    default boolean restorePendingManualIntentIfMatches(
            String mac, String expectedCommandId, long expectedGeneration, String previousIntentJson) {
        return false;
    }

    /**
     * Returns the current Raft-backed reserved slot count for pending manual intents.
     */
    default long getPendingManualIntentSlotCount() {
        return 0L;
    }

    /**
     * Quiescent/operator-only recovery procedure: reconciles a drifted slot counter (either overcount
     * or undercount) to the exact observed map size. Caller MUST guarantee zero concurrent map or
     * slot-counter mutations of any kind during execution.
     */
    default boolean reconcilePendingManualIntentSlotCountQuiescent() {
        return false;
    }

    /**
     * R09-01 / PG-01: Immutable result of a fault-isolated host scan for startup hydration.
     * Preserves all decodable records (and their {@link HostKey}s including VLAN ID) while reporting
     * per-entry decode failures separately.
     */
    final class HostHydrationSnapshot {
        private final List<HostSecurityRecord> hosts;
        private final Map<HostKey, HostSecurityRecord> keyedHosts;
        private final boolean keyedHostsPresent;
        private final List<String> decodeFailures;
        private final boolean storeUnavailable;

        public HostHydrationSnapshot(List<HostSecurityRecord> hosts, List<String> decodeFailures, boolean storeUnavailable) {
            this.hosts = hosts != null ? java.util.Collections.unmodifiableList(new java.util.ArrayList<>(hosts)) : java.util.Collections.emptyList();
            this.keyedHosts = java.util.Collections.emptyMap();
            this.keyedHostsPresent = false;
            this.decodeFailures = decodeFailures != null ? java.util.Collections.unmodifiableList(new java.util.ArrayList<>(decodeFailures)) : java.util.Collections.emptyList();
            this.storeUnavailable = storeUnavailable;
        }

        public HostHydrationSnapshot(
                List<HostSecurityRecord> hosts,
                Map<HostKey, HostSecurityRecord> keyedHosts,
                List<String> decodeFailures,
                boolean storeUnavailable) {
            java.util.TreeMap<HostKey, HostSecurityRecord> sorted = new java.util.TreeMap<>();
            if (keyedHosts != null) {
                for (Map.Entry<HostKey, HostSecurityRecord> e : keyedHosts.entrySet()) {
                    if (e.getKey() != null) {
                        sorted.put(e.getKey(), e.getValue());
                    }
                }
            }
            this.keyedHosts = java.util.Collections.unmodifiableMap(sorted);
            this.keyedHostsPresent = true;
            if (hosts != null) {
                this.hosts = java.util.Collections.unmodifiableList(new java.util.ArrayList<>(hosts));
            } else {
                this.hosts = java.util.Collections.unmodifiableList(new java.util.ArrayList<>(sorted.values()));
            }
            this.decodeFailures = decodeFailures != null ? java.util.Collections.unmodifiableList(new java.util.ArrayList<>(decodeFailures)) : java.util.Collections.emptyList();
            this.storeUnavailable = storeUnavailable;
        }

        public List<HostSecurityRecord> getHosts() { return hosts; }
        public Map<HostKey, HostSecurityRecord> getKeyedHosts() { return keyedHosts; }
        public boolean hasKeyedHosts() { return keyedHostsPresent; }
        public List<String> getDecodeFailures() { return decodeFailures; }
        public boolean isStoreUnavailable() { return storeUnavailable; }
        public boolean isComplete() { return !storeUnavailable && decodeFailures.isEmpty(); }
    }

    /**
     * R09-02 / PG-01: Immutable read-only durable state export snapshot (manual intents + keyed/decodable hosts + SHA-256).
     */
    final class DurableExportSnapshot {
        private final Map<String, String> pendingManualIntents;
        private final List<HostSecurityRecord> hosts;
        private final Map<HostKey, HostSecurityRecord> keyedHosts;
        private final boolean keyedHostsPresent;
        private final List<String> decodeFailures;
        private final boolean storeUnavailable;
        private final String sha256Checksum;
        private final String exportedAtIso;

        public DurableExportSnapshot(
                Map<String, String> pendingManualIntents,
                List<HostSecurityRecord> hosts,
                List<String> decodeFailures,
                boolean storeUnavailable,
                String sha256Checksum,
                String exportedAtIso) {
            this.pendingManualIntents = pendingManualIntents != null
                    ? java.util.Collections.unmodifiableMap(new java.util.TreeMap<>(pendingManualIntents))
                    : java.util.Collections.emptyMap();
            this.hosts = hosts != null ? java.util.Collections.unmodifiableList(new java.util.ArrayList<>(hosts)) : java.util.Collections.emptyList();
            this.keyedHosts = java.util.Collections.emptyMap();
            this.keyedHostsPresent = false;
            this.decodeFailures = decodeFailures != null ? java.util.Collections.unmodifiableList(new java.util.ArrayList<>(decodeFailures)) : java.util.Collections.emptyList();
            this.storeUnavailable = storeUnavailable;
            this.sha256Checksum = sha256Checksum != null ? sha256Checksum : "";
            this.exportedAtIso = exportedAtIso != null ? exportedAtIso : "";
        }

        public DurableExportSnapshot(
                Map<String, String> pendingManualIntents,
                Map<HostKey, HostSecurityRecord> keyedHosts,
                List<HostSecurityRecord> hosts,
                List<String> decodeFailures,
                boolean storeUnavailable,
                String sha256Checksum,
                String exportedAtIso) {
            this.pendingManualIntents = pendingManualIntents != null
                    ? java.util.Collections.unmodifiableMap(new java.util.TreeMap<>(pendingManualIntents))
                    : java.util.Collections.emptyMap();
            java.util.TreeMap<HostKey, HostSecurityRecord> sorted = new java.util.TreeMap<>();
            if (keyedHosts != null) {
                for (Map.Entry<HostKey, HostSecurityRecord> e : keyedHosts.entrySet()) {
                    if (e.getKey() != null) {
                        sorted.put(e.getKey(), e.getValue());
                    }
                }
            }
            this.keyedHosts = java.util.Collections.unmodifiableMap(sorted);
            this.keyedHostsPresent = true;
            this.hosts = hosts != null
                    ? java.util.Collections.unmodifiableList(new java.util.ArrayList<>(hosts))
                    : java.util.Collections.unmodifiableList(new java.util.ArrayList<>(sorted.values()));
            this.decodeFailures = decodeFailures != null ? java.util.Collections.unmodifiableList(new java.util.ArrayList<>(decodeFailures)) : java.util.Collections.emptyList();
            this.storeUnavailable = storeUnavailable;
            this.sha256Checksum = sha256Checksum != null ? sha256Checksum : "";
            this.exportedAtIso = exportedAtIso != null ? exportedAtIso : "";
        }

        public Map<String, String> getPendingManualIntents() { return pendingManualIntents; }
        public List<HostSecurityRecord> getHosts() { return hosts; }
        public Map<HostKey, HostSecurityRecord> getKeyedHosts() { return keyedHosts; }
        public boolean hasKeyedHosts() { return keyedHostsPresent; }
        public List<String> getDecodeFailures() { return decodeFailures; }
        public boolean isStoreUnavailable() { return storeUnavailable; }
        public boolean isComplete() { return !storeUnavailable && decodeFailures.isEmpty(); }
        public int getPendingIntentCount() { return pendingManualIntents.size(); }
        public int getHostCount() { return hosts.size(); }
        public String getSha256Checksum() { return sha256Checksum; }
        public String getExportedAtIso() { return exportedAtIso; }
    }

    /**
     * R09-01: Fault-isolated read of all host records for startup hydration.
     */
    default HostHydrationSnapshot getAllHostsForHydration() {
        try {
            List<HostSecurityRecord> all = getAllHosts();
            return new HostHydrationSnapshot(all, java.util.Collections.emptyList(), false);
        } catch (RuntimeException ex) {
            return new HostHydrationSnapshot(
                    java.util.Collections.emptyList(),
                    java.util.Collections.singletonList("SCAN_FAILED:" + ex.getClass().getSimpleName() + ":" + ex.getMessage()),
                    true);
        }
    }

    /**
     * R09-02 / R10-H5 / PG-01: Read-only export of durable pending manual intents and decodable host records with SHA-256 checksum.
     * Uses keyed V3 checksum (including {@link HostKey#getVlanId()}) whenever keyed hosts are available.
     * Fails closed if the pending manual-intent store is not ready or raises an exception.
     */
    default DurableExportSnapshot exportDurableState() {
        HostHydrationSnapshot h = getAllHostsForHydration();
        java.util.List<String> failures = new java.util.ArrayList<>(h.getDecodeFailures());
        boolean unavailable = h.isStoreUnavailable();
        Map<String, String> intents = java.util.Collections.emptyMap();
        if (!isPendingManualIntentStoreReady()) {
            failures.add("PENDING_INTENT_STORE_NOT_READY");
            unavailable = true;
        } else {
            try {
                Map<String, String> read = getAllPendingManualIntents();
                intents = read != null ? read : java.util.Collections.emptyMap();
            } catch (RuntimeException ex) {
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
}

