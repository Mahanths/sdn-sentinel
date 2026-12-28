package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Collections;
import java.util.HashSet;
import java.util.Objects;
import java.util.Set;

/**
 * Authoritative cluster-wide migration and consensus barrier record stored in metaMap.
 * Acts as the single linearizable synchronization point for coordinator leadership takeover,
 * active generation publication, and writer admission locking.
 */
public final class MigrationClusterState implements Serializable {
    private static final long serialVersionUID = 1L;

    public enum MigrationPhase {
        IDLE,
        DRAINING,
        SNAPSHOT_AUTHORIZED,
        MIGRATING,
        COMMITTED,
        ABORTED
    }

    private final MigrationPhase phase;
    private final String coordinatorNodeId;
    private final long fencingToken;
    private final String activeGeneration;
    private final String sourceManifestDigest;
    private final long snapshotTimestamp;
    private final long barrierEpoch;
    private final Set<String> lockedWriters;
    private final String membershipDigest;

    /**
     * Default constructor for Kryo serialization.
     */
    public MigrationClusterState() {
        this.phase = MigrationPhase.IDLE;
        this.coordinatorNodeId = "NONE";
        this.fencingToken = 0L;
        this.activeGeneration = "sdn-sentinel-hosts-v2";
        this.sourceManifestDigest = "";
        this.snapshotTimestamp = 0L;
        this.barrierEpoch = 0L;
        this.lockedWriters = Collections.emptySet();
        this.membershipDigest = "";
    }

    public MigrationClusterState(MigrationPhase phase,
                                 String coordinatorNodeId,
                                 long fencingToken,
                                 String activeGeneration,
                                 String sourceManifestDigest,
                                 long snapshotTimestamp,
                                 long barrierEpoch,
                                 Set<String> lockedWriters,
                                 String membershipDigest) {
        this.phase = Objects.requireNonNull(phase, "phase cannot be null");
        this.coordinatorNodeId = coordinatorNodeId != null ? coordinatorNodeId : "NONE";
        this.fencingToken = fencingToken;
        this.activeGeneration = activeGeneration != null ? activeGeneration : "sdn-sentinel-hosts-v2";
        this.sourceManifestDigest = sourceManifestDigest != null ? sourceManifestDigest : "";
        this.snapshotTimestamp = snapshotTimestamp;
        this.barrierEpoch = barrierEpoch;
        this.lockedWriters = lockedWriters != null ? Collections.unmodifiableSet(new HashSet<>(lockedWriters)) : Collections.emptySet();
        this.membershipDigest = membershipDigest != null ? membershipDigest : "";
    }

    public static MigrationClusterState initial() {
        return new MigrationClusterState(
                MigrationPhase.IDLE,
                "NONE",
                0L,
                "sdn-sentinel-hosts-v2",
                "",
                0L,
                0L,
                Collections.emptySet(),
                ""
        );
    }

    public MigrationClusterState withDrain(String coordinator, long term, long epoch, Set<String> writers, String digest) {
        return new MigrationClusterState(
                MigrationPhase.DRAINING,
                coordinator,
                term,
                this.activeGeneration,
                this.sourceManifestDigest,
                this.snapshotTimestamp,
                epoch,
                writers,
                digest
        );
    }

    public MigrationClusterState withSnapshotAuthorized(long snapshotTime) {
        return new MigrationClusterState(
                MigrationPhase.SNAPSHOT_AUTHORIZED,
                this.coordinatorNodeId,
                this.fencingToken,
                this.activeGeneration,
                this.sourceManifestDigest,
                snapshotTime,
                this.barrierEpoch,
                this.lockedWriters,
                this.membershipDigest
        );
    }

    public MigrationClusterState withMigrating(String destGeneration, String manifestDigest) {
        return new MigrationClusterState(
                MigrationPhase.MIGRATING,
                this.coordinatorNodeId,
                this.fencingToken,
                destGeneration,
                manifestDigest,
                this.snapshotTimestamp,
                this.barrierEpoch,
                this.lockedWriters,
                this.membershipDigest
        );
    }

    public MigrationClusterState withPublication(String newActiveGeneration, long term) {
        return new MigrationClusterState(
                MigrationPhase.COMMITTED,
                this.coordinatorNodeId,
                term,
                newActiveGeneration,
                this.sourceManifestDigest,
                this.snapshotTimestamp,
                this.barrierEpoch,
                Collections.emptySet(),
                this.membershipDigest
        );
    }

    public MigrationClusterState withAbort() {
        return new MigrationClusterState(
                MigrationPhase.ABORTED,
                this.coordinatorNodeId,
                this.fencingToken,
                this.activeGeneration,
                this.sourceManifestDigest,
                this.snapshotTimestamp,
                this.barrierEpoch,
                Collections.emptySet(),
                this.membershipDigest
        );
    }

    public MigrationPhase getPhase() {
        return phase;
    }

    public String getCoordinatorNodeId() {
        return coordinatorNodeId;
    }

    public long getFencingToken() {
        return fencingToken;
    }

    public String getActiveGeneration() {
        return activeGeneration;
    }

    public String getSourceManifestDigest() {
        return sourceManifestDigest;
    }

    public long getSnapshotTimestamp() {
        return snapshotTimestamp;
    }

    public long getBarrierEpoch() {
        return barrierEpoch;
    }

    public Set<String> getLockedWriters() {
        return lockedWriters;
    }

    public String getMembershipDigest() {
        return membershipDigest;
    }

    public boolean isBarrierActive() {
        return phase == MigrationPhase.DRAINING ||
               phase == MigrationPhase.SNAPSHOT_AUTHORIZED ||
               phase == MigrationPhase.MIGRATING;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        MigrationClusterState that = (MigrationClusterState) o;
        return fencingToken == that.fencingToken &&
               snapshotTimestamp == that.snapshotTimestamp &&
               barrierEpoch == that.barrierEpoch &&
               phase == that.phase &&
               Objects.equals(coordinatorNodeId, that.coordinatorNodeId) &&
               Objects.equals(activeGeneration, that.activeGeneration);
    }

    @Override
    public int hashCode() {
        return Objects.hash(phase, coordinatorNodeId, fencingToken, activeGeneration, barrierEpoch);
    }

    @Override
    public String toString() {
        return "MigrationClusterState{" +
                "phase=" + phase +
                ", coordinator='" + coordinatorNodeId + '\'' +
                ", term=" + fencingToken +
                ", activeGen='" + activeGeneration + '\'' +
                ", epoch=" + barrierEpoch +
                '}';
    }
}

