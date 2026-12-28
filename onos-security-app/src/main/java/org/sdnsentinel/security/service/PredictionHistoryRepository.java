package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.PredictionClaimLease;
import org.sdnsentinel.security.model.PredictionRecord;
import org.sdnsentinel.security.model.PredictionStatus;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Service to store, reserve, fence, and reconcile distributed ML predictions and cluster consensus clock state.
 */
public interface PredictionHistoryRepository {

    static boolean isCommittedStatus(PredictionStatus status) {
        return status == PredictionStatus.TRUST_UPDATED
                || status == PredictionStatus.POLICY_APPLIED
                || status == PredictionStatus.ENFORCED
                || status == PredictionStatus.ENFORCEMENT_FAILED;
    }

    void save(PredictionRecord record);

    default void saveForHost(HostKey hostKey, PredictionRecord record) {
        save(record);
    }

    List<PredictionRecord> getByMac(String mac);

    default List<PredictionRecord> getByHost(String mac, String vlanId) {
        return getByMac(mac);
    }

    List<PredictionRecord> getAll();

    boolean hasPrediction(String predictionId);

    default boolean hasPredictionForMac(String mac, String predictionId) {
        if (mac == null || predictionId == null) {
            return false;
        }
        String trimmedId = predictionId.trim();
        if (trimmedId.isEmpty()) {
            return false;
        }
        List<PredictionRecord> records = getByMac(mac.trim().toUpperCase());
        if (records == null) {
            return false;
        }
        for (PredictionRecord record : records) {
            if (record != null && record.getPrediction() != null
                    && trimmedId.equals(record.getPrediction().getPredictionId())) {
                return true;
            }
        }
        return false;
    }

    default boolean hasCommittedPredictionForMac(String mac, String predictionId) {
        if (mac == null || predictionId == null) {
            return false;
        }
        String trimmedId = predictionId.trim();
        if (trimmedId.isEmpty()) {
            return false;
        }
        List<PredictionRecord> records = getByMac(mac.trim().toUpperCase());
        if (records == null) {
            return false;
        }
        for (PredictionRecord record : records) {
            if (record != null && record.getPrediction() != null
                    && isCommittedStatus(record.getStatus())
                    && trimmedId.equals(record.getPrediction().getPredictionId())) {
                return true;
            }
        }
        return false;
    }

    boolean hasSequence(String collectorId, long sequenceNumber);

    default boolean hasCommittedSequence(String collectorId, long sequenceNumber) {
        if (collectorId == null) {
            return false;
        }
        List<PredictionRecord> records = getAll();
        if (records == null) {
            return false;
        }
        for (PredictionRecord record : records) {
            if (record != null && record.getPrediction() != null
                    && isCommittedStatus(record.getStatus())
                    && collectorId.equals(record.getPrediction().getCollectorId())
                    && sequenceNumber == record.getPrediction().getSequenceNumber()) {
                return true;
            }
        }
        return false;
    }

    default boolean hasCommittedSequenceForOtherPrediction(String collectorId, long sequenceNumber,
                                                           String mac, String predictionId) {
        if (collectorId == null) {
            return false;
        }
        String normMac = mac != null ? mac.trim().toUpperCase() : null;
        String trimmedId = predictionId != null ? predictionId.trim() : null;
        List<PredictionRecord> records = getAll();
        if (records == null) {
            return false;
        }
        for (PredictionRecord record : records) {
            if (record != null && record.getPrediction() != null
                    && isCommittedStatus(record.getStatus())
                    && collectorId.equals(record.getPrediction().getCollectorId())
                    && sequenceNumber == record.getPrediction().getSequenceNumber()) {
                String recMac = record.getPrediction().getMac() != null
                        ? record.getPrediction().getMac().trim().toUpperCase() : null;
                String recId = record.getPrediction().getPredictionId() != null
                        ? record.getPrediction().getPredictionId().trim() : null;
                if (!(normMac != null && normMac.equals(recMac)
                        && trimmedId != null && trimmedId.equals(recId))) {
                    return true;
                }
            }
        }
        return false;
    }

    // --- Phase 1C-R2 Distributed Coordination & Consensus Clock Contract ---

    enum StorageHealth {
        OK,
        WARNING,
        CRITICAL
    }

    enum ClaimOutcomeAction {
        CLAIMED_FRESH,
        CLAIMED_TAKEOVER_R7,
        PROCEED_VALIDATION,
        CONFLICT_APPLIED,
        CONFLICT_IN_PROGRESS,
        CONFLICT_REJECTED,
        CONFLICT_SEQUENCE_APPLIED,
        CONFLICT_SEQUENCE_IN_PROGRESS,
        CLOCK_UNAVAILABLE,
        CAPACITY_EXHAUSTED,
        MARKER_INTEGRITY_ERROR,
        STORAGE_ERROR
    }

    final class ClockSnapshot {
        private final long consensusEpochMs;
        private final long committedLogicalTick;
        private final long currentTerm;
        private final long leaderEpoch;
        private final String electedLeaderId;

        public ClockSnapshot(long consensusEpochMs, long committedLogicalTick,
                             long currentTerm, long leaderEpoch, String electedLeaderId) {
            this.consensusEpochMs = consensusEpochMs;
            this.committedLogicalTick = committedLogicalTick;
            this.currentTerm = currentTerm;
            this.leaderEpoch = leaderEpoch;
            this.electedLeaderId = electedLeaderId;
        }

        public long getConsensusEpochMs() { return consensusEpochMs; }
        public long getCommittedLogicalTick() { return committedLogicalTick; }
        public long getCurrentTerm() { return currentTerm; }
        public long getLeaderEpoch() { return leaderEpoch; }
        public String getElectedLeaderId() { return electedLeaderId; }
    }

    final class ReconcileOrClaimOutcome {
        private final ClaimOutcomeAction action;
        private final PredictionClaimLease claim;
        private final PredictionClaimLease.DurablePredictionMarker verifiedMarker;
        private final HostKey hostKey;
        private final String sequenceOwnerPredKey;
        private final Float reconciledTrust;
        private final String reason;

        public ReconcileOrClaimOutcome(ClaimOutcomeAction action,
                                       PredictionClaimLease claim,
                                       PredictionClaimLease.DurablePredictionMarker verifiedMarker,
                                       HostKey hostKey,
                                       String sequenceOwnerPredKey,
                                       Float reconciledTrust,
                                       String reason) {
            this.action = action;
            this.claim = claim;
            this.verifiedMarker = verifiedMarker;
            this.hostKey = hostKey;
            this.sequenceOwnerPredKey = sequenceOwnerPredKey;
            this.reconciledTrust = reconciledTrust;
            this.reason = reason;
        }

        public ClaimOutcomeAction getAction() { return action; }
        public PredictionClaimLease getClaim() { return claim; }
        public PredictionClaimLease.DurablePredictionMarker getVerifiedMarker() { return verifiedMarker; }
        public HostKey getHostKey() { return hostKey; }
        public String getSequenceOwnerPredKey() { return sequenceOwnerPredKey; }
        public Float getReconciledTrust() { return reconciledTrust; }
        public String getReason() { return reason; }
    }

    class ClaimCapacityExhaustedException extends RuntimeException {
        public ClaimCapacityExhaustedException(String message) { super(message); }
    }

    class ClockUnavailableException extends RuntimeException {
        public ClockUnavailableException(String message) { super(message); }
        public ClockUnavailableException(String message, Throwable cause) { super(message, cause); }
    }

    class MarkerIntegrityException extends RuntimeException {
        public MarkerIntegrityException(String message) { super(message); }
        public MarkerIntegrityException(String message, Throwable cause) { super(message, cause); }
    }

    class DistributedStorageUnavailableException extends RuntimeException {
        public DistributedStorageUnavailableException(String message) { super(message); }
        public DistributedStorageUnavailableException(String message, Throwable cause) { super(message, cause); }
    }

    default boolean isDistributedReady() {
        return false;
    }

    default ClockSnapshot currentClockSnapshot() {
        throw new ClockUnavailableException("ClusterConsensusClock unavailable");
    }

    default StorageHealth getStorageHealth() {
        return StorageHealth.OK;
    }

    default ReconcileOrClaimOutcome checkAndReconcileConflict(HostKey hostKey,
                                                                HostSecurityRecord hostRecord,
                                                                String predictionId,
                                                                String collectorId,
                                                                Long sequenceNumber) {
        return new ReconcileOrClaimOutcome(ClaimOutcomeAction.PROCEED_VALIDATION, null, null, hostKey, null, null, null);
    }

    default ReconcileOrClaimOutcome tryClaimPrediction(HostKey hostKey,
                                                         HostSecurityRecord hostRecord,
                                                         String predictionId,
                                                         String collectorId,
                                                         Long sequenceNumber,
                                                         boolean allowNullSequence) {
        return new ReconcileOrClaimOutcome(ClaimOutcomeAction.CLAIMED_FRESH, null, null, hostKey, null, null, null);
    }

    default boolean renewClaimLease(HostKey hostKey, String predictionId, String collectorId, Long sequenceNumber,
                                    String claimToken, long fencingEpoch) {
        return true;
    }

    default boolean completePredictionClaim(HostKey hostKey,
                                            PredictionClaimLease.DurablePredictionMarker marker,
                                            String claimToken,
                                            long fencingEpoch,
                                            String reason,
                                            PredictionRecord recordForHistory) {
        return true;
    }

    default void recordValidationRejection(HostKey hostKey, String predictionId, String rejectionReason) {
    }

    default void releaseTransientPredictionClaimIfUnapplied(HostKey hostKey,
                                                            String predictionId,
                                                            String collectorId,
                                                            Long sequenceNumber,
                                                            String claimToken,
                                                            long fencingEpoch,
                                                            HostSecurityRecord latestHostRecord) {
    }

    default Set<String> selectPrunableMarkerKeys(HostKey hostKey, Map<String, byte[]> appliedMutations) {
        return Collections.emptySet();
    }

    default boolean hasRetainedPredictionMarker(HostKey hostKey, HostSecurityRecord record, String predictionId) {
        return false;
    }
}
