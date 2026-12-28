package org.sdnsentinel.security.validation;

import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.impl.PredictionHistoryRepositoryImpl;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.PredictionRecord;
import org.sdnsentinel.security.model.PredictionStatus;
import org.sdnsentinel.security.rest.dto.PredictionRequestDto;
import org.sdnsentinel.security.service.PredictionHistoryRepository;
import org.sdnsentinel.security.service.TrustManagerService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Component(immediate = true, service = PredictionValidator.class)
public class PredictionValidatorImpl implements PredictionValidator {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected PredictionHistoryRepository repository;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected TrustManagerService trustManager;

    @Override
    public boolean validate(PredictionRecord record) {
        if (record == null) {
            return false;
        }
        PredictionRequestDto dto = record.getPrediction();
        if (dto == null) {
            reject(record, "Missing PredictionRequestDto");
            return false;
        }

        // 1. Strict EUI-48 MAC grammar check (rejects blank, all-zero, broadcast, malformed with 0 claim/host writes)
        String canonMac = PredictionHistoryRepositoryImpl.canonicalizeValidMac(dto.getMac());
        if (canonMac == null) {
            reject(record, "Invalid or forbidden MAC address: " + dto.getMac());
            return false;
        }

        // 2. Strict predictionId grammar check (0 claim/host writes on blank/malformed)
        String trimmedPredId = PredictionHistoryRepositoryImpl.canonicalizePredictionId(dto.getPredictionId());
        if (trimmedPredId == null) {
            reject(record, "Missing or malformed predictionId");
            return false;
        }

        // 3. Explicit VLAN grammar check ("NONE" canonical untagged vs explicit VLAN vs omitted)
        String rawVlan = dto.getVlanId();
        String canonVlan = PredictionHistoryRepositoryImpl.canonicalizeVlanId(rawVlan);
        if ("".equals(canonVlan)) {
            reject(record, "Invalid vlanId format");
            return false;
        }

        // 4. Host identity resolution BEFORE timestamp/field checks so existing APPLIED/IN_PROGRESS/REJECTED
        // replays return deterministic 409 Conflict even if replayed with original aged timestamps.
        if (trustManager == null) {
            rejectUnavailable(record, "TrustManagerService unavailable for MAC resolution: " + canonMac);
            return false;
        }

        TrustManagerService.HostResolutionResult resolved = trustManager.resolveHostIdentity(canonMac, canonVlan);
        if (resolved.getStatus() == TrustManagerService.HostResolutionStatus.AMBIGUOUS_MULTI_VLAN) {
            reject(record, "Ambiguous host MAC across multiple VLANs — vlanId required");
            return false;
        }
        if (resolved.getStatus() == TrustManagerService.HostResolutionStatus.INVALID_MAC
                || resolved.getStatus() == TrustManagerService.HostResolutionStatus.INVALID_VLAN) {
            reject(record, resolved.getMessage());
            return false;
        }
        if (resolved.getStatus() == TrustManagerService.HostResolutionStatus.MISSING
                || resolved.getHostKey() == null || resolved.getHostRecord() == null) {
            reject(record, "Host resolution failed for MAC: " + canonMac);
            return false;
        }

        HostKey hostKey = resolved.getHostKey();
        HostSecurityRecord host = resolved.getHostRecord();

        // 5. Distributed claim/marker conflict reconciliation (R1-R6, R9, R11, R12)
        if (repository != null && repository.isDistributedReady()) {
            try {
                PredictionHistoryRepository.ReconcileOrClaimOutcome conflict = repository.checkAndReconcileConflict(
                        hostKey, host, trimmedPredId, dto.getCollectorId(), dto.getSequenceNumber());
                if (applyReconcileConflict(record, conflict)) {
                    return false;
                }
            } catch (PredictionHistoryRepository.DistributedStorageUnavailableException
                     | PredictionHistoryRepository.ClockUnavailableException
                     | PredictionHistoryRepository.MarkerIntegrityException unavailable) {
                rejectUnavailable(record, unavailable.getMessage());
                return false;
            }
        }

        // Validate finite bounds before early rolling-window exit or sequence claim
        if (!Double.isFinite(dto.getConfidence()) || dto.getConfidence() < 0.0 || dto.getConfidence() > 1.0) {
            if (!dto.isFinal()) {
                reject(record, "Confidence must be finite and within [0, 1]: " + dto.getConfidence());
                return false;
            }
            return rejectAndPersistValidationFailure(record, hostKey, trimmedPredId,
                    "Confidence must be finite and within [0, 1]: " + dto.getConfidence());
        }
        if (!Double.isFinite(dto.getAnomalyScore())) {
            if (!dto.isFinal()) {
                reject(record, "AnomalyScore must be finite: " + dto.getAnomalyScore());
                return false;
            }
            return rejectAndPersistValidationFailure(record, hostKey, trimmedPredId,
                    "AnomalyScore must be finite: " + dto.getAnomalyScore());
        }

        // 6. Intermediate rolling predictions bypass sequence/trust consumption safely
        if (!dto.isFinal()) {
            record.setStatus(PredictionStatus.VALIDATED);
            return true;
        }

        // 7. Full field validation on fresh submissions (record 24h REJECTED in predictionClaimMap only if invalid)
        if (dto.getFlowId() == null || dto.getFlowId().trim().isEmpty()) {
            return rejectAndPersistValidationFailure(record, hostKey, trimmedPredId, "Missing required field: flowId");
        }
        if (dto.getPredictionSchema() == null || dto.getPredictionSchema().trim().isEmpty()) {
            return rejectAndPersistValidationFailure(record, hostKey, trimmedPredId, "Missing predictionSchema");
        }
        if (dto.getTimestamp() == null) {
            return rejectAndPersistValidationFailure(record, hostKey, trimmedPredId, "Missing required field: timestamp");
        }
        long age = System.currentTimeMillis() - dto.getTimestamp();
        if (age > 300_000L || age < -5_000L) {
            return rejectAndPersistValidationFailure(record, hostKey, trimmedPredId,
                    "Stale or invalid timestamp. Age: " + age + "ms");
        }

        // 8. REST mandatory (collectorId, sequenceNumber) integrity
        String collectorId = dto.getCollectorId();
        Long sequenceNumber = dto.getSequenceNumber();
        boolean hasCollector = collectorId != null && !collectorId.trim().isEmpty();
        boolean hasSequence = sequenceNumber != null;
        if (!hasCollector || !hasSequence || sequenceNumber < 0L) {
            return rejectAndPersistValidationFailure(record, hostKey, trimmedPredId,
                    "Missing or invalid mandatory (collectorId, sequenceNumber) pair");
        }

        if (repository != null && !repository.isDistributedReady()
                && repository.hasCommittedSequenceForOtherPrediction(collectorId, sequenceNumber, canonMac, trimmedPredId)) {
            return rejectAndPersistValidationFailure(record, hostKey, trimmedPredId,
                    "Duplicate sequence number for collector: " + collectorId + " seq: " + sequenceNumber);
        }

        record.setStatus(PredictionStatus.VALIDATED);
        return true;
    }

    private boolean applyReconcileConflict(PredictionRecord record,
                                           PredictionHistoryRepository.ReconcileOrClaimOutcome conflict) {
        if (conflict == null || conflict.getAction() == PredictionHistoryRepository.ClaimOutcomeAction.PROCEED_VALIDATION) {
            return false;
        }
        switch (conflict.getAction()) {
            case CONFLICT_APPLIED:
                record.setStatus(PredictionStatus.CONFLICT_APPLIED);
                if (conflict.getReconciledTrust() != null) {
                    record.setFinalTrust(conflict.getReconciledTrust());
                }
                record.setRejectionReason(conflict.getReason());
                return true;
            case CONFLICT_IN_PROGRESS:
                record.setStatus(PredictionStatus.CONFLICT_IN_PROGRESS);
                record.setRejectionReason(conflict.getReason());
                return true;
            case CONFLICT_REJECTED:
                record.setStatus(PredictionStatus.CONFLICT_REJECTED);
                record.setRejectionReason(conflict.getReason());
                return true;
            case CONFLICT_SEQUENCE_APPLIED:
            case CONFLICT_SEQUENCE_IN_PROGRESS:
                record.setStatus(PredictionStatus.CONFLICT_SEQUENCE);
                record.setRejectionReason(conflict.getReason());
                return true;
            case CAPACITY_EXHAUSTED:
            case CLOCK_UNAVAILABLE:
            case MARKER_INTEGRITY_ERROR:
            case STORAGE_ERROR:
                record.setStatus(PredictionStatus.SERVICE_UNAVAILABLE);
                record.setRejectionReason(conflict.getReason());
                return true;
            default:
                return false;
        }
    }

    private boolean rejectAndPersistValidationFailure(PredictionRecord record, HostKey hostKey,
                                                     String trimmedPredId, String reason) {
        reject(record, reason);
        if (repository != null && repository.isDistributedReady()) {
            try {
                repository.recordValidationRejection(hostKey, trimmedPredId, reason);
            } catch (Exception e) {
                log.warn("Could not persist validation REJECTED marker cleanly: {}", e.getMessage());
            }
        }
        return false;
    }

    private void reject(PredictionRecord record, String reason) {
        log.warn("Prediction rejected: {}", reason);
        record.setStatus(PredictionStatus.REJECTED);
        record.setRejectionReason(reason);
    }

    private void rejectUnavailable(PredictionRecord record, String reason) {
        log.error("Prediction validation failed closed (503): {}", reason);
        record.setStatus(PredictionStatus.SERVICE_UNAVAILABLE);
        record.setRejectionReason(reason);
    }
}
