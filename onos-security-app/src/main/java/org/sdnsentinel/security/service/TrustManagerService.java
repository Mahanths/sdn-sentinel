package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;

/**
 * Service interface responsible for evaluating, updating, and smoothing endpoint trust,
 * behavior, and risk scores based on ML telemetry and network violations.
 */
public interface TrustManagerService {

    enum HostResolutionStatus {
        RESOLVED,
        MISSING,
        AMBIGUOUS_MULTI_VLAN,
        INVALID_MAC,
        INVALID_VLAN
    }

    final class HostResolutionResult {
        private final HostResolutionStatus status;
        private final HostKey hostKey;
        private final HostSecurityRecord hostRecord;
        private final String message;

        public HostResolutionResult(HostResolutionStatus status, HostKey hostKey,
                                    HostSecurityRecord hostRecord, String message) {
            this.status = status;
            this.hostKey = hostKey;
            this.hostRecord = hostRecord;
            this.message = message;
        }

        public HostResolutionStatus getStatus() { return status; }
        public HostKey getHostKey() { return hostKey; }
        public HostSecurityRecord getHostRecord() { return hostRecord; }
        public String getMessage() { return message; }
    }

    HostSecurityRecord updateScores(String mac, float trustScore, float behaviourScore, float riskScore);

    HostSecurityRecord recordViolation(String mac, String attackType, String severity, String details, float trustImpact);

    boolean isSustainedBoundaryCrossing(HostSecurityRecord record, float threshold, boolean above);

    HostSecurityRecord getHostRecord(String mac);

    default HostResolutionResult resolveHostIdentity(String mac, String vlanId) {
        HostSecurityRecord rec = getHostRecord(mac);
        if (rec == null) {
            return new HostResolutionResult(HostResolutionStatus.MISSING, null, null, "Host resolution failed");
        }
        return new HostResolutionResult(HostResolutionStatus.RESOLVED,
                HostKey.of(rec.getMac(), vlanId != null ? vlanId : "NONE"), rec, null);
    }

    HostSecurityRecord evaluatePredictionAndUpdateTrust(org.sdnsentinel.security.model.PredictionRecord record);

    default HostSecurityRecord evaluatePrediction(org.sdnsentinel.security.model.PredictionRecord record, boolean restOrigin) {
        return evaluatePredictionAndUpdateTrust(record);
    }
}
