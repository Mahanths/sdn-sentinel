package org.sdnsentinel.security.model;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;

/**
 * Serializable distributed claim lease stored in {@code sdn-sentinel-prediction-claims-v1}
 * and {@code sdn-sentinel-sequence-claims-v1}, plus verified durable Host marker schema v1.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public class PredictionClaimLease {

    public static final String STATE_IN_PROGRESS = "IN_PROGRESS";
    public static final String STATE_APPLIED = "APPLIED";
    public static final String STATE_REJECTED = "REJECTED";

    public static final long DEFAULT_LEASE_DURATION_MS = 15_000L;
    public static final long DEFAULT_MAX_CLOCK_SKEW_MS = 5_000L;
    public static final long REJECTED_RETENTION_CONSENSUS_MS = 86_400_000L;
    public static final long MARKER_PRUNE_CONSENSUS_AGE_MS = 600_000L;
    public static final long MARKER_PRUNE_COMMITTED_TICK_DISTANCE = 512L;
    public static final int SOFT_CONFIRMED_MARKER_TARGET = 512;
    public static final int HARD_MAX_RETAINED_PREDICTION_MARKERS = 1024;

    private String state;
    private String claimToken;
    private long fencingEpoch;
    private String ownerNodeId;
    private String predKey;
    private String mac;
    private String vlanId;
    private String predictionId;
    private String collectorId;
    private Long sequenceNumber;
    private long claimedAtConsensusMs;
    private long claimedCommittedLogicalTick;
    private long lastRenewedConsensusMs;
    private long expiresAtConsensusMs;
    private long committedAtConsensusMs;
    private long committedLogicalTick;
    private long maxClockSkewMs = DEFAULT_MAX_CLOCK_SKEW_MS;
    private long leaseDurationMs = DEFAULT_LEASE_DURATION_MS;
    private Long rejectedUntilConsensusMs;
    private long heartbeatCount;
    private String reason;
    private String rejectionReason;
    private Float finalTrust;

    public PredictionClaimLease() {
    }

    public static boolean isExpired(PredictionClaimLease claim, long nowConsensusMs) {
        if (claim == null) {
            return true;
        }
        return nowConsensusMs >= (claim.expiresAtConsensusMs + claim.maxClockSkewMs);
    }

    /**
     * Evaluates 24-hour consensus-clock TTL expiry for REJECTED entries.
     * Fails closed ({@code false}) whenever ClusterConsensusClock is unavailable or deadline missing.
     */
    public static boolean isRejectedExpired(PredictionClaimLease claim, Long nowConsensusMs) {
        if (nowConsensusMs == null || claim == null
                || claim.rejectedUntilConsensusMs == null || claim.rejectedUntilConsensusMs <= 0L) {
            return false;
        }
        return nowConsensusMs >= claim.rejectedUntilConsensusMs;
    }

    public static boolean isPruneEligible(PredictionClaimLease claim,
                                          DurablePredictionMarker marker,
                                          long nowConsensusMs,
                                          long nowCommittedLogicalTick) {
        if (claim == null || marker == null || !STATE_APPLIED.equals(claim.state)) {
            return false;
        }
        return (nowConsensusMs - claim.committedAtConsensusMs) > MARKER_PRUNE_CONSENSUS_AGE_MS
                && (nowConsensusMs - marker.appliedAtConsensusMs) > MARKER_PRUNE_CONSENSUS_AGE_MS
                && (nowCommittedLogicalTick - claim.committedLogicalTick) >= MARKER_PRUNE_COMMITTED_TICK_DISTANCE;
    }

    public String getState() { return state; }
    public void setState(String state) { this.state = state; }

    public String getClaimToken() { return claimToken; }
    public void setClaimToken(String claimToken) { this.claimToken = claimToken; }

    public long getFencingEpoch() { return fencingEpoch; }
    public void setFencingEpoch(long fencingEpoch) { this.fencingEpoch = fencingEpoch; }

    public String getOwnerNodeId() { return ownerNodeId; }
    public void setOwnerNodeId(String ownerNodeId) { this.ownerNodeId = ownerNodeId; }

    public String getPredKey() { return predKey; }
    public void setPredKey(String predKey) { this.predKey = predKey; }

    public String getMac() { return mac; }
    public void setMac(String mac) { this.mac = mac; }

    public String getVlanId() { return vlanId; }
    public void setVlanId(String vlanId) { this.vlanId = vlanId; }

    public String getPredictionId() { return predictionId; }
    public void setPredictionId(String predictionId) { this.predictionId = predictionId; }

    public String getCollectorId() { return collectorId; }
    public void setCollectorId(String collectorId) { this.collectorId = collectorId; }

    public Long getSequenceNumber() { return sequenceNumber; }
    public void setSequenceNumber(Long sequenceNumber) { this.sequenceNumber = sequenceNumber; }

    public long getClaimedAtConsensusMs() { return claimedAtConsensusMs; }
    public void setClaimedAtConsensusMs(long claimedAtConsensusMs) { this.claimedAtConsensusMs = claimedAtConsensusMs; }

    public long getClaimedCommittedLogicalTick() { return claimedCommittedLogicalTick; }
    public void setClaimedCommittedLogicalTick(long claimedCommittedLogicalTick) {
        this.claimedCommittedLogicalTick = claimedCommittedLogicalTick;
    }

    public long getLastRenewedConsensusMs() { return lastRenewedConsensusMs; }
    public void setLastRenewedConsensusMs(long lastRenewedConsensusMs) {
        this.lastRenewedConsensusMs = lastRenewedConsensusMs;
    }

    public long getExpiresAtConsensusMs() { return expiresAtConsensusMs; }
    public void setExpiresAtConsensusMs(long expiresAtConsensusMs) { this.expiresAtConsensusMs = expiresAtConsensusMs; }

    public long getCommittedAtConsensusMs() { return committedAtConsensusMs; }
    public void setCommittedAtConsensusMs(long committedAtConsensusMs) {
        this.committedAtConsensusMs = committedAtConsensusMs;
    }

    public long getCommittedLogicalTick() { return committedLogicalTick; }
    public void setCommittedLogicalTick(long committedLogicalTick) { this.committedLogicalTick = committedLogicalTick; }

    public long getMaxClockSkewMs() { return maxClockSkewMs; }
    public void setMaxClockSkewMs(long maxClockSkewMs) { this.maxClockSkewMs = maxClockSkewMs; }

    public long getLeaseDurationMs() { return leaseDurationMs; }
    public void setLeaseDurationMs(long leaseDurationMs) { this.leaseDurationMs = leaseDurationMs; }

    public Long getRejectedUntilConsensusMs() { return rejectedUntilConsensusMs; }
    public void setRejectedUntilConsensusMs(Long rejectedUntilConsensusMs) {
        this.rejectedUntilConsensusMs = rejectedUntilConsensusMs;
    }

    public long getHeartbeatCount() { return heartbeatCount; }
    public void setHeartbeatCount(long heartbeatCount) { this.heartbeatCount = heartbeatCount; }

    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }

    public String getRejectionReason() { return rejectionReason; }
    public void setRejectionReason(String rejectionReason) { this.rejectionReason = rejectionReason; }

    public Float getFinalTrust() { return finalTrust; }
    public void setFinalTrust(Float finalTrust) { this.finalTrust = finalTrust; }

    public static final class MarkerVerificationException extends RuntimeException {
        public MarkerVerificationException(String message) {
            super(message);
        }
        public MarkerVerificationException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /**
     * Durable signed host prediction marker persisted inside {@code HostSecurityRecord.appliedMutations}.
     */
    @JsonIgnoreProperties(ignoreUnknown = true)
    public static class DurablePredictionMarker {
        public static final int SCHEMA_VERSION = 1;

        private int schemaVersion = SCHEMA_VERSION;
        private String predKey;
        private String mac;
        private String vlanId;
        private String predictionId;
        private String collectorId;
        private Long sequenceNumber;
        private long fencingEpoch;
        private String claimToken;
        private int predictedClass;
        private double confidence;
        private double severity;
        private float previousTrust;
        private float finalTrust;
        private long appliedAtConsensusMs;
        private long appliedLogicalTick;
        private long recordTimestampMs;
        private String sha256;

        public DurablePredictionMarker() {
        }

        public DurablePredictionMarker(String predKey, String mac, String vlanId, String predictionId,
                                       String collectorId, Long sequenceNumber, long fencingEpoch, String claimToken,
                                       int predictedClass, double confidence, double severity,
                                       float previousTrust, float finalTrust,
                                       long appliedAtConsensusMs, long appliedLogicalTick, long recordTimestampMs) {
            this.schemaVersion = SCHEMA_VERSION;
            this.predKey = predKey;
            this.mac = mac;
            this.vlanId = vlanId;
            this.predictionId = predictionId;
            this.collectorId = collectorId;
            this.sequenceNumber = sequenceNumber;
            this.fencingEpoch = fencingEpoch;
            this.claimToken = claimToken;
            this.predictedClass = predictedClass;
            this.confidence = confidence;
            this.severity = severity;
            this.previousTrust = previousTrust;
            this.finalTrust = finalTrust;
            this.appliedAtConsensusMs = appliedAtConsensusMs;
            this.appliedLogicalTick = appliedLogicalTick;
            this.recordTimestampMs = recordTimestampMs;
            this.sha256 = computeCanonicalSha256();
        }

        public String computeCanonicalSha256() {
            String preimage = "SDN-SENTINEL-PRED-MARKER-V1|"
                    + schemaVersion + "|"
                    + nullToEmpty(predKey) + "|"
                    + nullToEmpty(mac) + "|"
                    + nullToEmpty(vlanId) + "|"
                    + nullToEmpty(predictionId) + "|"
                    + nullToEmpty(collectorId) + "|"
                    + (sequenceNumber == null ? "" : Long.toString(sequenceNumber)) + "|"
                    + fencingEpoch + "|"
                    + nullToEmpty(claimToken) + "|"
                    + predictedClass + "|"
                    + Double.toString(confidence) + "|"
                    + Double.toString(severity) + "|"
                    + Float.toString(previousTrust) + "|"
                    + Float.toString(finalTrust) + "|"
                    + appliedAtConsensusMs + "|"
                    + appliedLogicalTick + "|"
                    + recordTimestampMs;
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] digest = md.digest(preimage.getBytes(StandardCharsets.UTF_8));
                StringBuilder hex = new StringBuilder(64);
                for (byte b : digest) {
                    hex.append(String.format("%02x", b));
                }
                return hex.toString();
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 unavailable", e);
            }
        }

        public byte[] encodeSignedBytes(ObjectMapper mapper) throws Exception {
            if (this.sha256 == null || this.sha256.isEmpty()) {
                this.sha256 = computeCanonicalSha256();
            }
            return mapper.writeValueAsString(this).getBytes(StandardCharsets.UTF_8);
        }

        public static DurablePredictionMarker parseAndVerify(ObjectMapper mapper,
                                                             HostKey expectedHostKey,
                                                             String expectedPredKey,
                                                             byte[] rawBytes) {
            if (rawBytes == null || rawBytes.length == 0) {
                throw new MarkerVerificationException("Empty marker payload");
            }
            if (expectedHostKey == null || expectedPredKey == null || expectedPredKey.isEmpty()) {
                throw new MarkerVerificationException("Missing expected marker binding");
            }
            DurablePredictionMarker parsed;
            try {
                parsed = mapper.readValue(new String(rawBytes, StandardCharsets.UTF_8), DurablePredictionMarker.class);
            } catch (Exception e) {
                throw new MarkerVerificationException("Corrupted marker JSON payload", e);
            }
            if (parsed == null || parsed.schemaVersion != SCHEMA_VERSION) {
                throw new MarkerVerificationException("Unsupported marker schemaVersion");
            }
            if (!Objects.equals(expectedHostKey.getMacAddress(), parsed.mac)
                    || !Objects.equals(expectedHostKey.getVlanId(), parsed.vlanId)
                    || !Objects.equals(expectedPredKey, parsed.predKey)) {
                throw new MarkerVerificationException("Marker identity binding mismatch");
            }
            if (parsed.fencingEpoch <= 0L || parsed.claimToken == null || parsed.claimToken.trim().isEmpty()) {
                throw new MarkerVerificationException("Marker missing fencing metadata");
            }
            String expectedSha = parsed.computeCanonicalSha256();
            if (parsed.sha256 == null || !MessageDigest.isEqual(
                    expectedSha.getBytes(StandardCharsets.UTF_8),
                    parsed.sha256.getBytes(StandardCharsets.UTF_8))) {
                throw new MarkerVerificationException("Marker SHA-256 verification failed");
            }
            return parsed;
        }

        private static String nullToEmpty(String v) {
            return v == null ? "" : v;
        }

        public int getSchemaVersion() { return schemaVersion; }
        public void setSchemaVersion(int schemaVersion) { this.schemaVersion = schemaVersion; }

        public String getPredKey() { return predKey; }
        public void setPredKey(String predKey) { this.predKey = predKey; }

        public String getMac() { return mac; }
        public void setMac(String mac) { this.mac = mac; }

        public String getVlanId() { return vlanId; }
        public void setVlanId(String vlanId) { this.vlanId = vlanId; }

        public String getPredictionId() { return predictionId; }
        public void setPredictionId(String predictionId) { this.predictionId = predictionId; }

        public String getCollectorId() { return collectorId; }
        public void setCollectorId(String collectorId) { this.collectorId = collectorId; }

        public Long getSequenceNumber() { return sequenceNumber; }
        public void setSequenceNumber(Long sequenceNumber) { this.sequenceNumber = sequenceNumber; }

        public long getFencingEpoch() { return fencingEpoch; }
        public void setFencingEpoch(long fencingEpoch) { this.fencingEpoch = fencingEpoch; }

        public String getClaimToken() { return claimToken; }
        public void setClaimToken(String claimToken) { this.claimToken = claimToken; }

        public int getPredictedClass() { return predictedClass; }
        public void setPredictedClass(int predictedClass) { this.predictedClass = predictedClass; }

        public double getConfidence() { return confidence; }
        public void setConfidence(double confidence) { this.confidence = confidence; }

        public double getSeverity() { return severity; }
        public void setSeverity(double severity) { this.severity = severity; }

        public float getPreviousTrust() { return previousTrust; }
        public void setPreviousTrust(float previousTrust) { this.previousTrust = previousTrust; }

        public float getFinalTrust() { return finalTrust; }
        public void setFinalTrust(float finalTrust) { this.finalTrust = finalTrust; }

        public long getAppliedAtConsensusMs() { return appliedAtConsensusMs; }
        public void setAppliedAtConsensusMs(long appliedAtConsensusMs) { this.appliedAtConsensusMs = appliedAtConsensusMs; }

        public long getAppliedLogicalTick() { return appliedLogicalTick; }
        public void setAppliedLogicalTick(long appliedLogicalTick) { this.appliedLogicalTick = appliedLogicalTick; }

        public long getRecordTimestampMs() { return recordTimestampMs; }
        public void setRecordTimestampMs(long recordTimestampMs) { this.recordTimestampMs = recordTimestampMs; }

        public String getSha256() { return sha256; }
        public void setSha256(String sha256) { this.sha256 = sha256; }
    }
}

