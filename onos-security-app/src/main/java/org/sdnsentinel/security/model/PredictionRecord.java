package org.sdnsentinel.security.model;

import org.sdnsentinel.security.rest.dto.PredictionRequestDto;

/**
 * Wraps a raw ML prediction with its processing lifecycle state and structured trust explanation fields.
 */
public class PredictionRecord {

    private final PredictionRequestDto prediction;
    private PredictionStatus status;
    private final long receivedAt;

    // Structured explanation fields
    private float trustPenalty;
    private float trustRecovery;
    private float severityWeight;
    private float confidence;
    private float anomalyScore;
    private float finalTrust;
    private String reason;
    private String rejectionReason;

    public PredictionRecord(PredictionRequestDto prediction) {
        this.prediction = prediction;
        this.status = PredictionStatus.RECEIVED;
        this.receivedAt = System.currentTimeMillis();
    }

    public PredictionRequestDto getPrediction() {
        return prediction;
    }

    public PredictionStatus getStatus() {
        return status;
    }

    public void setStatus(PredictionStatus status) {
        this.status = status;
    }

    public long getReceivedAt() {
        return receivedAt;
    }

    public float getTrustPenalty() {
        return trustPenalty;
    }

    public void setTrustPenalty(float trustPenalty) {
        this.trustPenalty = trustPenalty;
    }

    public float getTrustRecovery() {
        return trustRecovery;
    }

    public void setTrustRecovery(float trustRecovery) {
        this.trustRecovery = trustRecovery;
    }

    public float getSeverityWeight() {
        return severityWeight;
    }

    public void setSeverityWeight(float severityWeight) {
        this.severityWeight = severityWeight;
    }

    public float getConfidence() {
        return confidence;
    }

    public void setConfidence(float confidence) {
        this.confidence = confidence;
    }

    public float getAnomalyScore() {
        return anomalyScore;
    }

    public void setAnomalyScore(float anomalyScore) {
        this.anomalyScore = anomalyScore;
    }

    public float getFinalTrust() {
        return finalTrust;
    }

    public void setFinalTrust(float finalTrust) {
        this.finalTrust = finalTrust;
    }

    public String getReason() {
        return reason;
    }

    public void setReason(String reason) {
        this.reason = reason;
    }

    public String getRejectionReason() {
        return rejectionReason;
    }

    public void setRejectionReason(String rejectionReason) {
        this.rejectionReason = rejectionReason;
    }
}
