package org.sdnsentinel.security.model.telemetry;

import java.io.Serializable;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/**
 * Phase 11: End-to-End Pipeline Telemetry.
 * Immutable DTO capturing exact System.nanoTime() timestamps and ML metadata placeholders.
 */
public final class TransactionTimingMetrics implements Serializable {

    private static final long serialVersionUID = 1L;

    // Core Identifiers & Context
    private final int telemetryVersion;
    private final String executionId;
    private final String transactionId;
    private final String correlationId;
    private final String host;
    private final String threadName;
    private final int queueLengthWhenEntered;
    private final TransactionOutcome outcome;

    // Granular Pipeline Timestamps (nanoseconds)
    private final long restReceivedAt;
    private final long dtoValidatedAt;
    private final long commandCreatedAt;
    private final long lockWaitBeginAt;
    private final long lockAcquiredAt;
    private final long transactionCreatedAt;
    private final long policyEvaluationBeginAt;
    private final long executionPlanBeginAt;
    private final long flowBuildBeginAt;
    private final long flowSubmissionBeginAt;
    private final long flowSubmissionCompleteAt;
    private final long verificationBeginAt;
    private final long verificationCompleteAt;
    private final long rollbackBeginAt;
    private final long rollbackCompleteAt;
    private final long cleanupBeginAt;
    private final long cleanupCompleteAt;
    private final long failureAt;

    // Retry Metrics
    private final int verificationRetryCount;
    private final List<Long> retryDurationsNs;

    // Phase 12 (ML) Forward Compatibility Fields
    private final Long featureExtractionNs;
    private final Long anomalyDetectionNs;
    private final Long classificationNs;
    private final Long trustEvaluationNs;
    private final Double anomalyScore;
    private final String classification;
    private final Double confidence;
    private final Double trustBefore;
    private final Double trustAfter;
    private final Double trustDelta;
    private final String selectedPolicy;
    private final String enforcementDecision;
    private final String modelVersion;
    private final String featureVectorHash;

    private TransactionTimingMetrics(Builder builder) {
        this.telemetryVersion = 1;
        this.executionId = builder.executionId;
        this.transactionId = builder.transactionId;
        this.correlationId = builder.correlationId;
        this.host = builder.host;
        this.threadName = builder.threadName;
        this.queueLengthWhenEntered = builder.queueLengthWhenEntered;
        this.outcome = builder.outcome;

        this.restReceivedAt = builder.restReceivedAt;
        this.dtoValidatedAt = builder.dtoValidatedAt;
        this.commandCreatedAt = builder.commandCreatedAt;
        this.lockWaitBeginAt = builder.lockWaitBeginAt;
        this.lockAcquiredAt = builder.lockAcquiredAt;
        this.transactionCreatedAt = builder.transactionCreatedAt;
        this.policyEvaluationBeginAt = builder.policyEvaluationBeginAt;
        this.executionPlanBeginAt = builder.executionPlanBeginAt;
        this.flowBuildBeginAt = builder.flowBuildBeginAt;
        this.flowSubmissionBeginAt = builder.flowSubmissionBeginAt;
        this.flowSubmissionCompleteAt = builder.flowSubmissionCompleteAt;
        this.verificationBeginAt = builder.verificationBeginAt;
        this.verificationCompleteAt = builder.verificationCompleteAt;
        this.rollbackBeginAt = builder.rollbackBeginAt;
        this.rollbackCompleteAt = builder.rollbackCompleteAt;
        this.cleanupBeginAt = builder.cleanupBeginAt;
        this.cleanupCompleteAt = builder.cleanupCompleteAt;
        this.failureAt = builder.failureAt;

        this.verificationRetryCount = builder.verificationRetryCount;
        this.retryDurationsNs = Collections.unmodifiableList(new ArrayList<>(builder.retryDurationsNs));

        this.featureExtractionNs = builder.featureExtractionNs;
        this.anomalyDetectionNs = builder.anomalyDetectionNs;
        this.classificationNs = builder.classificationNs;
        this.trustEvaluationNs = builder.trustEvaluationNs;
        this.anomalyScore = builder.anomalyScore;
        this.classification = builder.classification;
        this.confidence = builder.confidence;
        this.trustBefore = builder.trustBefore;
        this.trustAfter = builder.trustAfter;
        this.trustDelta = builder.trustDelta;
        this.selectedPolicy = builder.selectedPolicy;
        this.enforcementDecision = builder.enforcementDecision;
        this.modelVersion = builder.modelVersion;
        this.featureVectorHash = builder.featureVectorHash;
    }

    public static Builder builder() {
        return new Builder();
    }

    // Getters for Identifiers
    public int getTelemetryVersion() { return telemetryVersion; }
    public String getExecutionId() { return executionId; }
    public String getTransactionId() { return transactionId; }
    public String getCorrelationId() { return correlationId; }
    public String getHost() { return host; }
    public String getThreadName() { return threadName; }
    public int getQueueLengthWhenEntered() { return queueLengthWhenEntered; }
    public TransactionOutcome getOutcome() { return outcome; }

    // Computed Durations (in milliseconds)
    public double getLockWaitMs() { return toMs(lockAcquiredAt - lockWaitBeginAt); }
    
    public double getExecutionMs() {
        long endNs = Math.max(verificationCompleteAt, Math.max(rollbackCompleteAt, failureAt));
        if (endNs <= 0) endNs = cleanupCompleteAt > 0 ? cleanupCompleteAt : flowSubmissionCompleteAt;
        if (endNs <= 0) return 0.0;
        long startNs = lockAcquiredAt > 0 ? lockAcquiredAt : policyEvaluationBeginAt;
        if (startNs <= 0) return 0.0;
        return toMs(endNs - startNs);
    }
    
    public double getTotalMs() {
        long endNs = Math.max(verificationCompleteAt, Math.max(rollbackCompleteAt, failureAt));
        if (endNs <= 0) endNs = cleanupCompleteAt > 0 ? cleanupCompleteAt : flowSubmissionCompleteAt;
        if (endNs <= 0) return 0.0;
        long startNs = restReceivedAt > 0 ? restReceivedAt : (lockWaitBeginAt > 0 ? lockWaitBeginAt : transactionCreatedAt);
        if (startNs <= 0) return 0.0;
        return toMs(endNs - startNs);
    }
    
    public double getPolicyMs() {
        long endNs = cleanupBeginAt > 0 ? cleanupBeginAt : (flowBuildBeginAt > 0 ? flowBuildBeginAt : executionPlanBeginAt);
        if (endNs <= 0 || policyEvaluationBeginAt <= 0) return 0.0;
        return toMs(endNs - policyEvaluationBeginAt);
    }
    public double getFlowBuildMs() { return toMs(flowSubmissionBeginAt - flowBuildBeginAt); }
    public double getFlowSubmitMs() { return toMs(flowSubmissionCompleteAt - flowSubmissionBeginAt); }
    public double getVerificationMs() { return toMs(verificationCompleteAt - verificationBeginAt); }
    public double getCleanupMs() { return toMs(cleanupCompleteAt - cleanupBeginAt); }
    public double getRollbackMs() { return toMs(rollbackCompleteAt - rollbackBeginAt); }

    public int getVerificationRetryCount() { return verificationRetryCount; }
    public List<Long> getRetryDurationsNs() { return retryDurationsNs; }

    // Phase 12 Forward Compatibility Getters
    public Long getFeatureExtractionNs() { return featureExtractionNs; }
    public Long getAnomalyDetectionNs() { return anomalyDetectionNs; }
    public Long getClassificationNs() { return classificationNs; }
    public Long getTrustEvaluationNs() { return trustEvaluationNs; }
    public Double getAnomalyScore() { return anomalyScore; }
    public String getClassification() { return classification; }
    public Double getConfidence() { return confidence; }
    public Double getTrustBefore() { return trustBefore; }
    public Double getTrustAfter() { return trustAfter; }
    public Double getTrustDelta() { return trustDelta; }
    public String getSelectedPolicy() { return selectedPolicy; }
    public String getEnforcementDecision() { return enforcementDecision; }
    public String getModelVersion() { return modelVersion; }
    public String getFeatureVectorHash() { return featureVectorHash; }

    private double toMs(long nanos) {
        if (nanos <= 0) return 0.0;
        return nanos / 1_000_000.0;
    }

    public static class Builder {
        private String executionId;
        private String transactionId;
        private String correlationId;
        private String host;
        private String threadName;
        private int queueLengthWhenEntered;
        private TransactionOutcome outcome;

        private long restReceivedAt;
        private long dtoValidatedAt;
        private long commandCreatedAt;
        private long lockWaitBeginAt;
        private long lockAcquiredAt;
        private long transactionCreatedAt;
        private long policyEvaluationBeginAt;
        private long executionPlanBeginAt;
        private long flowBuildBeginAt;
        private long flowSubmissionBeginAt;
        private long flowSubmissionCompleteAt;
        private long verificationBeginAt;
        private long verificationCompleteAt;
        private long rollbackBeginAt;
        private long rollbackCompleteAt;
        private long cleanupBeginAt;
        private long cleanupCompleteAt;
        private long failureAt;

        private int verificationRetryCount;
        private final List<Long> retryDurationsNs = new ArrayList<>();

        private Long featureExtractionNs;
        private Long anomalyDetectionNs;
        private Long classificationNs;
        private Long trustEvaluationNs;
        private Double anomalyScore;
        private String classification;
        private Double confidence;
        private Double trustBefore;
        private Double trustAfter;
        private Double trustDelta;
        private String selectedPolicy;
        private String enforcementDecision;
        private String modelVersion;
        private String featureVectorHash;

        public Builder executionId(String executionId) { this.executionId = executionId; return this; }
        public Builder transactionId(String transactionId) { this.transactionId = transactionId; return this; }
        public Builder correlationId(String correlationId) { this.correlationId = correlationId; return this; }
        public Builder host(String host) { this.host = host; return this; }
        public Builder threadName(String threadName) { this.threadName = threadName; return this; }
        public Builder queueLengthWhenEntered(int queueLengthWhenEntered) { this.queueLengthWhenEntered = queueLengthWhenEntered; return this; }
        public Builder outcome(TransactionOutcome outcome) { this.outcome = outcome; return this; }

        public Builder markRestReceived() { this.restReceivedAt = System.nanoTime(); return this; }
        public Builder markDtoValidated() { this.dtoValidatedAt = System.nanoTime(); return this; }
        public Builder markCommandCreated() { this.commandCreatedAt = System.nanoTime(); return this; }
        public Builder markLockWaitBegin() { this.lockWaitBeginAt = System.nanoTime(); return this; }
        public Builder markLockAcquired() { this.lockAcquiredAt = System.nanoTime(); return this; }
        public Builder markTransactionCreated() { this.transactionCreatedAt = System.nanoTime(); return this; }
        public Builder markPolicyEvaluationBegin() { this.policyEvaluationBeginAt = System.nanoTime(); return this; }
        public Builder markExecutionPlanBegin() { this.executionPlanBeginAt = System.nanoTime(); return this; }
        public Builder markFlowBuildBegin() { this.flowBuildBeginAt = System.nanoTime(); return this; }
        public Builder markFlowSubmissionBegin() { this.flowSubmissionBeginAt = System.nanoTime(); return this; }
        public Builder markFlowSubmissionComplete() { this.flowSubmissionCompleteAt = System.nanoTime(); return this; }
        public Builder markVerificationBegin() { this.verificationBeginAt = System.nanoTime(); return this; }
        public Builder markVerificationComplete() { this.verificationCompleteAt = System.nanoTime(); return this; }
        public Builder markRollbackBegin() { this.rollbackBeginAt = System.nanoTime(); return this; }
        public Builder markRollbackComplete() { this.rollbackCompleteAt = System.nanoTime(); return this; }
        public Builder markCleanupBegin() { this.cleanupBeginAt = System.nanoTime(); return this; }
        public Builder markCleanupComplete() { this.cleanupCompleteAt = System.nanoTime(); return this; }
        public Builder markFailure() { this.failureAt = System.nanoTime(); return this; }

        public Builder addVerificationRetry(long durationNs) {
            this.verificationRetryCount++;
            this.retryDurationsNs.add(durationNs);
            return this;
        }

        // ML Setters
        public Builder featureExtractionNs(Long v) { this.featureExtractionNs = v; return this; }
        public Builder anomalyDetectionNs(Long v) { this.anomalyDetectionNs = v; return this; }
        public Builder classificationNs(Long v) { this.classificationNs = v; return this; }
        public Builder trustEvaluationNs(Long v) { this.trustEvaluationNs = v; return this; }
        public Builder anomalyScore(Double v) { this.anomalyScore = v; return this; }
        public Builder classification(String v) { this.classification = v; return this; }
        public Builder confidence(Double v) { this.confidence = v; return this; }
        public Builder trustBefore(Double v) { this.trustBefore = v; return this; }
        public Builder trustAfter(Double v) { this.trustAfter = v; return this; }
        public Builder trustDelta(Double v) { this.trustDelta = v; return this; }
        public Builder selectedPolicy(String v) { this.selectedPolicy = v; return this; }
        public Builder enforcementDecision(String v) { this.enforcementDecision = v; return this; }
        public Builder modelVersion(String v) { this.modelVersion = v; return this; }
        public Builder featureVectorHash(String v) { this.featureVectorHash = v; return this; }

        public TransactionTimingMetrics build() {
            return new TransactionTimingMetrics(this);
        }
    }
}
