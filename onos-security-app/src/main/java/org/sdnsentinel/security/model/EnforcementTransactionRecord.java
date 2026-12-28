package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

import org.sdnsentinel.security.model.telemetry.TransactionTimingMetrics;
import org.sdnsentinel.security.telemetry.TimingRecorder;

/**
 * Immutable append-only transaction record for Stage 5+ Enforcement Kernel (`Rule 4` & `Directive Refinement 4`).
 * Captures execution ID, correlation ID, state transition history, timing durations, retry counts, and exact verification results.
 */
public final class EnforcementTransactionRecord implements Serializable, TimingRecorder.TelemetryCarrier {

    private static final long serialVersionUID = 1L;

    private final String executionId;
    private final String correlationId;
    private final String hostMac;
    private final String policyId;
    private final ActionProfile actionProfile;
    private final MeterProfile meterProfile;
    private final EnforcementState currentState;
    private final EnforcementState previousState;
    private final long transitionTime;
    private final String reason;
    private final int retryCount;
    private final long durationMs;
    private final String verificationResult;
    private final String rollbackResult;
    
    // Telemetry carrier state
    private final transient TransactionTimingMetrics.Builder timingBuilder;
    private final TransactionTimingMetrics finalMetrics;

    public EnforcementTransactionRecord(String executionId,
                                        String correlationId,
                                        String hostMac,
                                        String policyId,
                                        ActionProfile actionProfile,
                                        MeterProfile meterProfile,
                                        EnforcementState currentState,
                                        EnforcementState previousState,
                                        long transitionTime,
                                        String reason,
                                        int retryCount,
                                        long durationMs,
                                        String verificationResult,
                                        String rollbackResult,
                                        TransactionTimingMetrics.Builder timingBuilder,
                                        TransactionTimingMetrics finalMetrics) {
        this.executionId = Objects.requireNonNull(executionId, "executionId cannot be null");
        this.correlationId = correlationId != null ? correlationId : executionId;
        this.hostMac = Objects.requireNonNull(hostMac, "hostMac cannot be null");
        this.policyId = policyId != null ? policyId : "NONE";
        this.actionProfile = actionProfile != null ? actionProfile : ActionProfile.ALLOW_NORMAL;
        this.meterProfile = meterProfile;
        this.currentState = Objects.requireNonNull(currentState, "currentState cannot be null");
        this.previousState = previousState != null ? previousState : EnforcementState.NEW;
        this.transitionTime = transitionTime > 0 ? transitionTime : System.currentTimeMillis();
        this.reason = reason != null ? reason : "Normal transition";
        this.retryCount = retryCount >= 0 ? retryCount : 0;
        this.durationMs = durationMs >= 0 ? durationMs : 0;
        this.verificationResult = verificationResult != null ? verificationResult : "PENDING";
        this.rollbackResult = rollbackResult != null ? rollbackResult : "NONE";
        this.timingBuilder = timingBuilder;
        this.finalMetrics = finalMetrics;
    }

    public static EnforcementTransactionRecord initial(String executionId, String correlationId, String hostMac, String policyId, ActionProfile actionProfile, MeterProfile meterProfile) {
        TransactionTimingMetrics.Builder tb = TransactionTimingMetrics.builder()
                .executionId(executionId)
                .correlationId(correlationId)
                .host(hostMac);
        
        return new EnforcementTransactionRecord(
                executionId, correlationId, hostMac, policyId, actionProfile, meterProfile,
                EnforcementState.NEW, EnforcementState.NEW, System.currentTimeMillis(),
                "Initialized enforcement transaction", 0, 0, "PENDING", "NONE",
                tb, null
        );
    }

    public EnforcementTransactionRecord transitionTo(EnforcementState newState) {
        return transitionTo(newState, this.reason, this.retryCount, 0, this.verificationResult, this.rollbackResult);
    }

    public EnforcementTransactionRecord transitionTo(EnforcementState newState, String newReason) {
        return transitionTo(newState, newReason, this.retryCount, 0, this.verificationResult, this.rollbackResult);
    }

    public EnforcementTransactionRecord transitionTo(EnforcementState newState, String newReason, int newRetryCount, long startTimestamp, String newVerificationResult, String newRollbackResult) {
        long now = System.currentTimeMillis();
        long newDuration = startTimestamp > 0 ? (now - startTimestamp) : this.durationMs;
        return new EnforcementTransactionRecord(
                this.executionId,
                this.correlationId,
                this.hostMac,
                this.policyId,
                this.actionProfile,
                this.meterProfile,
                newState,
                this.currentState,
                now,
                newReason != null ? newReason : this.reason,
                newRetryCount,
                newDuration,
                newVerificationResult != null ? newVerificationResult : this.verificationResult,
                newRollbackResult != null ? newRollbackResult : this.rollbackResult,
                newState.isTerminal() ? null : this.timingBuilder,
                newState.isTerminal() && this.timingBuilder != null ? this.timingBuilder.build() : this.finalMetrics
        );
    }

    public EnforcementTransactionRecord withTransitionTime(long newTransitionTime) {
        return new EnforcementTransactionRecord(
                this.executionId,
                this.correlationId,
                this.hostMac,
                this.policyId,
                this.actionProfile,
                this.meterProfile,
                this.currentState,
                this.previousState,
                newTransitionTime,
                this.reason,
                this.retryCount,
                this.durationMs,
                this.verificationResult,
                this.rollbackResult,
                this.timingBuilder,
                this.finalMetrics
        );
    }

    @Override
    public TransactionTimingMetrics.Builder getTimingBuilder() {
        return this.timingBuilder;
    }
    
    public TransactionTimingMetrics getFinalMetrics() {
        return this.finalMetrics;
    }

    public String getExecutionId() { return executionId; }
    public String getTransactionId() { return executionId; }
    public String getCorrelationId() { return correlationId; }
    public String getHostMac() { return hostMac; }
    public String getPolicyId() { return policyId; }
    public ActionProfile getActionProfile() { return actionProfile; }
    public MeterProfile getMeterProfile() { return meterProfile; }
    public EnforcementState getCurrentState() { return currentState; }
    public EnforcementState getPreviousState() { return previousState; }
    public long getTransitionTime() { return transitionTime; }
    public String getReason() { return reason; }
    public int getRetryCount() { return retryCount; }
    public long getDurationMs() { return durationMs; }
    public String getVerificationResult() { return verificationResult; }
    public String getRollbackResult() { return rollbackResult; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        EnforcementTransactionRecord that = (EnforcementTransactionRecord) o;
        return transitionTime == that.transitionTime &&
                retryCount == that.retryCount &&
                durationMs == that.durationMs &&
                executionId.equals(that.executionId) &&
                currentState == that.currentState &&
                previousState == that.previousState;
    }

    @Override
    public int hashCode() {
        return Objects.hash(executionId, currentState, previousState, transitionTime, retryCount);
    }

    @Override
    public String toString() {
        return String.format("EnforcementTransactionRecord{execId='%s', mac='%s', %s -> %s, duration=%dms, retries=%d, reason='%s'}",
                executionId, hostMac, previousState, currentState, durationMs, retryCount, reason);
    }
}
