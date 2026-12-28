package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;
import java.util.UUID;

import org.sdnsentinel.security.model.telemetry.TransactionTimingMetrics;
import org.sdnsentinel.security.telemetry.TimingRecorder;

/**
 * Immutable transaction envelope containing exact endpoint state, policy target,
 * correlation IDs, and lifecycle state during Stage 5 enforcement.
 * To transition states during execution, use {@link #withState(EnforcementState)} or {@link #withRetry(int, String)}.
 */
public final class EnforcementContext implements Serializable, TimingRecorder.TelemetryCarrier {
    private static final long serialVersionUID = 1L;

    private final String executionId;
    private final String correlationId;
    private final HostSecurityRecord host;
    private final PolicyDecision decision;
    private final String deviceId;
    private final long timestamp;
    private final int retryCount;
    private final EnforcementState state;
    private final String lastError;
    private final transient TransactionTimingMetrics.Builder telemetryBuilder;

    public EnforcementContext(String executionId, String correlationId, HostSecurityRecord host,
                              PolicyDecision decision, String deviceId, long timestamp,
                              int retryCount, EnforcementState state, String lastError,
                              TransactionTimingMetrics.Builder telemetryBuilder) {
        this.executionId = executionId != null ? executionId : UUID.randomUUID().toString();
        this.correlationId = correlationId != null ? correlationId : UUID.randomUUID().toString();
        this.host = host;
        this.decision = decision;
        this.deviceId = deviceId;
        this.timestamp = timestamp > 0 ? timestamp : System.currentTimeMillis();
        this.retryCount = Math.max(0, retryCount);
        this.state = state != null ? state : EnforcementState.NEW;
        this.lastError = lastError;
        this.telemetryBuilder = telemetryBuilder;
    }

    public static EnforcementContext create(HostSecurityRecord host, PolicyDecision decision, String correlationId) {
        String deviceId = (host != null && host.getSwitchId() != null && !"Unknown".equals(host.getSwitchId())) ? host.getSwitchId() : "of:0000000000000001";
        return new EnforcementContext(
                UUID.randomUUID().toString(),
                correlationId,
                host,
                decision,
                deviceId,
                System.currentTimeMillis(),
                0,
                EnforcementState.NEW,
                null,
                null
        );
    }

    public EnforcementContext withState(EnforcementState newState) {
        return new EnforcementContext(executionId, correlationId, host, decision, deviceId, timestamp, retryCount, newState, lastError, telemetryBuilder);
    }

    public EnforcementContext withStateAndError(EnforcementState newState, String error) {
        return new EnforcementContext(executionId, correlationId, host, decision, deviceId, timestamp, retryCount, newState, error, telemetryBuilder);
    }

    public EnforcementContext withRetry(int newRetryCount, String error) {
        return new EnforcementContext(executionId, correlationId, host, decision, deviceId, timestamp, newRetryCount, EnforcementState.RETRYING, error, telemetryBuilder);
    }

    public EnforcementContext withTelemetry(TransactionTimingMetrics.Builder builder) {
        return new EnforcementContext(executionId, correlationId, host, decision, deviceId, timestamp, retryCount, state, lastError, builder);
    }

    @Override
    public TransactionTimingMetrics.Builder getTimingBuilder() {
        return telemetryBuilder;
    }

    public String getExecutionId() { return executionId; }
    public String getCorrelationId() { return correlationId; }
    public HostSecurityRecord getHost() { return host; }
    public PolicyDecision getDecision() { return decision; }
    public String getDeviceId() { return deviceId; }
    public long getTimestamp() { return timestamp; }
    public int getRetryCount() { return retryCount; }
    public EnforcementState getState() { return state; }
    public String getLastError() { return lastError; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        EnforcementContext that = (EnforcementContext) o;
        return timestamp == that.timestamp &&
               retryCount == that.retryCount &&
               Objects.equals(executionId, that.executionId) &&
               Objects.equals(correlationId, that.correlationId) &&
               Objects.equals(deviceId, that.deviceId) &&
               state == that.state;
    }

    @Override
    public int hashCode() {
        return Objects.hash(executionId, correlationId, deviceId, timestamp, retryCount, state);
    }

    @Override
    public String toString() {
        return "EnforcementContext{" +
               "execId='" + executionId + '\'' +
               ", corId='" + correlationId + '\'' +
               ", mac=" + (host != null ? host.getMac() : "null") +
               ", policy=" + (decision != null ? decision.getPolicyId() : "null") +
               ", state=" + state +
               ", retry=" + retryCount +
               (lastError != null ? ", err='" + lastError + '\'' : "") +
               '}';
    }
}
