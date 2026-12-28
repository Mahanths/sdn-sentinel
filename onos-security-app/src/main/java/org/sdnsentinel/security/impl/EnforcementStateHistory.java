package org.sdnsentinel.security.impl;

import org.sdnsentinel.security.model.EnforcementState;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable ledger record representing a deterministic state transition within the Stage 5
 * 11-stage enforcement kernel (`Rule 7` & `ADR-004`).
 */
public final class EnforcementStateHistory implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String executionId;
    private final EnforcementState fromState;
    private final EnforcementState toState;
    private final long timestamp;
    private final String reason;

    public EnforcementStateHistory(String executionId, EnforcementState fromState, EnforcementState toState, long timestamp, String reason) {
        this.executionId = Objects.requireNonNull(executionId, "executionId cannot be null");
        this.fromState = fromState != null ? fromState : EnforcementState.NEW;
        this.toState = Objects.requireNonNull(toState, "toState cannot be null");
        this.timestamp = timestamp > 0 ? timestamp : System.currentTimeMillis();
        this.reason = reason != null ? reason : "";
    }

    public static EnforcementStateHistory record(String executionId, EnforcementState fromState, EnforcementState toState, String reason) {
        return new EnforcementStateHistory(executionId, fromState, toState, System.currentTimeMillis(), reason);
    }

    public String getExecutionId() { return executionId; }
    public EnforcementState getFromState() { return fromState; }
    public EnforcementState getToState() { return toState; }
    public long getTimestamp() { return timestamp; }
    public String getReason() { return reason; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        EnforcementStateHistory that = (EnforcementStateHistory) o;
        return timestamp == that.timestamp &&
               Objects.equals(executionId, that.executionId) &&
               fromState == that.fromState &&
               toState == that.toState;
    }

    @Override
    public int hashCode() {
        return Objects.hash(executionId, fromState, toState, timestamp);
    }

    @Override
    public String toString() {
        return String.format("EnforcementStateHistory{exec='%s', transition=%s -> %s, ts=%d, reason='%s'}",
                executionId, fromState, toState, timestamp, reason);
    }
}
