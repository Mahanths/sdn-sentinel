package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable domain model representing the exact execution report returned by
 * the DemoExecutionEngine after executing a demonstration scenario.
 */
public final class DemoResult implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String executionId;
    private final String scenarioId;
    private final boolean success;
    private final DemoEvidence evidence;
    private final String message;
    private final long durationMs;

    public DemoResult(String executionId,
                      String scenarioId,
                      boolean success,
                      DemoEvidence evidence,
                      String message,
                      long durationMs) {
        this.executionId = Objects.requireNonNull(executionId, "executionId cannot be null");
        this.scenarioId = Objects.requireNonNull(scenarioId, "scenarioId cannot be null");
        this.success = success;
        this.evidence = evidence;
        this.message = Objects.requireNonNull(message, "message cannot be null");
        this.durationMs = durationMs;
    }

    public String getExecutionId() {
        return executionId;
    }

    public String getScenarioId() {
        return scenarioId;
    }

    public boolean isSuccess() {
        return success;
    }

    public DemoEvidence getEvidence() {
        return evidence;
    }

    public String getMessage() {
        return message;
    }

    public long getDurationMs() {
        return durationMs;
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private String executionId = "";
        private String scenarioId = "";
        private boolean success = true;
        private DemoEvidence evidence = null;
        private String message = "";
        private long durationMs = 0L;

        public Builder executionId(String executionId) {
            this.executionId = executionId;
            return this;
        }

        public Builder scenarioId(String scenarioId) {
            this.scenarioId = scenarioId;
            return this;
        }

        public Builder success(boolean success) {
            this.success = success;
            return this;
        }

        public Builder evidence(DemoEvidence evidence) {
            this.evidence = evidence;
            return this;
        }

        public Builder message(String message) {
            this.message = message;
            return this;
        }

        public Builder durationMs(long durationMs) {
            this.durationMs = durationMs;
            return this;
        }

        public DemoResult build() {
            return new DemoResult(executionId, scenarioId, success, evidence, message, durationMs);
        }
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof DemoResult)) return false;
        DemoResult that = (DemoResult) o;
        return success == that.success &&
                durationMs == that.durationMs &&
                Objects.equals(executionId, that.executionId) &&
                Objects.equals(scenarioId, that.scenarioId) &&
                Objects.equals(evidence, that.evidence) &&
                Objects.equals(message, that.message);
    }

    @Override
    public int hashCode() {
        return Objects.hash(executionId, scenarioId, success, evidence, message, durationMs);
    }

    @Override
    public String toString() {
        return "DemoResult{" +
                "executionId='" + executionId + '\'' +
                ", scenarioId='" + scenarioId + '\'' +
                ", success=" + success +
                ", evidence=" + evidence +
                ", message='" + message + '\'' +
                ", durationMs=" + durationMs +
                '}';
    }
}
