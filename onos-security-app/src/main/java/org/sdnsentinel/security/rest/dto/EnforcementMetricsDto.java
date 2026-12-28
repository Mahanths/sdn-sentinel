package org.sdnsentinel.security.rest.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import org.sdnsentinel.security.service.EnforcementMetricsRegistry;

/**
 * Immutable JSON transfer object representing a snapshot of the telemetry metrics registry.
 */
public final class EnforcementMetricsDto {

    @JsonProperty("activeTransactions")
    private final int activeTransactions;

    @JsonProperty("successfulTransactions")
    private final long successfulTransactions;

    @JsonProperty("failedTransactions")
    private final long failedTransactions;

    @JsonProperty("rollbackCount")
    private final long rollbackCount;

    @JsonProperty("retryCount")
    private final long retryCount;

    @JsonProperty("queueDepth")
    private final int queueDepth;

    @JsonProperty("averageCompileTimeMs")
    private final double averageCompileTimeMs;

    @JsonProperty("averageInstallTimeMs")
    private final double averageInstallTimeMs;

    @JsonProperty("averageVerifyTimeMs")
    private final double averageVerifyTimeMs;

    @JsonProperty("averageRollbackTimeMs")
    private final double averageRollbackTimeMs;

    @JsonProperty("totalExecutions")
    private final long totalExecutions;

    @JsonProperty("controllerRecoveryCount")
    private final long controllerRecoveryCount;

    public EnforcementMetricsDto(EnforcementMetricsRegistry registry) {
        if (registry != null) {
            this.activeTransactions = registry.getActiveTransactions();
            this.successfulTransactions = registry.getSuccessfulTransactions();
            this.failedTransactions = registry.getFailedTransactions();
            this.rollbackCount = registry.getRollbackCount();
            this.retryCount = registry.getRetryCount();
            this.queueDepth = registry.getQueueDepth();
            this.averageCompileTimeMs = registry.getAverageCompileTimeMs();
            this.averageInstallTimeMs = registry.getAverageInstallTimeMs();
            this.averageVerifyTimeMs = registry.getAverageVerifyTimeMs();
            this.averageRollbackTimeMs = registry.getAverageRollbackTimeMs();
            this.totalExecutions = registry.getTotalExecutions();
            this.controllerRecoveryCount = registry.getControllerRecoveryCount();
        } else {
            this.activeTransactions = 0;
            this.successfulTransactions = 0;
            this.failedTransactions = 0;
            this.rollbackCount = 0;
            this.retryCount = 0;
            this.queueDepth = 0;
            this.averageCompileTimeMs = 0.0;
            this.averageInstallTimeMs = 0.0;
            this.averageVerifyTimeMs = 0.0;
            this.averageRollbackTimeMs = 0.0;
            this.totalExecutions = 0;
            this.controllerRecoveryCount = 0;
        }
    }

    // Getters for Jackson serialization
    public int getActiveTransactions() { return activeTransactions; }
    public long getSuccessfulTransactions() { return successfulTransactions; }
    public long getFailedTransactions() { return failedTransactions; }
    public long getRollbackCount() { return rollbackCount; }
    public long getRetryCount() { return retryCount; }
    public int getQueueDepth() { return queueDepth; }
    public double getAverageCompileTimeMs() { return averageCompileTimeMs; }
    public double getAverageInstallTimeMs() { return averageInstallTimeMs; }
    public double getAverageVerifyTimeMs() { return averageVerifyTimeMs; }
    public double getAverageRollbackTimeMs() { return averageRollbackTimeMs; }
    public long getTotalExecutions() { return totalExecutions; }
    public long getControllerRecoveryCount() { return controllerRecoveryCount; }
}
