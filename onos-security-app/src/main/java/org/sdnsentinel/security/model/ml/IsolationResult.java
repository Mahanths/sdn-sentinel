package org.sdnsentinel.security.model.ml;

/**
 * Result of the Isolation Forest evaluation.
 */
public class IsolationResult {
    private final double anomalyScore;
    private final boolean anomalous;
    private final long executionTimeNs;

    public IsolationResult(double anomalyScore, boolean anomalous, long executionTimeNs) {
        this.anomalyScore = anomalyScore;
        this.anomalous = anomalous;
        this.executionTimeNs = executionTimeNs;
    }

    public double getAnomalyScore() { return anomalyScore; }
    public boolean isAnomalous() { return anomalous; }
    public long getExecutionTimeNs() { return executionTimeNs; }
}
