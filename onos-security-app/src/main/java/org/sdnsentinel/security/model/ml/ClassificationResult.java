package org.sdnsentinel.security.model.ml;

/**
 * Result of the XGBoost evaluation.
 */
public class ClassificationResult {
    private final String attackClass;
    private final double confidence;
    private final long executionTimeNs;

    public ClassificationResult(String attackClass, double confidence, long executionTimeNs) {
        this.attackClass = attackClass;
        this.confidence = confidence;
        this.executionTimeNs = executionTimeNs;
    }

    public String getAttackClass() { return attackClass; }
    public double getConfidence() { return confidence; }
    public long getExecutionTimeNs() { return executionTimeNs; }
}
