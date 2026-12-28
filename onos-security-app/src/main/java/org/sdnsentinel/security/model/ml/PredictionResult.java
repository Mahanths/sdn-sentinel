package org.sdnsentinel.security.model.ml;

/**
 * Result of the full 2-stage ML inference pipeline.
 */
public class PredictionResult {

    private final int predictedClass;
    private final double confidence;
    private final double anomalyScore;
    private final boolean isOutlier;
    private final long latencyNs;

    public PredictionResult(int predictedClass, double confidence, double anomalyScore, boolean isOutlier, long latencyNs) {
        this.predictedClass = predictedClass;
        this.confidence = confidence;
        this.anomalyScore = anomalyScore;
        this.isOutlier = isOutlier;
        this.latencyNs = latencyNs;
    }

    public int getPredictedClass() {
        return predictedClass;
    }

    public double getConfidence() {
        return confidence;
    }

    public double getAnomalyScore() {
        return anomalyScore;
    }

    public boolean isOutlier() {
        return isOutlier;
    }

    public long getLatencyNs() {
        return latencyNs;
    }
}
