package org.sdnsentinel.security.event;

import org.sdnsentinel.security.validation.FlowCorrelationKey;

public class TelemetryPredictionEvent implements PredictionEvent {
    
    private final FlowCorrelationKey correlationKey;
    private final double[] features;
    private final int predictedClass;
    private final double confidence;
    private final double anomalyScore;
    private final String modelVersion;
    private final String featureSchema;
    private final String predictionSchema;
    
    private final float initialTrust;
    private final float trustPenalty;
    private final float trustRecovery;
    private final float finalTrust;
    private final String selectedPolicy;
    
    private final long eventTimestamp;
    private final long executionLatencyNs;

    public TelemetryPredictionEvent(FlowCorrelationKey correlationKey, double[] features, int predictedClass, double confidence, double anomalyScore, String modelVersion, String featureSchema, String predictionSchema, float initialTrust, float trustPenalty, float trustRecovery, float finalTrust, String selectedPolicy, long executionLatencyNs) {
        this.correlationKey = correlationKey;
        this.features = features;
        this.predictedClass = predictedClass;
        this.confidence = confidence;
        this.anomalyScore = anomalyScore;
        this.modelVersion = modelVersion;
        this.featureSchema = featureSchema;
        this.predictionSchema = predictionSchema;
        this.initialTrust = initialTrust;
        this.trustPenalty = trustPenalty;
        this.trustRecovery = trustRecovery;
        this.finalTrust = finalTrust;
        this.selectedPolicy = selectedPolicy;
        this.executionLatencyNs = executionLatencyNs;
        this.eventTimestamp = System.currentTimeMillis();
    }

    @Override
    public Source getSource() {
        return Source.TELEMETRY_EXTERNAL;
    }

    @Override
    public FlowCorrelationKey getCorrelationKey() { return correlationKey; }

    @Override
    public double[] getFeatures() { return features; }

    @Override
    public int getPredictedClass() { return predictedClass; }

    @Override
    public double getConfidence() { return confidence; }

    @Override
    public double getAnomalyScore() { return anomalyScore; }

    @Override
    public String getModelVersion() { return modelVersion; }

    @Override
    public String getFeatureSchema() { return featureSchema; }

    @Override
    public String getPredictionSchema() { return predictionSchema; }

    @Override
    public float getInitialTrust() { return initialTrust; }

    @Override
    public float getTrustPenalty() { return trustPenalty; }

    @Override
    public float getTrustRecovery() { return trustRecovery; }

    @Override
    public float getFinalTrust() { return finalTrust; }

    @Override
    public String getSelectedPolicy() { return selectedPolicy; }

    @Override
    public long getEventTimestamp() { return eventTimestamp; }

    @Override
    public long getExecutionLatencyNs() { return executionLatencyNs; }
}
