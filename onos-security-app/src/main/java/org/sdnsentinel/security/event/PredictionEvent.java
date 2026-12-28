package org.sdnsentinel.security.event;

import org.sdnsentinel.security.validation.FlowCorrelationKey;

public interface PredictionEvent {
    
    enum Source {
        LEGACY_PACKETIN,
        TELEMETRY_EXTERNAL
    }
    
    Source getSource();
    
    FlowCorrelationKey getCorrelationKey();
    
    // Feature extraction
    double[] getFeatures();
    
    // ML Parity
    int getPredictedClass();
    double getConfidence();
    double getAnomalyScore();
    String getModelVersion();
    String getFeatureSchema();
    String getPredictionSchema();
    
    // Trust Parity
    float getInitialTrust();
    float getTrustPenalty();
    float getTrustRecovery();
    float getFinalTrust();
    String getSelectedPolicy();
    
    // Latency
    long getEventTimestamp();
    long getExecutionLatencyNs();
}
