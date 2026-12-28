package org.sdnsentinel.telemetry;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.time.Instant;

public class PredictionRequest {
    @JsonProperty("predictionId")
    private String predictionId;

    @JsonProperty("timestamp")
    private Long timestamp;

    @JsonProperty("flowId")
    private String flowId;

    @JsonProperty("host")
    private String host;

    @JsonProperty("mac")
    private String mac;

    @JsonProperty("modelName")
    private String modelName;

    @JsonProperty("modelVersion")
    private String modelVersion;

    @JsonProperty("featureSchema")
    private String featureSchema;

    @JsonProperty("predictionSchema")
    private String predictionSchema;

    @JsonProperty("collectorId")
    private String collectorId;

    @JsonProperty("sequenceNumber")
    private Long sequenceNumber;

    @JsonProperty("prediction")
    private String prediction;

    @JsonProperty("predictedClass")
    private int predictedClass;

    @JsonProperty("confidence")
    private double confidence;

    @JsonProperty("anomalyScore")
    private double anomalyScore;

    @JsonProperty("isOutlier")
    private boolean isOutlier;

    // Getters and Setters

    public String getPredictionId() { return predictionId; }
    public void setPredictionId(String predictionId) { this.predictionId = predictionId; }

    public Long getTimestamp() { return timestamp; }
    public void setTimestamp(Long timestamp) { this.timestamp = timestamp; }

    public String getFlowId() { return flowId; }
    public void setFlowId(String flowId) { this.flowId = flowId; }

    public String getHost() { return host; }
    public void setHost(String host) { this.host = host; }

    public String getMac() { return mac; }
    public void setMac(String mac) { this.mac = mac; }

    public String getModelName() { return modelName; }
    public void setModelName(String modelName) { this.modelName = modelName; }

    public String getModelVersion() { return modelVersion; }
    public void setModelVersion(String modelVersion) { this.modelVersion = modelVersion; }

    public String getFeatureSchema() { return featureSchema; }
    public void setFeatureSchema(String featureSchema) { this.featureSchema = featureSchema; }

    public String getPredictionSchema() { return predictionSchema; }
    public void setPredictionSchema(String predictionSchema) { this.predictionSchema = predictionSchema; }

    public String getCollectorId() { return collectorId; }
    public void setCollectorId(String collectorId) { this.collectorId = collectorId; }

    public Long getSequenceNumber() { return sequenceNumber; }
    public void setSequenceNumber(Long sequenceNumber) { this.sequenceNumber = sequenceNumber; }

    public String getPrediction() { return prediction; }
    public void setPrediction(String prediction) { this.prediction = prediction; }

    public int getPredictedClass() { return predictedClass; }
    public void setPredictedClass(int predictedClass) { this.predictedClass = predictedClass; }

    public double getConfidence() { return confidence; }
    public void setConfidence(double confidence) { this.confidence = confidence; }

    public double getAnomalyScore() { return anomalyScore; }
    public void setAnomalyScore(double anomalyScore) { this.anomalyScore = anomalyScore; }

    public boolean isOutlier() { return isOutlier; }
    public void setOutlier(boolean outlier) { isOutlier = outlier; }
}
