package org.sdnsentinel.security.rest.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Map;

/**
 * Data Transfer Object for incoming ML predictions from the Telemetry Service.
 */
@JsonIgnoreProperties(ignoreUnknown = true)
public class PredictionRequestDto {

    @JsonProperty("predictionId")
    private String predictionId;

    @JsonProperty("timestamp")
    private Long timestamp; // Epoch millis

    @JsonProperty("flowId")
    private String flowId;

    @JsonProperty("host")
    private String host;

    @JsonProperty("mac")
    private String mac;

    @JsonProperty("vlanId")
    private String vlanId;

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

    @JsonProperty("isFinal")
    private boolean isFinal = true;

    @JsonProperty("sourceIp")
    private String sourceIp;

    @JsonProperty("sourcePort")
    private int sourcePort;

    @JsonProperty("destIp")
    private String destIp;

    @JsonProperty("destPort")
    private int destPort;

    @JsonProperty("protocol")
    private int protocol;

    @JsonProperty("classProbabilities")
    private Map<String, Double> classProbabilities;

    @JsonProperty("features")
    private double[] features;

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

    public String getVlanId() { return vlanId; }
    public void setVlanId(String vlanId) { this.vlanId = vlanId; }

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
    public void setOutlier(boolean outlier) { this.isOutlier = outlier; }

    public boolean isFinal() { return isFinal; }
    public void setFinal(boolean isFinal) { this.isFinal = isFinal; }

    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }

    public int getSourcePort() { return sourcePort; }
    public void setSourcePort(int sourcePort) { this.sourcePort = sourcePort; }

    public String getDestIp() { return destIp; }
    public void setDestIp(String destIp) { this.destIp = destIp; }

    public int getDestPort() { return destPort; }
    public void setDestPort(int destPort) { this.destPort = destPort; }

    public int getProtocol() { return protocol; }
    public void setProtocol(int protocol) { this.protocol = protocol; }

    public Map<String, Double> getClassProbabilities() { return classProbabilities; }
    public void setClassProbabilities(Map<String, Double> classProbabilities) { this.classProbabilities = classProbabilities; }

    public double[] getFeatures() { return features; }
    public void setFeatures(double[] features) { this.features = features; }
}
