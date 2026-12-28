package org.sdnsentinel.security.model.ml;

/**
 * Metadata schema for ML model validation.
 */
public class ModelMetadata {

    private final String modelName;
    private final String modelVersion;
    private final String trainingTimestamp;
    private final int featureCount;
    private final String expectedChecksum;
    private final String algorithm;
    private final String modelFile;
    private final String exportVersion;
    private final String trainingFrameworkVersion;

    public ModelMetadata(String modelName, String modelVersion, String trainingTimestamp,
                         int featureCount, String expectedChecksum, String algorithm,
                         String modelFile, String exportVersion, String trainingFrameworkVersion) {
        this.modelName = modelName;
        this.modelVersion = modelVersion;
        this.trainingTimestamp = trainingTimestamp;
        this.featureCount = featureCount;
        this.expectedChecksum = expectedChecksum;
        this.algorithm = algorithm;
        this.modelFile = modelFile;
        this.exportVersion = exportVersion;
        this.trainingFrameworkVersion = trainingFrameworkVersion;
    }

    public String getModelName() { return modelName; }
    public String getModelVersion() { return modelVersion; }
    public String getTrainingTimestamp() { return trainingTimestamp; }
    public int getFeatureCount() { return featureCount; }
    public String getExpectedChecksum() { return expectedChecksum; }
    public String getAlgorithm() { return algorithm; }
    public String getModelFile() { return modelFile; }
    public String getExportVersion() { return exportVersion; }
    public String getTrainingFrameworkVersion() { return trainingFrameworkVersion; }
}
