package org.sdnsentinel.security.model.ml;

import java.util.List;

/**
 * Configuration schema for ML model validation.
 */
public class MLModelConfig {

    private final String modelName;
    private final String version;
    private final String expectedChecksum;
    private final int expectedFeatureCount;
    private final List<String> expectedFeatures;

    public MLModelConfig(String modelName, String version, String expectedChecksum, 
                         int expectedFeatureCount, List<String> expectedFeatures) {
        this.modelName = modelName;
        this.version = version;
        this.expectedChecksum = expectedChecksum;
        this.expectedFeatureCount = expectedFeatureCount;
        this.expectedFeatures = expectedFeatures != null ? List.copyOf(expectedFeatures) : List.of();
    }

    public String getModelName() { return modelName; }
    public String getVersion() { return version; }
    public String getExpectedChecksum() { return expectedChecksum; }
    public int getExpectedFeatureCount() { return expectedFeatureCount; }
    public List<String> getExpectedFeatures() { return expectedFeatures; }
}
