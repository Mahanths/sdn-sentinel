package org.sdnsentinel.security.service.ml;

/**
 * Preprocesses the extracted features using the loaded StandardScaler.
 */
public interface FeaturePreprocessor {
    
    /**
     * Applies scaling to the raw features.
     * @param rawFeatures double[40] of raw features
     * @return scaled double[40]
     */
    double[] scale(double[] rawFeatures);
}
