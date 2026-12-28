package org.sdnsentinel.security.model.ml;

/**
 * Pure ML representation of the 40-feature vector required by the inference engine.
 * Decoupled entirely from ONOS networking objects.
 */
public class FlowFeatureVector {

    private final double[] features;

    /**
     * Initializes the vector with exactly 40 features in the precise order expected by the PMML model.
     * @param features the 40-dimensional feature array
     */
    public FlowFeatureVector(double[] features) {
        if (features == null || features.length != 40) {
            throw new IllegalArgumentException("FlowFeatureVector requires exactly 40 features");
        }
        this.features = features;
    }

    public double[] getFeatures() {
        return features;
    }
}
