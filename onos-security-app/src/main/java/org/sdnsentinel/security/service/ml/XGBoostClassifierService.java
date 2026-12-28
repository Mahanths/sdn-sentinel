package org.sdnsentinel.security.service.ml;

import org.sdnsentinel.security.model.ml.ClassificationResult;

/**
 * Service for running the XGBoost model on the 41-feature stacked vector.
 */
public interface XGBoostClassifierService {
    
    /**
     * Evaluates the 41-feature stacked vector.
     * @param stackedFeatures double[41] (40 scaled features + 1 continuous anomaly score)
     * @return ClassificationResult containing the predicted class and confidence
     */
    ClassificationResult classify(double[] stackedFeatures);
}
