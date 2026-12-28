package org.sdnsentinel.security.service.ml;

import org.sdnsentinel.security.model.ml.IsolationResult;

/**
 * Service for running the Isolation Forest model on scaled features.
 */
public interface IsolationForestService {
    
    /**
     * Evaluates the raw features through the PMML pipeline (Scaler + Isolation Forest).
     * @param rawFeatures double[40] of raw features
     * @return IsolationResult containing the continuous anomaly score and prediction
     */
    IsolationResult evaluate(double[] rawFeatures);
}
