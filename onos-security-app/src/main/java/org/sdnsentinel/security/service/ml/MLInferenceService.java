package org.sdnsentinel.security.service.ml;

import org.sdnsentinel.security.model.ml.MLContext;
import org.sdnsentinel.security.model.ml.PredictionResult;

/**
 * Single entry point for ML Inference.
 * Orchestrates Feature extraction, Isolation Forest, and XGBoost.
 */
public interface MLInferenceService {

    /**
     * Executes the full ML pipeline using the provided MLContext.
     * 1. Runs Isolation Forest to get decision function score.
     * 2. Appends score to make a 41-feature array.
     * 3. Runs XGBoost classification.
     * 
     * @param context The context containing metadata and the raw 40-feature array.
     * @return PredictionResult containing pure ML anomaly score and classification outputs.
     */
    PredictionResult predict(MLContext context);
}
