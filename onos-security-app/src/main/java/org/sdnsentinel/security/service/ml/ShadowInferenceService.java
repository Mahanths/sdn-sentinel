package org.sdnsentinel.security.service.ml;



/**
 * Executes ML inferences in Shadow Mode.
 * This service explicitly does NOT affect the Trust Score or Enforcement mechanisms.
 * It is solely for logging and validation against the existing rule engine.
 */
public interface ShadowInferenceService {

    /**
     * Executes the shadow inference workflow for a set of extracted features.
     * Triggers the ML Inference service and logs the result to telemetry.
     * 
     * @param context The context containing ML features and metadata.
     */
    void processShadowInference(org.sdnsentinel.security.model.ml.MLContext context);
}
