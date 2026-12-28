package org.sdnsentinel.security.service.ml;

import org.sdnsentinel.security.exception.ModelValidationException;
import org.sdnsentinel.security.model.ml.ModelMetadata;

import java.io.InputStream;
import java.util.Optional;

/**
 * Registry for safely loading, validating, and managing Machine Learning models.
 * Used for Phase 12 shadow inference integration.
 */
public interface MLModelRegistry {

    /**
     * Loads and validates a machine learning model from the given input stream.
     * 
     * @param modelId Unique identifier for the model (e.g. "xgboost-v2")
     * @param modelStream The input stream containing the binary or JSON model data
     * @param config The expected configuration to validate against
     * @throws ModelValidationException if the model fails any validation check (checksum, version, feature shape)
     */
    void loadAndValidateModel(String modelId, InputStream modelStream, ModelMetadata config) throws ModelValidationException;

    /**
     * Unloads a model from the registry.
     * @param modelId Unique identifier of the model
     */
    void unloadModel(String modelId);

    /**
     * Checks if a specific model is loaded and validated successfully.
     * @param modelId Unique identifier of the model
     * @return true if loaded and validated, false otherwise
     */
    boolean isModelLoaded(String modelId);

}
