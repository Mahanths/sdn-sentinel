package org.sdnsentinel.security.impl.ml;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.sdnsentinel.security.exception.ModelValidationException;
import org.sdnsentinel.security.model.ml.ModelMetadata;
import org.sdnsentinel.security.service.ml.MLModelRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.InputStream;
import java.security.MessageDigest;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Implementation of MLModelRegistry using OSGi.
 */
@Component(immediate = true, service = MLModelRegistry.class)
public class MLModelRegistryImpl implements MLModelRegistry {

    private final Logger log = LoggerFactory.getLogger(getClass());
    
    // We will store loaded model abstractions here later once JPMML / XGBoost Java are added
    private final Map<String, ModelMetadata> loadedModels = new ConcurrentHashMap<>();

    @Activate
    protected void activate() {
        log.info("Started SDN Sentinel ML Model Registry (Phase 12.1)");
    }

    @Deactivate
    protected void deactivate() {
        loadedModels.clear();
        log.info("Stopped SDN Sentinel ML Model Registry");
    }

    @Override
    public void loadAndValidateModel(String modelId, InputStream modelStream, ModelMetadata config) throws ModelValidationException {
        log.info("Loading and validating ML model: {}", modelId);
        
        try {
            // 1. Calculate checksum of the model stream
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] buffer = new byte[8192];
            int bytesRead;
            int totalBytes = 0;
            while ((bytesRead = modelStream.read(buffer)) != -1) {
                digest.update(buffer, 0, bytesRead);
                totalBytes += bytesRead;
            }
            
            byte[] hashBytes = digest.digest();
            StringBuilder hexString = new StringBuilder();
            for (byte b : hashBytes) {
                String hex = Integer.toHexString(0xff & b);
                if (hex.length() == 1) hexString.append('0');
                hexString.append(hex);
            }
            
            String calculatedChecksum = hexString.toString();
            
            // 2. Validate Checksum
            if (!calculatedChecksum.equalsIgnoreCase(config.getExpectedChecksum())) {
                log.error("Model {} failed validation: expected checksum {}, got {}", modelId, config.getExpectedChecksum(), calculatedChecksum);
                throw new ModelValidationException(
                        String.format("Checksum mismatch for model %s. Expected: %s, Actual: %s", 
                        modelId, config.getExpectedChecksum(), calculatedChecksum));
            }
            
            // Note: Validation of feature shape and version will happen when the specific ML inference 
            // libraries (JPMML / biz.k11i.xgboost) parse the binary/JSON content in Phase 12.2.
            
            log.info("Model {} passed validation ({} bytes, SHA-256: {})", modelId, totalBytes, calculatedChecksum);
            loadedModels.put(modelId, config);
            
        } catch (ModelValidationException e) {
            throw e;
        } catch (Exception e) {
            log.error("Unexpected error validating model {}: {}", modelId, e.getMessage(), e);
            throw new ModelValidationException("Failed to validate model " + modelId + " due to IO/Hash error", e);
        }
    }

    @Override
    public void unloadModel(String modelId) {
        loadedModels.remove(modelId);
        log.info("Unloaded ML model: {}", modelId);
    }

    @Override
    public boolean isModelLoaded(String modelId) {
        return loadedModels.containsKey(modelId);
    }
}
