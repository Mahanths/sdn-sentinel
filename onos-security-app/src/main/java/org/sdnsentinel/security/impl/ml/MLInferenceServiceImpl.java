package org.sdnsentinel.security.impl.ml;

import org.jpmml.evaluator.Evaluator;
import org.jpmml.evaluator.EvaluatorUtil;
import org.jpmml.evaluator.InputField;
import org.jpmml.evaluator.LoadingModelEvaluatorBuilder;
import org.jpmml.evaluator.OutputField;
import org.jpmml.evaluator.TargetField;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sdnsentinel.security.model.ml.FlowFeatureVector;
import org.sdnsentinel.security.model.ml.MLContext;
import org.sdnsentinel.security.model.ml.PredictionResult;
import org.sdnsentinel.security.service.ml.MLInferenceService;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Dictionary;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.osgi.service.component.ComponentContext;
import org.onosproject.cfg.ComponentConfigService;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.Modified;

/**
 * Implementation of the dual-PMML hybrid inference pipeline.
 * Evaluates Isolation Forest (40 features) -> appends score -> Evaluates XGBoost (41 features).
 */
@Component(immediate = true, service = MLInferenceService.class,
    property = {
        "anomalyPmmlPath:String=/models/isolation_forest_v3.pmml",
        "xgboostPmmlPath:String=/models/xgboost_v3.pmml"
    }
)
public class MLInferenceServiceImpl implements MLInferenceService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected ComponentConfigService cfgService;

    // Configurable paths (now pointing to classpath resources)
    private String anomalyPmmlPath = "/models/isolation_forest_v3.pmml";
    private String xgboostPmmlPath = "/models/xgboost_v3.pmml";

    private Evaluator pmmlEvaluator;
    private Evaluator xgbEvaluator;

    private boolean mlReady = false;
    
    private final Map<String, Integer> featureIndexMap = new java.util.HashMap<>();
    private InputFieldMapper isolationForestMapper;
    private InputFieldMapper xgboostMapper;

    private interface InputFieldMapper {
        Map<org.dmg.pmml.FieldName, Object> buildArguments(Evaluator evaluator, double[] rawFeatures, double anomalyScore);
    }

    private class SemanticFieldMapper implements InputFieldMapper {
        @Override
        public Map<org.dmg.pmml.FieldName, Object> buildArguments(Evaluator evaluator, double[] rawFeatures, double anomalyScore) {
            Map<org.dmg.pmml.FieldName, Object> args = new LinkedHashMap<>();
            for (InputField inputField : evaluator.getInputFields()) {
                String fieldName = inputField.getName().getValue();
                Integer index = featureIndexMap.get(fieldName);
                if (index != null && index < rawFeatures.length) {
                    args.put(inputField.getName(), rawFeatures[index]);
                } else {
                    log.debug("Unrecognized input field for semantic PMML: {}", fieldName);
                }
            }
            return args;
        }
    }

    private class IndexedFieldMapper implements InputFieldMapper {
        @Override
        public Map<org.dmg.pmml.FieldName, Object> buildArguments(Evaluator evaluator, double[] rawFeatures, double anomalyScore) {
            Map<org.dmg.pmml.FieldName, Object> args = new LinkedHashMap<>();
            for (InputField inputField : evaluator.getInputFields()) {
                String name = inputField.getName().getValue();
                if (name.equals("anomalyScore") || name.equals("IF_Anomaly_Score")) {
                     args.put(inputField.getName(), anomalyScore);
                     continue;
                }
                
                if (name.startsWith("x")) {
                    try {
                        int xIndex = Integer.parseInt(name.substring(1)) - 1; // x1 -> 0
                        if (xIndex >= 0 && xIndex < rawFeatures.length) {
                            args.put(inputField.getName(), rawFeatures[xIndex]);
                        } else if (xIndex == rawFeatures.length) {
                            // This maps x41 to anomalyScore!
                            args.put(inputField.getName(), anomalyScore);
                        }
                    } catch (NumberFormatException e) {
                        log.debug("Unrecognized input field format for indexed PMML: {}", name);
                    }
                }
            }
            return args;
        }
    }

    private double ifMin = 0.0;
    private double ifMax = 1.0;
    
    private double[] scalerMean = null;
    private double[] scalerScale = null;

    private static final String[] FEATURE_NAMES = {
        "Flow Duration", "Tot Fwd Pkts", "Tot Bwd Pkts", "TotLen Fwd Pkts",
        "TotLen Bwd Pkts", "Fwd Pkt Len Max", "Fwd Pkt Len Min", "Fwd Pkt Len Mean",
        "Fwd Pkt Len Std", "Bwd Pkt Len Max", "Bwd Pkt Len Min", "Bwd Pkt Len Mean",
        "Bwd Pkt Len Std", "Flow Byts/s", "Flow Pkts/s", "Flow IAT Mean",
        "Flow IAT Std", "Flow IAT Max", "Flow IAT Min", "Fwd IAT Tot",
        "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
        "Bwd IAT Tot", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max",
        "Bwd IAT Min", "Fwd PSH Flags", "Bwd PSH Flags", "Fwd URG Flags",
        "Bwd URG Flags", "Fwd Header Len", "Bwd Header Len", "Fwd Pkts/s",
        "Bwd Pkts/s", "Pkt Len Min", "Pkt Len Max", "Pkt Len Mean"
    };

    @Activate
    protected void activate() {
        log.info("Activating MLInferenceServiceImpl...");
        for (int i = 0; i < FEATURE_NAMES.length; i++) {
            featureIndexMap.put(FEATURE_NAMES[i], i);
        }
        cfgService.registerProperties(getClass());
        loadModels();
        log.info("Started");
    }

    @Modified
    public void modified(ComponentContext context) {
        log.info("Configuration modified for MLInferenceServiceImpl");
        Dictionary<?, ?> properties = context != null ? context.getProperties() : null;
        if (properties != null) {
            String anomalyPath = (String) properties.get("anomalyPmmlPath");
            if (anomalyPath != null && !anomalyPath.equals(this.anomalyPmmlPath)) {
                this.anomalyPmmlPath = anomalyPath;
                log.info("Updated anomalyPmmlPath to: {}", anomalyPmmlPath);
            }
            String xgbPath = (String) properties.get("xgboostPmmlPath");
            if (xgbPath != null && !xgbPath.equals(this.xgboostPmmlPath)) {
                this.xgboostPmmlPath = xgbPath;
                log.info("Updated xgboostPmmlPath to: {}", xgboostPmmlPath);
            }
            loadModels();
        }
    }

    private boolean validateModelResource(String resourcePath, String modelName) {
        log.info("Validating {} resource path = {}", modelName, resourcePath);
        
        try (InputStream in = getClass().getResourceAsStream(resourcePath)) {
            if (in == null) {
                log.error("{} PMML resource not found in bundle: {}", modelName, resourcePath);
                return false;
            }
            log.info("{} PMML resource exists and is readable.", modelName);
            return true;
        } catch (Exception e) {
            log.error("{} PMML resource failed to open: {}", modelName, resourcePath, e);
            return false;
        }
    }

    private void loadModels() {
        mlReady = false;
        
        if (!validateModelResource(anomalyPmmlPath, "Isolation Forest") || 
            !validateModelResource(xgboostPmmlPath, "XGBoost")) {
            return;
        }

        ClassLoader oldClassLoader = Thread.currentThread().getContextClassLoader();
        try {
            ClassLoader cl = getClass().getClassLoader();
            Thread.currentThread().setContextClassLoader(cl);
            
            try (InputStream anomalyIn = getClass().getResourceAsStream(anomalyPmmlPath);
                 InputStream xgbIn = getClass().getResourceAsStream(xgboostPmmlPath)) {
                 
                pmmlEvaluator = new LoadingModelEvaluatorBuilder()
                        .load(anomalyIn)
                        .build();
                pmmlEvaluator.verify();
                log.info("Loaded Isolation Forest PMML Evaluator from {}", anomalyPmmlPath);

                xgbEvaluator = new LoadingModelEvaluatorBuilder()
                        .load(xgbIn)
                        .build();
                xgbEvaluator.verify();
                
                // Automatic Mapper Selection
                if (!pmmlEvaluator.getInputFields().isEmpty()) {
                    String firstField = pmmlEvaluator.getInputFields().get(0).getName().getValue();
                    isolationForestMapper = firstField.startsWith("x") ? new IndexedFieldMapper() : new SemanticFieldMapper();
                } else {
                    isolationForestMapper = new SemanticFieldMapper(); // Fallback
                }
                
                if (!xgbEvaluator.getInputFields().isEmpty()) {
                    String firstField = xgbEvaluator.getInputFields().get(0).getName().getValue();
                    xgboostMapper = firstField.startsWith("x") ? new IndexedFieldMapper() : new SemanticFieldMapper();
                } else {
                    xgboostMapper = new IndexedFieldMapper(); // Fallback
                }
                
                mlReady = true;

                // Load Metadata
                try (InputStream metaIn = getClass().getResourceAsStream("/models/model_metadata.json")) {
                    if (metaIn != null) {
                        ObjectMapper mapper = new ObjectMapper();
                        com.fasterxml.jackson.databind.JsonNode meta = mapper.readTree(metaIn);
                        ifMin = meta.path("if_min").asDouble(0.0);
                        ifMax = meta.path("if_max").asDouble(1.0);
                        log.info("Loaded model_metadata.json: if_min={}, if_max={}", ifMin, ifMax);
                    } else {
                        log.warn("model_metadata.json not found in resources, using default ifMin=0, ifMax=1");
                    }
                } catch (Exception e) {
                    log.error("Failed to parse model_metadata.json", e);
                }

                // Load Scaler Parameters
                try (InputStream scalerIn = getClass().getResourceAsStream("/models/scaler_v2.json")) {
                    if (scalerIn != null) {
                        ObjectMapper mapper = new ObjectMapper();
                        com.fasterxml.jackson.databind.JsonNode scalerNode = mapper.readTree(scalerIn);
                        
                        com.fasterxml.jackson.databind.JsonNode meanNode = scalerNode.get("mean");
                        com.fasterxml.jackson.databind.JsonNode scaleNode = scalerNode.get("scale");
                        
                        if (meanNode != null && meanNode.isArray() && scaleNode != null && scaleNode.isArray()) {
                            scalerMean = new double[meanNode.size()];
                            scalerScale = new double[scaleNode.size()];
                            
                            for (int i = 0; i < meanNode.size(); i++) {
                                scalerMean[i] = meanNode.get(i).asDouble();
                            }
                            for (int i = 0; i < scaleNode.size(); i++) {
                                scalerScale[i] = scaleNode.get(i).asDouble();
                            }
                            log.info("Loaded StandardScaler parameters: size = {}", scalerMean.length);
                        } else {
                            log.error("Invalid format in scaler_v2.json");
                        }
                    } else {
                        log.warn("scaler_v2.json not found in resources. Scaling will NOT be applied!");
                    }
                } catch (Exception e) {
                    log.error("Failed to parse scaler_v2.json", e);
                }

                log.info("=== ML Inference Pipeline V3 Ready ===");
                log.info("Isolation Forest: {} input fields", pmmlEvaluator.getInputFields().size());
                log.info("Isolation Forest Mapper selected: {}", isolationForestMapper.getClass().getSimpleName());
                log.info("XGBoost: {} input fields", xgbEvaluator.getInputFields().size());
                log.info("XGBoost Mapper selected: {}", xgboostMapper.getClass().getSimpleName());
                log.info("==========================================");
                
                if (log.isDebugEnabled()) {
                    log.debug("Isolation Forest Fields:");
                    pmmlEvaluator.getInputFields().forEach(f -> log.debug(" - {}", f.getName()));
                    log.debug("XGBoost Fields:");
                    xgbEvaluator.getInputFields().forEach(f -> log.debug(" - {}", f.getName()));
                }

            }
        } catch (Exception e) {
            log.error("Failed to load PMML models!", e);
        } finally {
            Thread.currentThread().setContextClassLoader(oldClassLoader);
        }
    }

    @Deactivate
    protected void deactivate() {
        cfgService.unregisterProperties(getClass(), false);
        log.info("Stopped");
    }

    @Override
    public PredictionResult predict(MLContext context) {
        if (!mlReady) {
            log.warn("ML Models are not ready. Rejecting prediction.");
            return new PredictionResult(-1, 0.0, 0.0, false, 0);
        }
        
        long startTime = System.nanoTime();
        
        FlowFeatureVector featureVector = context.getFeatureVector();
        if (featureVector == null || featureVector.getFeatures() == null || featureVector.getFeatures().length < 40) {
            log.warn("Invalid features provided to MLInferenceService. Expected 40.");
            return new PredictionResult(-1, 0.0, 0.0, false, System.nanoTime() - startTime);
        }
        
        double[] rawFeatures = featureVector.getFeatures();
        
        // Apply StandardScaler if available
        double[] scaledFeatures = new double[rawFeatures.length];
        if (scalerMean != null && scalerScale != null && scalerMean.length <= rawFeatures.length) {
            for (int i = 0; i < scalerMean.length; i++) {
                // Standardization: (x - mean) / scale
                // Avoid division by zero
                double scale = (scalerScale[i] == 0.0) ? 1.0 : scalerScale[i];
                scaledFeatures[i] = (rawFeatures[i] - scalerMean[i]) / scale;
            }
            // Copy any remaining features (if rawFeatures > 40)
            for (int i = scalerMean.length; i < rawFeatures.length; i++) {
                scaledFeatures[i] = rawFeatures[i];
            }
        } else {
            // Fallback to raw features if scaler failed to load
            System.arraycopy(rawFeatures, 0, scaledFeatures, 0, rawFeatures.length);
        }
        
        // Debugging injection: Print exact runtime feature vector mapping
        log.info("=== ML INPUT VERIFICATION ===");
        log.info("Raw Features (Size {}): {}", rawFeatures.length, java.util.Arrays.toString(rawFeatures));
        log.info("Scaled Features: {}", java.util.Arrays.toString(scaledFeatures));

        // 1. Run PMML Inference (Isolation Forest)
        Map<org.dmg.pmml.FieldName, Object> pmmlArgs = isolationForestMapper.buildArguments(pmmlEvaluator, scaledFeatures, 0.0);
        log.info("Isolation Forest Args: {}", pmmlArgs);

        Map<org.dmg.pmml.FieldName, ?> pmmlResults = pmmlEvaluator.evaluate(pmmlArgs);

        // Extract Anomaly Score (decisionFunction) from PMML result
        double anomalyScore = 0.0;
        boolean isOutlier = false;
        
        for (OutputField outputField : pmmlEvaluator.getOutputFields()) {
            Object value = pmmlResults.get(outputField.getName());
            if (value == null) continue;
            
            String fieldName = outputField.getName().toString().toLowerCase();
            if (fieldName.contains("decision") || fieldName.contains("score") && !fieldName.contains("raw")) {
                anomalyScore = ((Number) value).doubleValue();
            }
            if (fieldName.contains("outlier")) {
                isOutlier = Boolean.parseBoolean(value.toString());
            }
        }
        
        // Normalize the score using if_min and if_max
        double normalizedIfScore = (anomalyScore - ifMin) / (ifMax - ifMin);
        normalizedIfScore = Math.max(0.0, Math.min(1.0, normalizedIfScore)); // Clamp to [0,1]

        // 2. Run XGBoost Inference via PMML
        Map<org.dmg.pmml.FieldName, Object> xgbArgs = xgboostMapper.buildArguments(xgbEvaluator, scaledFeatures, normalizedIfScore);
        
        Map<org.dmg.pmml.FieldName, ?> xgbResults = xgbEvaluator.evaluate(xgbArgs);

        int predictedClass = -1;
        double maxProb = -1.0;
        
        // Extract predicted class
        for (TargetField targetField : xgbEvaluator.getTargetFields()) {
            Object value = xgbResults.get(targetField.getName());
            if (value != null) {
                try {
                    Object decodedResult = EvaluatorUtil.decode(value);
                    predictedClass = Integer.parseInt(decodedResult.toString());
                } catch (Exception e) {
                    log.warn("Could not parse predicted class", e);
                }
            }
        }
        
        // Extract confidence
        for (OutputField outputField : xgbEvaluator.getOutputFields()) {
            Object value = xgbResults.get(outputField.getName());
            if (value != null && outputField.getName().toString().toLowerCase().contains("probability")) {
                double prob = ((Number) value).doubleValue();
                if (prob > maxProb) {
                    maxProb = prob;
                }
            }
        }

        long latencyNs = System.nanoTime() - startTime;
        return new PredictionResult(predictedClass, maxProb, normalizedIfScore, isOutlier, latencyNs);
    }
}
