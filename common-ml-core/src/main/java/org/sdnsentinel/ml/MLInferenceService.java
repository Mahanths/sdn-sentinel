package org.sdnsentinel.ml;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.dmg.pmml.FieldName;
import org.jpmml.evaluator.*;

import java.io.InputStream;
import java.util.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class MLInferenceService {
    private static final Logger log = LoggerFactory.getLogger(MLInferenceService.class);

    private List<String> featureNames;
    private Evaluator isoForestEvaluator;
    private Evaluator xgbEvaluator;
    private JsonNode preprocessorConfig;
    private JsonNode isoScoreScaler;

    public void loadModels() {
        try {
            ObjectMapper mapper = new ObjectMapper();
            
            try (InputStream is = getClass().getResourceAsStream("/models/java_preprocessor_config.json")) {
                preprocessorConfig = mapper.readTree(is);
            }
            try (InputStream is = getClass().getResourceAsStream("/models/iso_score_scaler.json")) {
                isoScoreScaler = mapper.readTree(is);
            }

            featureNames = new ArrayList<>();
            for (JsonNode node : preprocessorConfig.get("feature_list")) {
                featureNames.add(node.asText());
            }

            try (InputStream is = getClass().getResourceAsStream("/models/isolation_forest_raw.pmml")) {
                isoForestEvaluator = new LoadingModelEvaluatorBuilder().load(is).build();
                isoForestEvaluator.verify();
            }

            try (InputStream is = getClass().getResourceAsStream("/models/xgboost_raw.pmml")) {
                xgbEvaluator = new LoadingModelEvaluatorBuilder().load(is).build();
                xgbEvaluator.verify();
            }

        } catch (Exception e) {
            throw new RuntimeException("Failed to load ML models or config", e);
        }
    }

    public List<String> getFeatureNames() {
        return featureNames;
    }

    public PredictionResult predict(double[] rawFeatures) {
        log.info("[PIPELINE_TRACE] ==== INFERENCE TRACE START ====");
        log.info("[PIPELINE_TRACE] RAW FEATURES: {}", Arrays.toString(rawFeatures));

        if (rawFeatures.length != featureNames.size()) {
            throw new IllegalArgumentException("Feature array length mismatch");
        }

        // 1. Manually apply Preprocessing
        double[] scaledFeatures = new double[featureNames.size()];
        JsonNode scalingMap = preprocessorConfig.get("scaling_map");
        JsonNode robustNode = preprocessorConfig.get("robust_scaler");
        JsonNode standardNode = preprocessorConfig.get("standard_scaler");
        JsonNode mediansNode = preprocessorConfig.get("feature_medians");

        for (int i = 0; i < featureNames.size(); i++) {
            String fName = featureNames.get(i);
            double val = rawFeatures[i];

            if (Double.isNaN(val) || Double.isInfinite(val)) {
                if (mediansNode.has(fName)) {
                    val = mediansNode.get(fName).asDouble();
                } else {
                    val = 0.0;
                }
            }

            if (scalingMap.has(fName)) {
                String methods = scalingMap.get(fName).asText();
                
                if (methods.contains("log1p")) {
                    if (val < 0) val = 0.0;
                    val = Math.log1p(val);
                }
                
                if (methods.contains("RobustScaler")) {
                    if (robustNode.has(fName)) {
                        double center = robustNode.get(fName).get("center").asDouble();
                        double scale = robustNode.get(fName).get("scale").asDouble();
                        if (scale != 0.0) {
                            val = (val - center) / scale;
                        }
                    }
                }
                
                if (methods.contains("StandardScaler")) {
                    if (standardNode.has(fName)) {
                        double mean = standardNode.get(fName).get("mean").asDouble();
                        double scale = standardNode.get(fName).get("scale").asDouble();
                        if (scale != 0.0) {
                            val = (val - mean) / scale;
                        }
                    }
                }
            }
            scaledFeatures[i] = val;
        }
        log.info("[PIPELINE_TRACE] SCALED FEATURES: {}", Arrays.toString(scaledFeatures));

        // 2. Isolation Forest Evaluation
        Map<FieldName, Object> isoArgs = new LinkedHashMap<>();
        for (InputField inputField : isoForestEvaluator.getInputFields()) {
            String name = inputField.getName().getValue();
            int idx = featureNames.indexOf(name);
            if (idx != -1) {
                isoArgs.put(inputField.getName(), scaledFeatures[idx]);
            }
        }

        Map<FieldName, ?> isoResult = isoForestEvaluator.evaluate(isoArgs);
        
        double rawAnomalyScore = 0.0;
        for (OutputField outputField : isoForestEvaluator.getOutputFields()) {
            String name = outputField.getName().getValue();
            if (name.equals("decisionFunction")) {
                Object value = isoResult.get(outputField.getName());
                if (value instanceof Number) {
                    rawAnomalyScore = -((Number) value).doubleValue(); // Scikit-learn negative score
                }
            }
        }

        // Normalize Anomaly Score
        double min = isoScoreScaler.get("min").get(0).asDouble();
        double scale = isoScoreScaler.get("scale").get(0).asDouble();
        double normAnomalyScore = rawAnomalyScore * scale + min;

        log.info("[PIPELINE_TRACE] ISO FOREST RAW SCORE: {}", rawAnomalyScore);
        log.info("[PIPELINE_TRACE] ISO FOREST SCALED SCORE: {}", normAnomalyScore);

        // 3. XGBoost Evaluation
        Map<FieldName, Object> xgbArgs = new LinkedHashMap<>();
        for (InputField inputField : xgbEvaluator.getInputFields()) {
            String name = inputField.getName().getValue();
            if (name.equals("Anomaly_Score")) {
                xgbArgs.put(inputField.getName(), normAnomalyScore);
            } else {
                int idx = featureNames.indexOf(name);
                if (idx != -1) {
                    xgbArgs.put(inputField.getName(), scaledFeatures[idx]);
                }
            }
        }

        Map<FieldName, ?> xgbResult = xgbEvaluator.evaluate(xgbArgs);
        
        double probAttack = 0.0;
        double probBenign = 0.0;
        for (OutputField outputField : xgbEvaluator.getOutputFields()) {
            String name = outputField.getName().getValue();
            Object value = xgbResult.get(outputField.getName());
            if (value instanceof Number) {
                if (name.equals("probability(1)")) probAttack = ((Number) value).doubleValue();
                else if (name.equals("probability(0)")) probBenign = ((Number) value).doubleValue();
            }
        }
        
        log.info("[PIPELINE_TRACE] XGB PROB(0) BENIGN: {}", probBenign);
        log.info("[PIPELINE_TRACE] XGB PROB(1) ATTACK: {}", probAttack);

        PredictionResult res = new PredictionResult();
        res.isOutlier = (normAnomalyScore > 0.5); // Example threshold
        res.rawAnomalyScore = rawAnomalyScore;
        res.anomalyScore = normAnomalyScore;
        res.isAttack = probAttack > probBenign;
        res.confidence = Math.max(probAttack, probBenign);
        res.predictedClass = res.isAttack ? 1 : 0;
        
        log.info("[PIPELINE_TRACE] PREDICTION IS_ATTACK: {}", res.isAttack);
        log.info("[PIPELINE_TRACE] ==== INFERENCE TRACE END ====");
        return res;
    }

    public static class PredictionResult {
        public boolean isOutlier;
        public double rawAnomalyScore;
        public double anomalyScore;
        public boolean isAttack;
        public double confidence;
        public int predictedClass;
        public long latencyNs;
    }
}
