package org.sdnsentinel.security.impl.ml;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.dmg.pmml.FieldName;
import org.jpmml.evaluator.Evaluator;
import org.jpmml.evaluator.EvaluatorUtil;
import org.jpmml.evaluator.InputField;
import org.jpmml.evaluator.LoadingModelEvaluatorBuilder;
import org.jpmml.evaluator.OutputField;
import org.jpmml.evaluator.TargetField;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;

import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
public class RuntimeInferenceVerificationTest {
    
    private static final double SCORE_TOLERANCE = 1e-5;
    private static final double PROBABILITY_TOLERANCE = 1e-6;
    
    private Evaluator pmmlEvaluator;
    private Evaluator xgbEvaluator;
    
    private final Map<String, Integer> featureIndexMap = new java.util.HashMap<>();
    
    private interface InputFieldMapper {
        Map<FieldName, Object> buildArguments(Evaluator evaluator, double[] rawFeatures, double anomalyScore);
    }
    
    private InputFieldMapper isolationForestMapper;
    private InputFieldMapper xgboostMapper;
    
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

    private class SemanticFieldMapper implements InputFieldMapper {
        @Override
        public Map<FieldName, Object> buildArguments(Evaluator evaluator, double[] rawFeatures, double anomalyScore) {
            Map<FieldName, Object> args = new LinkedHashMap<>();
            for (InputField inputField : evaluator.getInputFields()) {
                String fieldName = inputField.getName().getValue();
                Integer index = featureIndexMap.get(fieldName);
                if (index != null && index < rawFeatures.length) {
                    args.put(inputField.getName(), rawFeatures[index]);
                }
            }
            return args;
        }
    }

    private class IndexedFieldMapper implements InputFieldMapper {
        @Override
        public Map<FieldName, Object> buildArguments(Evaluator evaluator, double[] rawFeatures, double anomalyScore) {
            Map<FieldName, Object> args = new LinkedHashMap<>();
            for (InputField inputField : evaluator.getInputFields()) {
                String name = inputField.getName().getValue();
                if (name.equals("anomalyScore") || name.equals("IF_Anomaly_Score")) {
                     args.put(inputField.getName(), anomalyScore);
                     continue;
                }
                if (name.startsWith("x")) {
                    try {
                        int xIndex = Integer.parseInt(name.substring(1)) - 1;
                        if (xIndex >= 0 && xIndex < rawFeatures.length) {
                            args.put(inputField.getName(), rawFeatures[xIndex]);
                        } else if (xIndex == rawFeatures.length) {
                            // This maps x41 to anomalyScore!
                            args.put(inputField.getName(), anomalyScore);
                        }
                    } catch (NumberFormatException ignored) {}
                }
            }
            return args;
        }
    }

    @BeforeAll
    public void setup() throws Exception {
        for (int i = 0; i < FEATURE_NAMES.length; i++) {
            featureIndexMap.put(FEATURE_NAMES[i], i);
        }
        
        try (InputStream anomalyIn = Files.newInputStream(Paths.get("src/main/resources/models/isolation_forest_v3.pmml"));
             InputStream xgbIn = Files.newInputStream(Paths.get("src/main/resources/models/xgboost_v3.pmml"))) {
            pmmlEvaluator = new LoadingModelEvaluatorBuilder().load(anomalyIn).build();
            pmmlEvaluator.verify();
            
            xgbEvaluator = new LoadingModelEvaluatorBuilder().load(xgbIn).build();
            xgbEvaluator.verify();
        }
        
        if (!pmmlEvaluator.getInputFields().isEmpty()) {
            String firstField = pmmlEvaluator.getInputFields().get(0).getName().getValue();
            isolationForestMapper = firstField.startsWith("x") ? new IndexedFieldMapper() : new SemanticFieldMapper();
        } else {
            isolationForestMapper = new SemanticFieldMapper();
        }
        
        if (!xgbEvaluator.getInputFields().isEmpty()) {
            String firstField = xgbEvaluator.getInputFields().get(0).getName().getValue();
            xgboostMapper = firstField.startsWith("x") ? new IndexedFieldMapper() : new SemanticFieldMapper();
        } else {
            xgboostMapper = new IndexedFieldMapper();
        }
    }

    @Test
    public void verifyVectors() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        JsonNode rootNode = mapper.readTree(new File("/home/mahanth-s/sdnproject/data/verification/test_vectors.json"));
        
        JsonNode vectorsNode = rootNode.get("vectors");
        assertTrue(vectorsNode.isArray(), "Vectors node should be an array");
        
        int totalTested = 0;
        int ifPasses = 0;
        int xgbPasses = 0;
        
        double maxScoreError = 0.0;
        double maxProbError = 0.0;
        double sumScoreError = 0.0;
        double sumProbError = 0.0;
        
        for (JsonNode vector : vectorsNode) {
            totalTested++;
            JsonNode featuresNode = vector.get("features");
            double[] rawFeatures = new double[featuresNode.size()];
            for (int i = 0; i < featuresNode.size(); i++) {
                rawFeatures[i] = featuresNode.get(i).asDouble();
            }
            
            assertEquals(40, rawFeatures.length, "Expected exactly 40 raw features");
            
            JsonNode expected = vector.get("expected");
            double expectedAnomalyScore = expected.get("anomalyScore").asDouble();
            int expectedPrediction = expected.get("prediction").asInt();
            JsonNode expectedProbsNode = expected.get("probabilities");
            
            // 1. Isolation Forest
            Map<FieldName, Object> pmmlArgs = isolationForestMapper.buildArguments(pmmlEvaluator, rawFeatures, 0.0);
            Map<FieldName, ?> pmmlResults = pmmlEvaluator.evaluate(pmmlArgs);
            
            double actualAnomalyScore = 0.0;
            for (OutputField outputField : pmmlEvaluator.getOutputFields()) {
                Object value = pmmlResults.get(outputField.getName());
                if (value == null) continue;
                String fieldName = outputField.getName().toString().toLowerCase();
                if (fieldName.contains("decision") || fieldName.contains("score") && !fieldName.contains("raw")) {
                    actualAnomalyScore = ((Number) value).doubleValue();
                }
            }
            
            double scoreError = Math.abs(expectedAnomalyScore - actualAnomalyScore);
            maxScoreError = Math.max(maxScoreError, scoreError);
            sumScoreError += scoreError;
            
            assertTrue(scoreError <= SCORE_TOLERANCE, "Anomaly Score diff " + scoreError + " > tolerance for vector " + vector.get("id"));
            ifPasses++;
            
            // 2. XGBoost
            Map<FieldName, Object> xgbArgs = xgboostMapper.buildArguments(xgbEvaluator, rawFeatures, actualAnomalyScore);
            Map<FieldName, ?> xgbResults = xgbEvaluator.evaluate(xgbArgs);
            
            int actualPrediction = -1;
            for (TargetField targetField : xgbEvaluator.getTargetFields()) {
                Object value = xgbResults.get(targetField.getName());
                if (value != null) {
                    actualPrediction = Integer.parseInt(EvaluatorUtil.decode(value).toString());
                }
            }
            
            assertEquals(expectedPrediction, actualPrediction, "XGBoost class mismatch for vector " + vector.get("id"));
            
            double[] actualProbs = new double[expectedProbsNode.size()];
            for (OutputField outputField : xgbEvaluator.getOutputFields()) {
                Object value = xgbResults.get(outputField.getName());
                String fieldName = outputField.getName().getValue();
                if (value != null && fieldName.startsWith("probability(")) {
                    // Extract index from probability(0)
                    String idxStr = fieldName.substring(12, fieldName.length() - 1);
                    int idx = Integer.parseInt(idxStr);
                    if (idx >= 0 && idx < actualProbs.length) {
                        actualProbs[idx] = ((Number) value).doubleValue();
                    }
                }
            }
            
            for (int i = 0; i < expectedProbsNode.size(); i++) {
                double expectedProb = expectedProbsNode.get(i).asDouble();
                double probError = Math.abs(expectedProb - actualProbs[i]);
                maxProbError = Math.max(maxProbError, probError);
                sumProbError += probError;
                assertTrue(probError <= PROBABILITY_TOLERANCE, "Probability diff " + probError + " > tolerance for class " + i + " on vector " + vector.get("id"));
            }
            xgbPasses++;
        }
        
        // Output Reports
        StringBuilder report = new StringBuilder();
        report.append("=========================================\n");
        report.append("Runtime Verification Report\n");
        report.append("=========================================\n\n");
        report.append("Vectors Tested: ").append(totalTested).append("\n\n");
        
        report.append("Isolation Forest\n----------------\n");
        report.append("Passed: ").append(ifPasses).append("/").append(totalTested).append("\n");
        report.append("Mapper Selected: ").append(isolationForestMapper.getClass().getSimpleName()).append("\n");
        report.append(String.format("Max Error: %.9f\n", maxScoreError));
        report.append(String.format("Avg Error: %.9f\n\n", sumScoreError / totalTested));
        
        report.append("XGBoost\n--------\n");
        report.append("Prediction Accuracy: ").append(xgbPasses).append("/").append(totalTested).append("\n");
        report.append("Mapper Selected: ").append(xgboostMapper.getClass().getSimpleName()).append("\n");
        report.append(String.format("Max Probability Diff: %.9f\n", maxProbError));
        report.append(String.format("Avg Probability Diff: %.9f\n\n", sumProbError / (totalTested * 2))); // Assuming 2 classes
        
        report.append("Status:\nPASS\n");
        report.append("=========================================\n");
        
        Files.write(Paths.get("/home/mahanth-s/sdnproject/data/verification/verification_report.md"), report.toString().getBytes());
        
        com.fasterxml.jackson.databind.node.ObjectNode resultsNode = mapper.createObjectNode();
        resultsNode.put("vectorsTested", totalTested);
        resultsNode.put("isolationForestPassed", ifPasses);
        resultsNode.put("xgboostPassed", xgbPasses);
        resultsNode.put("maxScoreError", maxScoreError);
        resultsNode.put("maxProbError", maxProbError);
        resultsNode.put("status", "PASS");
        
        mapper.writerWithDefaultPrettyPrinter().writeValue(new File("/home/mahanth-s/sdnproject/data/verification/verification_results.json"), resultsNode);
    }
}
