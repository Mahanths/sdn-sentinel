package org.sdnsentinel.ml;

import java.util.Arrays;

public class Phase6BTest {
    public static void main(String[] args) {
        MLInferenceService service = new MLInferenceService();
        service.loadModels();
        
        double[] rawFeatures = {64.0, 0.0, 5756.087587659217, 64.0, 0.0, 64.0, 4.8911E7, 20.0, 11121.191450659388, 64.0, 0.0, 4399.0, 64.0, 4000.0, 64.0, 0.0, 22000.0, 89.93886855717527, 0.0, 64.0, 811.8976774864443, 0.0, 11121.191450659388, 0.0, -1.0, 0.0, 89.93886855717527, 0.0, 0.0, 0.0, 0.0, 281536.0, 811.8976774864443, 87980.0, 0.0, 0.0, 0.0, 64.0, 0.0, 0.0};
        
        System.out.println("Running inference...");
        MLInferenceService.PredictionResult res = service.predict(rawFeatures);
        
        System.out.println("Class: " + res.predictedClass);
        System.out.println("Confidence: " + res.confidence);
        System.out.println("Anomaly Score: " + res.anomalyScore);
    }
}
