package org.sdnsentinel;

import org.dmg.pmml.PMML;
import org.dmg.pmml.FieldName;
import org.jpmml.evaluator.*;
import java.io.*;
import java.util.*;
import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonArray;

public class Validator {
    public static void main(String[] args) throws Exception {
        String baseDir = "/home/mahanth-s/sdnproject/ml_training_v2/";
        String modelDir = new File(baseDir, "export").exists() ? baseDir + "export/" : baseDir + "models_v2/";
        
        // 1. Load Scaler
        Gson gson = new Gson();
        JsonObject scalerJson = gson.fromJson(new FileReader(modelDir + "scaler_v2.json"), JsonObject.class);
        JsonArray meanArray = scalerJson.getAsJsonArray("mean");
        JsonArray scaleArray = scalerJson.getAsJsonArray("scale");
        double[] mean = new double[meanArray.size()];
        double[] scale = new double[scaleArray.size()];
        for(int i=0; i<mean.length; i++){
            mean[i] = meanArray.get(i).getAsDouble();
            scale[i] = scaleArray.get(i).getAsDouble();
        }
        
        // 2. Load Models
        Evaluator isoEval = new LoadingModelEvaluatorBuilder().load(new File(modelDir + "isolation_forest_v2.pmml")).build();
        isoEval.verify();
        Evaluator xgbEval = new LoadingModelEvaluatorBuilder().load(new File(modelDir + "xgboost_v2.pmml")).build();
        xgbEval.verify();
        
        List<InputField> isoFields = isoEval.getInputFields();
        List<InputField> xgbFields = xgbEval.getInputFields();
        
        // 3. Load 1000 rows
        BufferedReader reader = new BufferedReader(new FileReader(baseDir + "test_1000.csv"));
        PrintWriter writer = new PrintWriter(new FileWriter(baseDir + "java_results.csv"));
        writer.println("IF_Score,Anomaly_Score,Prob_Normal,Prob_Attack,Label");
        
        String line = reader.readLine(); // header
        while ((line = reader.readLine()) != null) {
            String[] parts = line.split(",");
            if (parts.length < 40) continue;
            
            // Parse and scale raw features
            Map<String, Object> scaledFeatures = new LinkedHashMap<>();
            double[] rawFeatures = new double[40];
            for (int i = 0; i < 40; i++) {
                double val = Double.parseDouble(parts[i]);
                double scaledVal = (val - mean[i]) / scale[i];
                scaledFeatures.put("x" + i, scaledVal);
            }
            
            // Eval IF
            Map<FieldName, FieldValue> isoArgs = new LinkedHashMap<>();
            for (InputField field : isoFields) {
                String name = field.getName().getValue();
                Object val = scaledFeatures.get(name);
                if (val != null) isoArgs.put(field.getName(), field.prepare(val));
            }
            Map<FieldName, ?> isoRes = isoEval.evaluate(isoArgs);
            double ifScore = (Double) isoRes.get(FieldName.create("decisionFunction"));
            
            // Normalize anomaly_score
            double min = 0.31400548678981244;
            double max = 0.7494057308160557;
            double normalizedIf = Math.max(0.0, (ifScore - min) / (max - min));
            normalizedIf = Math.min(1.0, normalizedIf);
            
            // Eval XGB
            Map<FieldName, FieldValue> xgbArgs = new LinkedHashMap<>();
            scaledFeatures.put("anomaly_score", normalizedIf);
            for (InputField field : xgbFields) {
                String name = field.getName().getValue();
                Object val = scaledFeatures.get(name);
                if (val != null) xgbArgs.put(field.getName(), field.prepare(val));
            }
            Map<FieldName, ?> xgbRes = xgbEval.evaluate(xgbArgs);
            
            String label = (String) xgbRes.get(FieldName.create("Label"));
            ProbabilityDistribution probObj = (ProbabilityDistribution) xgbRes.get(FieldName.create("Probability"));
            double probNormal = probObj.getProbability("Normal");
            double probAttack = probObj.getProbability("Attack");
            
            writer.println(ifScore + "," + normalizedIf + "," + probNormal + "," + probAttack + "," + label);
        }
        reader.close();
        writer.close();
    }
}
