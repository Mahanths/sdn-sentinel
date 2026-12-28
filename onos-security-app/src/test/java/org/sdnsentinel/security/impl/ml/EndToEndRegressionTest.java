package org.sdnsentinel.security.impl.ml;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.onlab.packet.MacAddress;
import org.sdnsentinel.security.model.ml.EvaluationResult;
import org.sdnsentinel.security.model.ml.FlowAccumulator;
import org.sdnsentinel.security.model.ml.FlowContext;
import org.sdnsentinel.security.model.ml.FlowFeatureVector;
import org.sdnsentinel.security.model.ml.MLContext;
import org.sdnsentinel.security.model.ml.PredictionResult;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

@TestInstance(TestInstance.Lifecycle.PER_CLASS)
public class EndToEndRegressionTest {

    private static final Logger log = LoggerFactory.getLogger(EndToEndRegressionTest.class);
    private static final String TEST_FLOWS_FILE = "/home/mahanth-s/sdnproject/test_flows.json";
    private static final String OUTPUT_RESULTS_FILE = "/home/mahanth-s/sdnproject/data/verification/java_e2e_results.json";

    private FeatureExtractorImpl featureExtractor;
    private MLInferenceServiceImpl mlInferenceService;
    private FlowStateMachineManagerImpl stateMachineManager;

    @BeforeAll
    public void setUp() throws Exception {
        // Init Feature Extractor
        featureExtractor = new FeatureExtractorImpl();

        // Init ML Inference Service
        mlInferenceService = new MLInferenceServiceImpl();
        // Since we are not in OSGi container, manually set paths
        java.lang.reflect.Field pmmlField = MLInferenceServiceImpl.class.getDeclaredField("anomalyPmmlPath");
        pmmlField.setAccessible(true);
        pmmlField.set(mlInferenceService, "/models/isolation_forest_v3.pmml");

        java.lang.reflect.Field xgbField = MLInferenceServiceImpl.class.getDeclaredField("xgboostPmmlPath");
        xgbField.setAccessible(true);
        xgbField.set(mlInferenceService, "/models/xgboost_v3.pmml");

        java.lang.reflect.Field cfgField = MLInferenceServiceImpl.class.getDeclaredField("cfgService");
        cfgField.setAccessible(true);
        cfgField.set(mlInferenceService, org.mockito.Mockito.mock(org.onosproject.cfg.ComponentConfigService.class));

        mlInferenceService.activate();

        // Init State Machine
        stateMachineManager = new FlowStateMachineManagerImpl();
        // Wire dependencies
        java.lang.reflect.Field feField = FlowStateMachineManagerImpl.class.getDeclaredField("featureExtractor");
        feField.setAccessible(true);
        feField.set(stateMachineManager, featureExtractor);

        java.lang.reflect.Field mlField = FlowStateMachineManagerImpl.class.getDeclaredField("mlInferenceService");
        mlField.setAccessible(true);
        mlField.set(stateMachineManager, mlInferenceService);

        // We use a dummy ShadowInferenceService since we don't have the real one available without full container
        java.lang.reflect.Field shadowField = FlowStateMachineManagerImpl.class.getDeclaredField("shadowInferenceService");
        shadowField.setAccessible(true);
        shadowField.set(stateMachineManager, new org.sdnsentinel.security.service.ml.ShadowInferenceService() {
            @Override
            public void processShadowInference(MLContext context) {
                // Do nothing
            }
        });
    }

    @Test
    public void runE2ERegression() throws Exception {
        ObjectMapper mapper = new ObjectMapper();
        List<Map<String, Object>> flows = mapper.readValue(new File(TEST_FLOWS_FILE), new TypeReference<List<Map<String, Object>>>() {});

        List<Map<String, Object>> results = new ArrayList<>();

        for (Map<String, Object> flowDict : flows) {
            String flowId = (String) flowDict.get("flow_id");
            List<Map<String, Object>> packets = (List<Map<String, Object>>) flowDict.get("packets");

            // Build accumulator
            FlowAccumulator acc = new FlowAccumulator(flowId, MacAddress.valueOf("00:00:00:00:00:01"), MacAddress.valueOf("00:00:00:00:00:02"), 0L);
            
            for (Map<String, Object> pkt : packets) {
                long timestamp = ((Number) pkt.get("timestamp")).longValue();
                boolean isForward = pkt.get("direction").equals("forward");
                int length = ((Number) pkt.get("length")).intValue();
                int headerLength = ((Number) pkt.get("headerLength")).intValue();
                boolean psh = (Boolean) pkt.get("psh");
                boolean urg = (Boolean) pkt.get("urg");

                acc.recordPacket(isForward, length, timestamp, headerLength, psh, urg);
            }

            // 1. Extract Features
            FlowFeatureVector featureVector = featureExtractor.extract(acc);
            double[] features = featureVector.getFeatures();

            // Validate Features
            assertEquals(40, features.length, "Must be exactly 40 features");
            for (int i = 0; i < features.length; i++) {
                assertFalse(Double.isNaN(features[i]), "Feature " + i + " is NaN");
                assertFalse(Double.isInfinite(features[i]), "Feature " + i + " is Infinity");
            }

            // 2. Perform ML Inference
            MLContext mlContext = new MLContext(
                org.onosproject.net.HostId.hostId(acc.getSourceMac(), org.onlab.packet.VlanId.NONE),
                org.onosproject.net.DeviceId.deviceId("of:0000000000000001"),
                acc.getSourceMac(),
                org.onlab.packet.VlanId.NONE,
                Instant.now(),
                featureVector
            );

            PredictionResult prediction = mlInferenceService.predict(mlContext);
            assertNotNull(prediction, "Prediction must not be null");

            // 3. Perform State Machine Gating
            FlowContext flowContext = new FlowContext(flowId, "10.0.0.1", acc.getSourceMac(), acc.getDestinationMac(), 0L);
            // Replace accumulator with ours since we populated it
            java.lang.reflect.Field accField = FlowContext.class.getDeclaredField("accumulator");
            accField.setAccessible(true);
            accField.set(flowContext, acc);
            
            EvaluationResult eval = stateMachineManager.processMlEvaluation(flowContext);
            
            double prob0 = prediction.getPredictedClass() == 0 ? prediction.getConfidence() : 1.0 - prediction.getConfidence();
            double prob1 = prediction.getPredictedClass() == 1 ? prediction.getConfidence() : 1.0 - prediction.getConfidence();

            Map<String, Object> resMap = new LinkedHashMap<>();
            resMap.put("flow_id", flowId);
            resMap.put("features", features);
            resMap.put("anomaly_score", prediction.getAnomalyScore());
            resMap.put("is_anomaly", prediction.isOutlier());
            resMap.put("predicted_class", prediction.getPredictedClass());
            resMap.put("confidence", prediction.getConfidence());
            resMap.put("probability_vector", new double[] { prob0, prob1 });
            resMap.put("final_state", flowContext.getCurrentState().name());
            resMap.put("action", eval.getResultingState() != null ? eval.getResultingState().name() : "ERROR");

            results.add(resMap);
        }

        // Dump results
        mapper.writerWithDefaultPrettyPrinter().writeValue(new File(OUTPUT_RESULTS_FILE), results);
        assertTrue(new File(OUTPUT_RESULTS_FILE).exists());
    }
}
