package org.sdnsentinel.security.ml;

import org.junit.Before;
import org.junit.Test;
import org.onlab.packet.MacAddress;
import org.onlab.packet.VlanId;
import org.onosproject.net.DeviceId;
import org.onosproject.net.HostId;
import org.sdnsentinel.security.impl.ml.MLInferenceServiceImpl;
import org.sdnsentinel.security.model.ml.FlowFeatureVector;
import org.sdnsentinel.security.model.ml.MLContext;
import org.sdnsentinel.security.model.ml.PredictionResult;

import java.lang.reflect.Method;
import java.time.Instant;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Validates MLInferenceServiceImpl against Python parity.
 */
public class MLInferenceServiceTest {

    private MLInferenceServiceImpl inferenceService;

    @Before
    public void setUp() throws Exception {
        inferenceService = new MLInferenceServiceImpl();
        // Use reflection to call the protected activate method
        Method activateMethod = MLInferenceServiceImpl.class.getDeclaredMethod("activate");
        activateMethod.setAccessible(true);
        activateMethod.invoke(inferenceService);
    }

    @Test
    public void testSample0Parity() {
        // Zeros
        double[] features = new double[40];
        FlowFeatureVector vector = new FlowFeatureVector(features);
        MLContext context = new MLContext(
                HostId.hostId("00:00:00:00:00:01/None"),
                DeviceId.deviceId("of:0000000000000001"),
                MacAddress.valueOf("00:00:00:00:00:01"),
                VlanId.NONE,
                Instant.now(),
                vector
        );

        PredictionResult result = inferenceService.predict(context);
        
        assertNotNull(result);
        assertEquals("Should predict Class 0 (Benign)", 0, result.getPredictedClass());
        
        // From python decision_function: 0.201221
        assertEquals("Decision function parity mismatch", 0.201221, result.getAnomalyScore(), 1e-5);
        
        // From python confidence: 0.999987
        assertEquals("Confidence parity mismatch", 0.999987, result.getConfidence(), 1e-4);
    }

    @Test
    public void testSample1Parity() {
        // Ones
        double[] features = new double[40];
        for (int i = 0; i < 40; i++) features[i] = 1.0;
        
        FlowFeatureVector vector = new FlowFeatureVector(features);
        MLContext context = new MLContext(
                HostId.hostId("00:00:00:00:00:02/None"),
                DeviceId.deviceId("of:0000000000000001"),
                MacAddress.valueOf("00:00:00:00:00:02"),
                VlanId.NONE,
                Instant.now(),
                vector
        );

        PredictionResult result = inferenceService.predict(context);
        
        assertNotNull(result);
        assertEquals("Should predict Class 0 (Benign)", 0, result.getPredictedClass());
        
        // From python decision_function: 0.165463
        assertEquals("Decision function parity mismatch", 0.165463, result.getAnomalyScore(), 1e-5);
        
        // From python confidence: 0.998547
        assertEquals("Confidence parity mismatch", 0.998547, result.getConfidence(), 1e-4);
    }
    
    @Test
    public void testSample2Parity() {
        // Halves
        double[] features = new double[40];
        for (int i = 0; i < 40; i++) features[i] = 0.5;
        
        FlowFeatureVector vector = new FlowFeatureVector(features);
        MLContext context = new MLContext(
                HostId.hostId("00:00:00:00:00:03/None"),
                DeviceId.deviceId("of:0000000000000001"),
                MacAddress.valueOf("00:00:00:00:00:03"),
                VlanId.NONE,
                Instant.now(),
                vector
        );

        PredictionResult result = inferenceService.predict(context);
        
        assertNotNull(result);
        assertEquals("Should predict Class 0 (Benign)", 0, result.getPredictedClass());
        
        // From python decision_function: 0.185661
        assertEquals("Decision function parity mismatch", 0.185661, result.getAnomalyScore(), 1e-5);
        
        // From python confidence: 0.999288
        assertEquals("Confidence parity mismatch", 0.999288, result.getConfidence(), 1e-4);
    }
}
