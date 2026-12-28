package org.sdnsentinel.security.ml;

import org.junit.Before;
import org.junit.Test;
import org.onlab.packet.MacAddress;
import org.sdnsentinel.security.impl.ml.FlowStateMachineManagerImpl;
import org.sdnsentinel.security.model.ml.EvaluationResult;
import org.sdnsentinel.security.model.ml.FlowContext;
import org.sdnsentinel.security.model.ml.FlowContext.FlowState;
import org.sdnsentinel.security.model.ml.FlowFeatureVector;
import org.sdnsentinel.security.model.ml.MLContext;
import org.sdnsentinel.security.model.ml.PredictionResult;
import org.sdnsentinel.security.service.ml.FeatureExtractor;
import org.sdnsentinel.security.service.ml.MLInferenceService;
import org.sdnsentinel.security.service.ml.ShadowInferenceService;

import static org.junit.Assert.*;
import static org.mockito.Mockito.*;

public class FlowStateMachineManagerImplTest {

    private FlowStateMachineManagerImpl manager;
    private FeatureExtractor mockExtractor;
    private MLInferenceService mockInference;
    private ShadowInferenceService mockShadow;
    private FlowContext context;

    @Before
    public void setUp() throws Exception {
        mockExtractor = mock(FeatureExtractor.class);
        mockInference = mock(MLInferenceService.class);
        mockShadow = mock(ShadowInferenceService.class);
        
        manager = new FlowStateMachineManagerImpl();
        
        java.lang.reflect.Field f1 = manager.getClass().getDeclaredField("featureExtractor");
        f1.setAccessible(true);
        f1.set(manager, mockExtractor);
        
        java.lang.reflect.Field f2 = manager.getClass().getDeclaredField("mlInferenceService");
        f2.setAccessible(true);
        f2.set(manager, mockInference);
        
        java.lang.reflect.Field f3 = manager.getClass().getDeclaredField("shadowInferenceService");
        f3.setAccessible(true);
        f3.set(manager, mockShadow);
        
        java.lang.reflect.Field f4 = manager.getClass().getDeclaredField("attackThreshold");
        f4.setAccessible(true);
        f4.set(manager, 0.90);
        
        java.lang.reflect.Field f5 = manager.getClass().getDeclaredField("inspectThreshold");
        f5.setAccessible(true);
        f5.set(manager, 0.75);

        context = new FlowContext("test-flow", "10.0.0.1", MacAddress.valueOf(1), MacAddress.valueOf(2), 1000L);
    }

    @Test
    public void testNormalTraffic() {
        when(mockExtractor.extract(any())).thenReturn(new FlowFeatureVector(new double[40]));
        when(mockInference.predict(any())).thenReturn(new PredictionResult(0, 0.1, -0.5, false, 10));

        EvaluationResult result = manager.processMlEvaluation(context);

        assertTrue(result.isSuccess());
        assertEquals(FlowState.BYPASS, result.getResultingState());
        assertEquals(FlowState.BYPASS, context.getCurrentState());
        verify(mockShadow, times(1)).processShadowInference(any(MLContext.class));
    }

    @Test
    public void testFalsePositive() {
        when(mockExtractor.extract(any())).thenReturn(new FlowFeatureVector(new double[40]));
        // IF triggers outlier, but XGBoost says confidence is low (0.40)
        when(mockInference.predict(any())).thenReturn(new PredictionResult(1, 0.40, 0.8, true, 10));

        EvaluationResult result = manager.processMlEvaluation(context);

        assertTrue(result.isSuccess());
        assertEquals(FlowState.BYPASS, result.getResultingState());
        assertEquals(FlowState.BYPASS, context.getCurrentState());
        verify(mockShadow, times(1)).processShadowInference(any(MLContext.class));
    }

    @Test
    public void testSuspiciousTraffic() {
        when(mockExtractor.extract(any())).thenReturn(new FlowFeatureVector(new double[40]));
        // IF triggers outlier, XGBoost says confidence is mid (0.80) -> SUSPICIOUS
        when(mockInference.predict(any())).thenReturn(new PredictionResult(1, 0.80, 0.8, true, 10));

        EvaluationResult result = manager.processMlEvaluation(context);

        assertTrue(result.isSuccess());
        assertEquals(FlowState.SUSPICIOUS, result.getResultingState());
        assertEquals(FlowState.SUSPICIOUS, context.getCurrentState());
        verify(mockShadow, times(1)).processShadowInference(any(MLContext.class));
    }

    @Test
    public void testAttackTraffic() {
        when(mockExtractor.extract(any())).thenReturn(new FlowFeatureVector(new double[40]));
        // IF triggers outlier, XGBoost says confidence is high (0.97) -> ATTACK -> BLOCKED
        when(mockInference.predict(any())).thenReturn(new PredictionResult(1, 0.97, 0.9, true, 10));

        EvaluationResult result = manager.processMlEvaluation(context);

        assertTrue(result.isSuccess());
        assertEquals(FlowState.BLOCKED, result.getResultingState());
        assertEquals(FlowState.BLOCKED, context.getCurrentState());
        verify(mockShadow, times(1)).processShadowInference(any(MLContext.class));
    }

    @Test
    public void testFeatureExtractionFailure() {
        when(mockExtractor.extract(any())).thenReturn(null);

        EvaluationResult result = manager.processMlEvaluation(context);

        assertFalse(result.isSuccess());
        assertEquals("Feature extraction returned null", result.getReason());
        // State transitions to INSPECTING initially, but since it fails, it halts there.
        // It will be reset to NOT_EVALUATED by FlowContextManager, but FlowState remains INSPECTING 
        // until the next attempt.
        verify(mockInference, never()).predict(any());
        verify(mockShadow, never()).processShadowInference(any());
    }

    @Test
    public void testMLInferenceFailure() {
        when(mockExtractor.extract(any())).thenReturn(new FlowFeatureVector(new double[40]));
        when(mockInference.predict(any())).thenReturn(null);

        EvaluationResult result = manager.processMlEvaluation(context);

        assertFalse(result.isSuccess());
        assertEquals("ML inference returned null", result.getReason());
        verify(mockShadow, never()).processShadowInference(any());
    }

    @Test
    public void testExceptionPath() {
        when(mockExtractor.extract(any())).thenThrow(new RuntimeException("Simulated Extractor Crash"));

        EvaluationResult result = manager.processMlEvaluation(context);

        assertFalse(result.isSuccess());
        assertEquals("Simulated Extractor Crash", result.getReason());
        verify(mockInference, never()).predict(any());
        verify(mockShadow, never()).processShadowInference(any());
    }
}
