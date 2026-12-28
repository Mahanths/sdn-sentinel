package org.sdnsentinel.ml;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

import java.util.List;

public class FeatureListParityTest {
    
    @Test
    public void testFeatureListParity() {
        MLInferenceService service = new MLInferenceService();
        service.loadModels();
        List<String> featureNames = service.getFeatureNames();
        
        assertNotNull(featureNames, "Feature names should be loaded");
        assertEquals(40, featureNames.size(), "Exactly 40 features should be loaded from JSON");
        
        // Assert some key features exist in the right order
        assertEquals("Fwd Packet Length Mean", featureNames.get(0));
        assertEquals("Init Fwd Win Byts", featureNames.get(28));
        assertEquals("Bwd Packet Length Min", featureNames.get(39));
        
        System.out.println("Feature Parity Test Passed! Loaded exactly 40 matching features.");
    }
}
