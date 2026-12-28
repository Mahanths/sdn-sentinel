package org.sdnsentinel.telemetry;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

import org.sdnsentinel.ml.FlowAccumulator;
import org.sdnsentinel.ml.FeatureExtractor;

public class FeatureEquivalenceTest {
    
    @Test
    public void testZeroDurationRates() {
        FlowAccumulator acc = new FlowAccumulator("id", "src", "dst", 1000);
        // Simulate a 1 packet flow (duration = 0)
        acc.recordPacket(true, 50, 1000, 20, false, false, 8192);
        
        FeatureExtractor extractor = new FeatureExtractor();
        double[] features = extractor.extract(acc);
        
        // Assert Bytes/s and Pkts/s are exactly 0.0 (like CICFlowMeter's NaN/0 handling)
        assertEquals(0.0, features[2], 0.0001, "Flow Byts/s should be 0.0 for duration=0");
        assertEquals(0.0, features[17], 0.0001, "Flow Pkts/s should be 0.0 for duration=0");
        assertEquals(0.0, features[26], 0.0001, "Fwd Pkts/s should be 0.0 for duration=0");
        assertEquals(0.0, features[23], 0.0001, "Bwd Pkts/s should be 0.0 for duration=0");
    }
}
