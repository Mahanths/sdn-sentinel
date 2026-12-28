package org.sdnsentinel.security.ml;

import org.junit.Test;
import org.onlab.packet.MacAddress;
import org.sdnsentinel.security.impl.ml.FeatureExtractorImpl;
import org.sdnsentinel.security.model.ml.FlowAccumulator;
import org.sdnsentinel.security.model.ml.FlowFeatureVector;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;

/**
 * Validates FeatureExtractor mathematically converts a FlowAccumulator into the correct CIC-IDS schema.
 */
public class FeatureExtractorTest {

    private final FeatureExtractorImpl extractor = new FeatureExtractorImpl();
    private final long startTime = 1000000;
    private final MacAddress srcMac = MacAddress.valueOf("00:00:00:00:00:01");
    private final MacAddress dstMac = MacAddress.valueOf("00:00:00:00:00:02");

    @Test
    public void testExtractionLogic() {
        FlowAccumulator acc = new FlowAccumulator("flow1", srcMac, dstMac, startTime);

        // Simulate Flow:
        // Pkt 1: Fwd, 100 bytes, t=0
        acc.recordPacket(true, 100, startTime, 20, false, false);
        
        // Pkt 2: Fwd, 150 bytes, t=10ms
        acc.recordPacket(true, 150, startTime + 10, 20, true, false);
        
        // Pkt 3: Bwd, 200 bytes, t=30ms (IAT=20ms from last pkt, Bwd IAT=N/A, Fwd IAT=N/A)
        acc.recordPacket(false, 200, startTime + 30, 32, false, true);

        // Pkt 4: Bwd, 50 bytes, t=60ms (IAT=30ms, Bwd IAT=30ms)
        acc.recordPacket(false, 50, startTime + 60, 20, true, false);

        FlowFeatureVector vector = extractor.extract(acc);
        assertNotNull(vector);
        double[] f = vector.getFeatures();
        
        assertEquals(40, f.length);

        // Flow Duration (60ms = 60000us)
        assertEquals(60000.0, f[0], 0.001);
        
        // Tot Fwd Pkts
        assertEquals(2.0, f[1], 0.001);
        
        // Tot Bwd Pkts
        assertEquals(2.0, f[2], 0.001);
        
        // TotLen Fwd Pkts (100 + 150)
        assertEquals(250.0, f[3], 0.001);
        
        // TotLen Bwd Pkts (200 + 50)
        assertEquals(250.0, f[4], 0.001);

        // Fwd Pkt Len Max (150)
        assertEquals(150.0, f[5], 0.001);
        
        // Fwd Pkt Len Min (100)
        assertEquals(100.0, f[6], 0.001);

        // Fwd Pkt Len Mean (125)
        assertEquals(125.0, f[7], 0.001);
        
        // Fwd Pkt Len Std
        assertEquals(35.355, f[8], 0.01);

        // Bwd Pkt Len Max (200)
        assertEquals(200.0, f[9], 0.001);
        
        // Bwd Pkt Len Min (50)
        assertEquals(50.0, f[10], 0.001);
        
        // Bwd Pkt Len Mean (125)
        assertEquals(125.0, f[11], 0.001);
        
        // Bwd Pkt Len Std
        assertEquals(106.066, f[12], 0.01);

        // Flow Bytes/s (500 bytes / 0.06s = 8333.333)
        assertEquals(8333.333, f[13], 0.1);
        
        // Flow Pkts/s (4 pkts / 0.06s = 66.666)
        assertEquals(66.666, f[14], 0.1);

        // Flow IAT Mean (10+20+30)/3 = 20ms = 20000us
        assertEquals(20000.0, f[15], 0.001);

        // Fwd PSH Flags (1)
        assertEquals(1.0, f[29], 0.001);
        
        // Bwd URG Flags (1)
        assertEquals(1.0, f[32], 0.001);
        
        // Fwd Header Len (40)
        assertEquals(40.0, f[33], 0.001);
        
        // Bwd Header Len (52)
        assertEquals(52.0, f[34], 0.001);
        
        // Pkt Len Min (50)
        assertEquals(50.0, f[37], 0.001);
        
        // Pkt Len Max (200)
        assertEquals(200.0, f[38], 0.001);
        
        // Pkt Len Mean (125)
        assertEquals(125.0, f[39], 0.001);
    }

    @Test
    public void testEmptyFlow() {
        FlowAccumulator acc = new FlowAccumulator("flow_empty", srcMac, dstMac, startTime);
        FlowFeatureVector vector = extractor.extract(acc);
        assertNotNull(vector);
        
        double[] f = vector.getFeatures();
        // Should not throw divide by zero and should populate 0s
        assertEquals(0.0, f[1], 0.0);
        assertEquals(0.0, f[13], 0.0); // Flow Bytes/s
        assertEquals(0.0, f[14], 0.0); // Flow Pkts/s
    }

    @Test
    public void testOnePacket() {
        FlowAccumulator acc = new FlowAccumulator("flow_single", srcMac, dstMac, startTime);
        acc.recordPacket(true, 100, startTime + 10, 20, false, false);
        
        FlowFeatureVector vector = extractor.extract(acc);
        double[] f = vector.getFeatures();
        
        assertEquals(1.0, f[1], 0.0); // 1 Fwd pkt
        assertEquals(0.0, f[2], 0.0); // 0 Bwd pkts
        assertEquals(0.0, f[8], 0.0); // Fwd Pkt Len Std should be 0, not NaN
        assertEquals(0.0, f[16], 0.0); // Flow IAT Std should be 0
    }

    @Test
    public void testForwardOnly() {
        FlowAccumulator acc = new FlowAccumulator("flow_fwd", srcMac, dstMac, startTime);
        acc.recordPacket(true, 100, startTime + 10, 20, false, false);
        acc.recordPacket(true, 200, startTime + 20, 20, false, false);
        
        FlowFeatureVector vector = extractor.extract(acc);
        double[] f = vector.getFeatures();
        
        assertEquals(2.0, f[1], 0.0); // 2 Fwd pkts
        assertEquals(0.0, f[2], 0.0); // 0 Bwd pkts
        assertEquals(0.0, f[9], 0.0); // Bwd Pkt Len Max
        assertEquals(150.0, f[7], 0.0); // Fwd Pkt Len Mean
        assertEquals(70.71, f[8], 0.01); // Fwd Pkt Len Std
    }

    @Test
    public void testBackwardOnly() {
        FlowAccumulator acc = new FlowAccumulator("flow_bwd", srcMac, dstMac, startTime);
        acc.recordPacket(false, 300, startTime + 10, 20, false, false);
        acc.recordPacket(false, 400, startTime + 30, 20, false, false);
        
        FlowFeatureVector vector = extractor.extract(acc);
        double[] f = vector.getFeatures();
        
        assertEquals(0.0, f[1], 0.0); // 0 Fwd pkts
        assertEquals(2.0, f[2], 0.0); // 2 Bwd pkts
        assertEquals(0.0, f[5], 0.0); // Fwd Pkt Len Max
        assertEquals(350.0, f[11], 0.0); // Bwd Pkt Len Mean
        assertEquals(70.71, f[12], 0.01); // Bwd Pkt Len Std
    }
}
