package org.sdnsentinel.security.ml;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.Test;
import org.onlab.packet.MacAddress;
import org.sdnsentinel.security.impl.ml.FeatureExtractorImpl;
import org.sdnsentinel.security.model.ml.FlowAccumulator;
import org.sdnsentinel.security.model.ml.FlowFeatureVector;

import java.io.File;
import java.io.IOException;
import java.util.Iterator;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Validates that Java FeatureExtractor mathematically mirrors the Python reference implementation.
 */
public class FeatureParityTest {

    @Test
    public void testFeatureParityAgainstPython() throws IOException {
        File flowsFile = new File("/home/mahanth-s/sdnproject/test_flows.json");
        File expectedFeaturesFile = new File("/home/mahanth-s/sdnproject/expected_features.json");
        
        if (!flowsFile.exists() || !expectedFeaturesFile.exists()) {
            System.out.println("Skipping testFeatureParityAgainstPython as JSON files do not exist");
            return;
        }

        ObjectMapper mapper = new ObjectMapper();
        JsonNode flowsNode = mapper.readTree(flowsFile);
        JsonNode expectedNode = mapper.readTree(expectedFeaturesFile);

        FeatureExtractorImpl extractor = new FeatureExtractorImpl();
        MacAddress srcMac = MacAddress.valueOf("00:00:00:00:00:01");
        MacAddress dstMac = MacAddress.valueOf("00:00:00:00:00:02");

        for (JsonNode flowDef : flowsNode) {
            String flowId = flowDef.get("flow_id").asText();
            JsonNode packets = flowDef.get("packets");
            
            // Build Java Accumulator
            long startTime = packets.size() > 0 ? packets.get(0).get("timestamp").asLong() : 0;
            FlowAccumulator acc = new FlowAccumulator(flowId, srcMac, dstMac, startTime);
            
            for (JsonNode pkt : packets) {
                long t = pkt.get("timestamp").asLong();
                int length = pkt.get("length").asInt();
                int headerLength = pkt.get("headerLength").asInt();
                boolean psh = pkt.get("psh").asBoolean();
                boolean urg = pkt.get("urg").asBoolean();
                boolean isFwd = pkt.get("direction").asText().equals("forward");
                
                acc.recordPacket(isFwd, length, t, headerLength, psh, urg);
            }
            
            // Extract features in Java
            FlowFeatureVector javaVector = extractor.extract(acc);
            double[] javaFeatures = javaVector.getFeatures();
            
            // Extract expected features from Python JSON
            JsonNode expectedFeaturesNode = expectedNode.get(flowId);
            assertNotNull("Missing expected features for " + flowId, expectedFeaturesNode);
            
            double[] pythonFeatures = new double[40];
            for (int i = 0; i < 40; i++) {
                pythonFeatures[i] = expectedFeaturesNode.get(i).asDouble();
            }
            
            // Compare
            for (int i = 0; i < 40; i++) {
                assertEquals("Feature " + i + " mismatch for flow " + flowId, pythonFeatures[i], javaFeatures[i], 1e-4);
            }
        }
    }
}
