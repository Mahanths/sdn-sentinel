package org.sdnsentinel.telemetry;

import org.sdnsentinel.ml.FeatureExtractor;
import org.sdnsentinel.ml.FlowAccumulator;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

public class FeatureParityHarness {
    public static void main(String[] args) throws Exception {
        if (args.length < 2) {
            System.err.println("Usage: FeatureParityHarness <input.json> <output.json>");
            System.exit(1);
        }

        String inputFile = args[0];
        String outputFile = args[1];

        ObjectMapper mapper = new ObjectMapper();
        JsonNode root = mapper.readTree(new File(inputFile));
        
        FeatureExtractor extractor = new FeatureExtractor();
        List<double[]> allOutputs = new ArrayList<>();

        for (JsonNode flowNode : root) {
            String flowId = flowNode.has("flow_id") ? flowNode.get("flow_id").asText() : "test";
            JsonNode packets = flowNode.get("packets");
            
            if (packets == null || packets.size() == 0) {
                allOutputs.add(new double[40]);
                continue;
            }
            
            long startTime = packets.get(0).get("timestamp").asLong();
            FlowAccumulator accumulator = new FlowAccumulator(flowId, "", "", startTime);
            
            for (JsonNode pkt : packets) {
                boolean isFwd = pkt.get("direction").asText().equals("forward");
                int length = pkt.get("length").asInt();
                long timestamp = pkt.get("timestamp").asLong();
                int headerLen = pkt.has("headerLength") ? pkt.get("headerLength").asInt() : 20;
                boolean psh = pkt.has("psh") ? pkt.get("psh").asBoolean() : false;
                boolean urg = pkt.has("urg") ? pkt.get("urg").asBoolean() : false;
                int window = pkt.has("tcpWindowSize") ? pkt.get("tcpWindowSize").asInt() : 0;
                
                accumulator.recordPacket(isFwd, length, timestamp, headerLen, psh, urg, window);
            }
            
            double[] features = extractor.extract(accumulator);
            allOutputs.add(features);
        }
        
        mapper.writeValue(new File(outputFile), allOutputs);
    }
}
