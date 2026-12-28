package org.sdnsentinel.validator;

import org.pcap4j.core.*;
import org.pcap4j.packet.*;
import org.sdnsentinel.ml.FlowAccumulator;
import org.sdnsentinel.ml.FeatureExtractor;
import org.sdnsentinel.ml.MLInferenceService;

import java.util.HashMap;
import java.util.Map;
import java.util.Arrays;
import java.util.List;
import java.util.ArrayList;
import java.io.FileWriter;
import java.io.PrintWriter;

public class MLValidatorApp {

    private static final long FLOW_TIMEOUT_MS = 5000; // 5 seconds idle timeout for live capture

    private static class FlowState {
        FlowAccumulator accumulator;
        long lastSeenMs;
        
        FlowState(FlowAccumulator accumulator, long lastSeenMs) {
            this.accumulator = accumulator;
            this.lastSeenMs = lastSeenMs;
        }
    }

    public static void main(String[] args) throws Exception {
        if (args.length < 1) {
            System.out.println("Usage: java -jar sdn-sentinel-ml-validator-1.0-SNAPSHOT-jar-with-dependencies.jar <pcap-file-or-interface> [output-csv]");
            System.exit(1);
        }
        
        String input = args[0];
        String outputCsv = args.length > 1 ? args[1] : "predictions.csv";
        
        MLInferenceService mlService = new MLInferenceService();
        mlService.loadModels();
        
        PcapHandle handle;
        boolean isLive = false;
        try {
            handle = Pcaps.openOffline(input, PcapHandle.TimestampPrecision.MICRO);
            System.out.println("Opened PCAP file: " + input);
        } catch (PcapNativeException e) {
            System.out.println("Could not open as PCAP file. Trying to open network interface: " + input);
            PcapNetworkInterface nif = Pcaps.getDevByName(input);
            if (nif == null) {
                System.out.println("Interface " + input + " not found.");
                System.exit(1);
                return;
            }
            handle = nif.openLive(65536, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, 10);
            System.out.println("Opened interface: " + input);
            isLive = true;
        }

        Map<String, FlowState> activeFlows = new HashMap<>();
        FeatureExtractor extractor = new FeatureExtractor();
        
        try (PrintWriter writer = new PrintWriter(new FileWriter(outputCsv, false))) {
            writer.println("FlowID,IsolationScore,IsAnomaly,PredictedClass,Confidence,LatencyNs");
            writer.flush();
            
            Packet packet;
            int packetCount = 0;
            long lastCleanupTime = 0;
            
            while (true) {
                try {
                    packet = handle.getNextPacketEx();
                } catch (java.util.concurrent.TimeoutException e) {
                    continue;
                } catch (java.io.EOFException e) {
                    break;
                }
                
                if (packet == null) {
                    break;
                }
                
                packetCount++;
                try {
                    long timestampMs = handle.getTimestamp().getTime();
                    processPacket(packet, activeFlows, timestampMs);
                    
                    // In live mode, periodically flush idle flows
                    if (isLive && (timestampMs - lastCleanupTime > 1000)) {
                        lastCleanupTime = timestampMs;
                        
                        List<String> expiredFlows = new ArrayList<>();
                        for (Map.Entry<String, FlowState> entry : activeFlows.entrySet()) {
                            if (timestampMs - entry.getValue().lastSeenMs > FLOW_TIMEOUT_MS) {
                                expiredFlows.add(entry.getKey());
                            }
                        }
                        
                        for (String flowKey : expiredFlows) {
                            FlowState state = activeFlows.remove(flowKey);
                            evaluateAndLogFlow(state.accumulator, extractor, mlService, writer);
                        }
                    }
                } catch (Exception ex) {
                    // Ignore parsing errors for non-IP packets
                }
            }
            
            System.out.println("Processing remaining flows...");
            // Process any remaining flows (especially important for offline PCAP mode)
            for (FlowState state : activeFlows.values()) {
                evaluateAndLogFlow(state.accumulator, extractor, mlService, writer);
            }
            
            System.out.println("Processed " + packetCount + " packets.");
            System.out.println("Done! Wrote results to " + outputCsv);
        } finally {
            if (handle != null) {
                handle.close();
            }
        }
    }
    
    private static void evaluateAndLogFlow(FlowAccumulator acc, FeatureExtractor extractor, MLInferenceService mlService, PrintWriter writer) {
        double[] features = extractor.extract(acc);
        MLInferenceService.PredictionResult res = mlService.predict(features);
        if (res != null) {
            System.out.println("====================================");
            System.out.println("Flow: " + acc.getFlowId());
            System.out.println("Packets: " + (acc.getFwdPacketCount() + acc.getBwdPacketCount()));
            System.out.println("Raw Features: " + Arrays.toString(features));
            System.out.println("Isolation Score: " + res.anomalyScore);
            System.out.println("Anomaly Decision: " + res.isOutlier);
            String[] labels = {"BENIGN", "DoS/DDoS", "PortScan", "BruteForce/Web", "Infiltration", "Bot"};
            String label = (res.predictedClass >= 0 && res.predictedClass < labels.length) ? labels[res.predictedClass] : "UNKNOWN";
            System.out.println("Predicted Label: " + label + " (" + res.predictedClass + ")");
            System.out.println("Confidence: " + res.confidence);
            System.out.println("Total Inference Time: " + res.latencyNs + " ns");
            
            writer.printf("%s,%f,%b,%d,%f,%d%n",
                    acc.getFlowId(), res.anomalyScore, res.isOutlier, res.predictedClass, res.confidence, res.latencyNs);
            writer.flush();
        }
    }
    
    private static void processPacket(Packet packet, Map<String, FlowState> flows, long timeMs) {
        if (packet.contains(IpV4Packet.class)) {
            IpV4Packet ipV4Packet = packet.get(IpV4Packet.class);
            String srcIp = ipV4Packet.getHeader().getSrcAddr().getHostAddress();
            String dstIp = ipV4Packet.getHeader().getDstAddr().getHostAddress();
            
            int srcPort = 0;
            int dstPort = 0;
            String proto = "";
            boolean isPsh = false;
            boolean isUrg = false;
            int headerLen = ipV4Packet.getHeader().length();
            
            if (packet.contains(TcpPacket.class)) {
                TcpPacket tcp = packet.get(TcpPacket.class);
                srcPort = tcp.getHeader().getSrcPort().valueAsInt();
                dstPort = tcp.getHeader().getDstPort().valueAsInt();
                proto = "6";
                isPsh = tcp.getHeader().getPsh();
                isUrg = tcp.getHeader().getUrg();
                headerLen += tcp.getHeader().length();
            } else if (packet.contains(UdpPacket.class)) {
                UdpPacket udp = packet.get(UdpPacket.class);
                srcPort = udp.getHeader().getSrcPort().valueAsInt();
                dstPort = udp.getHeader().getDstPort().valueAsInt();
                proto = "17";
                headerLen += udp.getHeader().length();
            } else {
                return; // Only TCP/UDP
            }
            
            String forwardKey = srcIp + ":" + srcPort + "-" + dstIp + ":" + dstPort + "-" + proto;
            String backwardKey = dstIp + ":" + dstPort + "-" + srcIp + ":" + srcPort + "-" + proto;
            
            String flowKey;
            boolean isForward = true;
            
            if (flows.containsKey(backwardKey)) {
                flowKey = backwardKey;
                isForward = false;
            } else {
                flowKey = forwardKey;
            }
            
            int length = packet.length();
            
            FlowState state = flows.computeIfAbsent(flowKey, k -> 
                new FlowState(new FlowAccumulator(k, "00:00:00:00:00:01", "00:00:00:00:00:02", timeMs), timeMs));
            
            state.accumulator.recordPacket(isForward, length, timeMs, headerLen, isPsh, isUrg);
            state.lastSeenMs = timeMs;
        }
    }
}
