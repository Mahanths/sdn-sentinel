package org.sdnsentinel.telemetry;

import org.sdnsentinel.ml.FlowAccumulator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Evaluates tiny flows (typically single packet flows) to determine if they belong to a broader 
 * attack pattern like a port scan, based on unique destination ports targeted within a time window.
 */
public class TinyFlowQualifier {
    private static final Logger log = LoggerFactory.getLogger(TinyFlowQualifier.class);

    private final TelemetryConfig config;
    private final TelemetryMetrics metrics;
    
    // Source IP -> Map of (Destination Port -> First Seen Timestamp)
    private final ConcurrentHashMap<String, ConcurrentHashMap<Integer, Long>> sourcePortHistory;

    public TinyFlowQualifier(TelemetryConfig config, TelemetryMetrics metrics) {
        this.config = config;
        this.metrics = metrics;
        this.sourcePortHistory = new ConcurrentHashMap<>();
    }

    public boolean isQualified(FlowAccumulator flow) {
        long currentTimestamp = System.currentTimeMillis();
        long startNs = System.nanoTime();
        
        // Only single packet (tiny) flows need qualification
        if ((flow.getFwdPacketCount() + flow.getBwdPacketCount()) >= config.getMinimumSyns()) {
            try {
                metrics.recordSampleTransition(flow.getFlowId(), "Qualified");
            } catch (Exception e) {
                metrics.instrumentationFailures.incrementAndGet();
            }
            metrics.qualificationLatency.record((System.nanoTime() - startNs) / 1000);
            return true; 
        }

        metrics.tinyFlowsReceived.incrementAndGet();

        String sourceIp = extractSourceIp(flow.getFlowId());
        int dstPort = extractDstPort(flow.getFlowId());
        
        if (sourceIp == null || dstPort == -1) {
            metrics.tinyFlowsDiscarded.incrementAndGet();
            if (sourceIp == null) {
                metrics.qualifierRejectedSourceParseNull.incrementAndGet();
            } else {
                metrics.qualifierRejectedDstPortParseNull.incrementAndGet();
            }
            try {
                metrics.recordSampleTransition(flow.getFlowId(), "Rejected");
            } catch (Exception e) {
                metrics.instrumentationFailures.incrementAndGet();
            }
            metrics.qualificationLatency.record((System.nanoTime() - startNs) / 1000);
            return false; // Cannot parse flow ID correctly, drop tiny flow
        }
        
        int protocol = extractProtocol(flow.getFlowId());
        if (protocol == 6) { // TCP
            metrics.tinyTcpSyn.incrementAndGet();
        } else if (protocol == 17) { // UDP
            metrics.tinyUdp.incrementAndGet();
        } else if (protocol == 1) { // ICMP
            metrics.tinyIcmp.incrementAndGet();
        }

        ConcurrentHashMap<Integer, Long> portHistory = sourcePortHistory.computeIfAbsent(sourceIp, k -> new ConcurrentHashMap<>());
        
        // Add current port
        portHistory.put(dstPort, currentTimestamp);

        // Cleanup expired ports for this source
        cleanupExpiredPorts(portHistory, currentTimestamp);

        // Check if threshold is met
        int uniquePorts = portHistory.size();
        if (uniquePorts >= config.getMinimumUniquePorts()) {
            log.info("[PIPELINE_TRACE] QUALIFIED TINY FLOW -> srcIp: {}, unique ports: {}", sourceIp, uniquePorts);
            metrics.tinyFlowsQualified.incrementAndGet();
            try {
                metrics.recordSampleTransition(flow.getFlowId(), "Qualified");
            } catch (Exception e) {
                metrics.instrumentationFailures.incrementAndGet();
            }
            metrics.qualificationLatency.record((System.nanoTime() - startNs) / 1000);
            return true;
        }

        log.debug("[PIPELINE_TRACE] DROPPED TINY FLOW -> srcIp: {}, unique ports: {}", sourceIp, uniquePorts);
        metrics.tinyFlowsDiscarded.incrementAndGet();
        metrics.qualifierRejectedBelowPortThreshold.incrementAndGet();
        try {
            metrics.recordSampleTransition(flow.getFlowId(), "Rejected");
        } catch (Exception e) {
            metrics.instrumentationFailures.incrementAndGet();
        }
        metrics.qualificationLatency.record((System.nanoTime() - startNs) / 1000);
        return false;
    }

    private void cleanupExpiredPorts(ConcurrentHashMap<Integer, Long> portHistory, long currentTimestamp) {
        long window = config.getScanWindowMs();
        Iterator<Map.Entry<Integer, Long>> it = portHistory.entrySet().iterator();
        while (it.hasNext()) {
            Map.Entry<Integer, Long> entry = it.next();
            if (currentTimestamp - entry.getValue() > window) {
                it.remove();
            }
        }
    }
    
    // Helper to extract Source IP from Flow ID format: srcIp:srcPort-dstIp:dstPort-protocol
    private String extractSourceIp(String flowId) {
        try {
            int dashIdx = flowId.indexOf('-');
            if (dashIdx != -1) {
                String srcPart = flowId.substring(0, dashIdx);
                int colonIdx = srcPart.indexOf(':');
                if (colonIdx != -1) {
                    return srcPart.substring(0, colonIdx);
                } else {
                    return srcPart;
                }
            }
        } catch (Exception e) {
            log.warn("Failed to parse Source IP from Flow ID: {}", flowId);
        }
        return null;
    }

    // Helper to extract Destination Port from Flow ID
    private int extractDstPort(String flowId) {
        try {
            int dashIdx = flowId.indexOf('-');
            if (dashIdx != -1) {
                String dstPart = flowId.substring(dashIdx + 1);
                int lastDashIdx = dstPart.lastIndexOf('-');
                if (lastDashIdx != -1) {
                    String dstIpAndPort = dstPart.substring(0, lastDashIdx);
                    int colonIdx = dstIpAndPort.indexOf(':');
                    if (colonIdx != -1) {
                        return Integer.parseInt(dstIpAndPort.substring(colonIdx + 1));
                    }
                }
            }
        } catch (Exception e) {
            log.warn("Failed to parse Dst Port from Flow ID: {}", flowId);
        }
        return -1;
    }
    
    // Helper to extract Protocol from Flow ID
    private int extractProtocol(String flowId) {
        try {
            int lastDashIdx = flowId.lastIndexOf('-');
            if (lastDashIdx != -1) {
                return Integer.parseInt(flowId.substring(lastDashIdx + 1));
            }
        } catch (Exception e) {
            log.warn("Failed to parse Protocol from Flow ID: {}", flowId);
        }
        return -1;
    }
}
