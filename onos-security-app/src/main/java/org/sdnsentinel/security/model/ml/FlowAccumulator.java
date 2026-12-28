package org.sdnsentinel.security.model.ml;

import org.onlab.packet.MacAddress;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Accumulates raw packet timing and size distributions to compute ML variance/mean features.
 * This runs inside the Telemetry Collector layer and temporarily stores state required for CIC-IDS extraction.
 * Uses Welford's online algorithm to compute streaming variance/std-dev with O(1) memory.
 */
public class FlowAccumulator {

    private final Logger log = LoggerFactory.getLogger(getClass());

    // Configurable via parent OSGi components
    public boolean telemetryDebugEnabled = false;

    private final String flowId;
    private final MacAddress sourceMac;
    private final MacAddress destinationMac;
    
    private long flowStartTimeMs;
    private long lastPacketTimeMs;

    private int fwdPacketCount = 0;
    private int bwdPacketCount = 0;
    private long fwdTotalBytes = 0;
    private long bwdTotalBytes = 0;
    
    private int fwdHeaderLen = 0;
    private int bwdHeaderLen = 0;
    
    private int fwdPshFlags = 0;
    private int bwdPshFlags = 0;
    private int fwdUrgFlags = 0;
    private int bwdUrgFlags = 0;

    // Streaming lengths
    private double fwdPktLenMean = 0;
    private double fwdPktLenM2 = 0;
    private int fwdPktLenMin = Integer.MAX_VALUE;
    private int fwdPktLenMax = Integer.MIN_VALUE;

    private double bwdPktLenMean = 0;
    private double bwdPktLenM2 = 0;
    private int bwdPktLenMin = Integer.MAX_VALUE;
    private int bwdPktLenMax = Integer.MIN_VALUE;
    
    private double flowPktLenMean = 0;
    private double flowPktLenM2 = 0;
    private int flowPktLenMin = Integer.MAX_VALUE;
    private int flowPktLenMax = Integer.MIN_VALUE;

    // Streaming IATs (Inter-Arrival Time)
    private double flowIatMean = 0;
    private double flowIatM2 = 0;
    private long flowIatMin = Long.MAX_VALUE;
    private long flowIatMax = Long.MIN_VALUE;
    
    private double fwdIatMean = 0;
    private double fwdIatM2 = 0;
    private long fwdIatMin = Long.MAX_VALUE;
    private long fwdIatMax = Long.MIN_VALUE;
    private long lastFwdPacketTimeMs = -1;
    
    private double bwdIatMean = 0;
    private double bwdIatM2 = 0;
    private long bwdIatMin = Long.MAX_VALUE;
    private long bwdIatMax = Long.MIN_VALUE;
    private long lastBwdPacketTimeMs = -1;

    public FlowAccumulator(String flowId, MacAddress sourceMac, MacAddress destinationMac, long startTimeMs) {
        this.flowId = flowId;
        this.sourceMac = sourceMac;
        this.destinationMac = destinationMac;
        this.flowStartTimeMs = startTimeMs;
        this.lastPacketTimeMs = startTimeMs;
    }

    /**
     * Records a new packet arrival and computes running ML statistics.
     */
    public synchronized void recordPacket(boolean isForward, int packetSizeBytes, long arrivalTimeMs, int headerLen, boolean hasPsh, boolean hasUrg) {
        // [INSTRUMENTATION] Log every recordPacket invocation
        if (telemetryDebugEnabled) {
            log.info("[INSTRUMENTATION] recordPacket() invoked | FlowKey: {} | Direction: {} | Size: {} bytes | Timestamp: {} | Current Fwd: {} | Current Bwd: {}",
                     flowId, isForward ? "Fwd" : "Bwd", packetSizeBytes, arrivalTimeMs, fwdPacketCount, bwdPacketCount);
        }

        // Calculate Flow IAT
        if (fwdPacketCount + bwdPacketCount > 0) { // Not the first packet
            long iat = arrivalTimeMs - lastPacketTimeMs;
            if (iat < 0) iat = 0; // Prevent clock skew anomalies
            
            flowIatMin = Math.min(flowIatMin, iat);
            flowIatMax = Math.max(flowIatMax, iat);
            
            // Welford's for Flow IAT
            int totalPkts = fwdPacketCount + bwdPacketCount + 1;
            double delta = iat - flowIatMean;
            flowIatMean += delta / (totalPkts - 1); // -1 because IAT count is one less than pkt count
            double delta2 = iat - flowIatMean;
            flowIatM2 += delta * delta2;
        }

        // Global Packet Length Stats
        flowPktLenMin = Math.min(flowPktLenMin, packetSizeBytes);
        flowPktLenMax = Math.max(flowPktLenMax, packetSizeBytes);
        int totalPkts = fwdPacketCount + bwdPacketCount + 1;
        double flowDelta = packetSizeBytes - flowPktLenMean;
        flowPktLenMean += flowDelta / totalPkts;
        double flowDelta2 = packetSizeBytes - flowPktLenMean;
        flowPktLenM2 += flowDelta * flowDelta2;

        if (isForward) {
            // Forward IAT
            if (lastFwdPacketTimeMs != -1) {
                long fwdIat = arrivalTimeMs - lastFwdPacketTimeMs;
                if (fwdIat < 0) fwdIat = 0;
                fwdIatMin = Math.min(fwdIatMin, fwdIat);
                fwdIatMax = Math.max(fwdIatMax, fwdIat);
                
                double delta = fwdIat - fwdIatMean;
                fwdIatMean += delta / fwdPacketCount; 
                double delta2 = fwdIat - fwdIatMean;
                fwdIatM2 += delta * delta2;
            }
            lastFwdPacketTimeMs = arrivalTimeMs;

            // Forward Pkt Len Stats
            fwdPacketCount++;
            fwdTotalBytes += packetSizeBytes;
            fwdHeaderLen += headerLen;
            if (hasPsh) fwdPshFlags++;
            if (hasUrg) fwdUrgFlags++;
            
            fwdPktLenMin = Math.min(fwdPktLenMin, packetSizeBytes);
            fwdPktLenMax = Math.max(fwdPktLenMax, packetSizeBytes);
            
            double delta = packetSizeBytes - fwdPktLenMean;
            fwdPktLenMean += delta / fwdPacketCount;
            double delta2 = packetSizeBytes - fwdPktLenMean;
            fwdPktLenM2 += delta * delta2;
            
        } else {
            // Backward IAT
            if (lastBwdPacketTimeMs != -1) {
                long bwdIat = arrivalTimeMs - lastBwdPacketTimeMs;
                if (bwdIat < 0) bwdIat = 0;
                bwdIatMin = Math.min(bwdIatMin, bwdIat);
                bwdIatMax = Math.max(bwdIatMax, bwdIat);
                
                double delta = bwdIat - bwdIatMean;
                bwdIatMean += delta / bwdPacketCount; 
                double delta2 = bwdIat - bwdIatMean;
                bwdIatM2 += delta * delta2;
            }
            lastBwdPacketTimeMs = arrivalTimeMs;

            // Backward Pkt Len Stats
            bwdPacketCount++;
            bwdTotalBytes += packetSizeBytes;
            bwdHeaderLen += headerLen;
            if (hasPsh) bwdPshFlags++;
            if (hasUrg) bwdUrgFlags++;
            
            bwdPktLenMin = Math.min(bwdPktLenMin, packetSizeBytes);
            bwdPktLenMax = Math.max(bwdPktLenMax, packetSizeBytes);
            
            double delta = packetSizeBytes - bwdPktLenMean;
            bwdPktLenMean += delta / bwdPacketCount;
            double delta2 = packetSizeBytes - bwdPktLenMean;
            bwdPktLenM2 += delta * delta2;
        }

        lastPacketTimeMs = arrivalTimeMs;
    }

    public String getFlowId() { return flowId; }
    public MacAddress getSourceMac() { return sourceMac; }
    public MacAddress getDestinationMac() { return destinationMac; }
    public long getFlowDurationMs() { return lastPacketTimeMs - flowStartTimeMs; }
    
    public int getFwdPacketCount() { return fwdPacketCount; }
    public int getBwdPacketCount() { return bwdPacketCount; }
    public long getFwdTotalBytes() { return fwdTotalBytes; }
    public long getBwdTotalBytes() { return bwdTotalBytes; }

    public double getFwdPktLenMean() { return fwdPacketCount > 0 ? fwdPktLenMean : 0; }
    public double getFwdPktLenStd() { return fwdPacketCount > 1 ? Math.sqrt(fwdPktLenM2 / (fwdPacketCount - 1)) : 0; }
    public int getFwdPktLenMin() { return fwdPacketCount > 0 ? fwdPktLenMin : 0; }
    public int getFwdPktLenMax() { return fwdPacketCount > 0 ? fwdPktLenMax : 0; }

    public double getBwdPktLenMean() { return bwdPacketCount > 0 ? bwdPktLenMean : 0; }
    public double getBwdPktLenStd() { return bwdPacketCount > 1 ? Math.sqrt(bwdPktLenM2 / (bwdPacketCount - 1)) : 0; }
    public int getBwdPktLenMin() { return bwdPacketCount > 0 ? bwdPktLenMin : 0; }
    public int getBwdPktLenMax() { return bwdPacketCount > 0 ? bwdPktLenMax : 0; }
    
    public double getFlowPktLenMean() { return (fwdPacketCount + bwdPacketCount) > 0 ? flowPktLenMean : 0; }
    public double getFlowPktLenStd() { return (fwdPacketCount + bwdPacketCount) > 1 ? Math.sqrt(flowPktLenM2 / (fwdPacketCount + bwdPacketCount - 1)) : 0; }
    public int getFlowPktLenMin() { return (fwdPacketCount + bwdPacketCount) > 0 ? flowPktLenMin : 0; }
    public int getFlowPktLenMax() { return (fwdPacketCount + bwdPacketCount) > 0 ? flowPktLenMax : 0; }

    public double getFlowIatMean() { return (fwdPacketCount + bwdPacketCount) > 1 ? flowIatMean : 0; }
    public double getFlowIatStd() { return (fwdPacketCount + bwdPacketCount) > 2 ? Math.sqrt(flowIatM2 / (fwdPacketCount + bwdPacketCount - 2)) : 0; }
    public long getFlowIatMin() { return (fwdPacketCount + bwdPacketCount) > 1 ? flowIatMin : 0; }
    public long getFlowIatMax() { return (fwdPacketCount + bwdPacketCount) > 1 ? flowIatMax : 0; }
    public long getFlowIatTotal() { return getFlowDurationMs(); }
    
    public double getFwdIatMean() { return fwdPacketCount > 1 ? fwdIatMean : 0; }
    public double getFwdIatStd() { return fwdPacketCount > 2 ? Math.sqrt(fwdIatM2 / (fwdPacketCount - 2)) : 0; }
    public long getFwdIatMin() { return fwdPacketCount > 1 ? fwdIatMin : 0; }
    public long getFwdIatMax() { return fwdPacketCount > 1 ? fwdIatMax : 0; }
    public long getFwdIatTotal() { return lastFwdPacketTimeMs != -1 ? lastFwdPacketTimeMs - flowStartTimeMs : 0; }
    
    public double getBwdIatMean() { return bwdPacketCount > 1 ? bwdIatMean : 0; }
    public double getBwdIatStd() { return bwdPacketCount > 2 ? Math.sqrt(bwdIatM2 / (bwdPacketCount - 2)) : 0; }
    public long getBwdIatMin() { return bwdPacketCount > 1 ? bwdIatMin : 0; }
    public long getBwdIatMax() { return bwdPacketCount > 1 ? bwdIatMax : 0; }
    public long getBwdIatTotal() { return lastBwdPacketTimeMs != -1 ? lastBwdPacketTimeMs - flowStartTimeMs : 0; }
    
    public int getFwdHeaderLen() { return fwdHeaderLen; }
    public int getBwdHeaderLen() { return bwdHeaderLen; }
    public int getFwdPshFlags() { return fwdPshFlags; }
    public int getBwdPshFlags() { return bwdPshFlags; }
    public int getFwdUrgFlags() { return fwdUrgFlags; }
    public int getBwdUrgFlags() { return bwdUrgFlags; }
}
