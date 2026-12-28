package org.sdnsentinel.ml;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Accumulates raw packet timing and size distributions to compute ML variance/mean features.
 * Uses Welford's online algorithm to compute streaming variance/std-dev with O(1) memory.
 *
 * Phase 4B: Also records bounded raw packet observations for shadow validation.
 * The observation buffer does NOT affect production feature calculation.
 */
public class FlowAccumulator {

    // ===== Phase 4B: Shadow Observation Buffer =====
    public static final int MAX_SHADOW_OBSERVATIONS = 500;

    /**
     * Records the raw inputs to recordPacket() so that a shadow extractor
     * can independently reproduce the feature calculation.
     */
    public static class PacketObservation {
        public final long timestampMs;
        public final int packetSizeBytes;
        public final boolean isForward;
        public final int headerLen;
        public final boolean hasPsh;
        public final boolean hasUrg;
        public final int tcpWindowSize;

        public PacketObservation(long timestampMs, int packetSizeBytes, boolean isForward,
                                 int headerLen, boolean hasPsh, boolean hasUrg, int tcpWindowSize) {
            this.timestampMs = timestampMs;
            this.packetSizeBytes = packetSizeBytes;
            this.isForward = isForward;
            this.headerLen = headerLen;
            this.hasPsh = hasPsh;
            this.hasUrg = hasUrg;
            this.tcpWindowSize = tcpWindowSize;
        }
    }

    private final List<PacketObservation> packetObservations = new ArrayList<>();
    private boolean observationsTruncated = false;
    // ===== End Phase 4B Shadow Observation Buffer =====

    private final String flowId;
    private final String sourceMac;
    private final String destinationMac;
    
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
    
    // Missing Extended Features
    private int initFwdWinByts = -1;
    private int initBwdWinByts = -1;
    private int fwdSegSizeMin = Integer.MAX_VALUE;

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

    private long fwdIatTotal = 0;
    private long bwdIatTotal = 0;

    public FlowAccumulator(String flowId, String sourceMac, String destinationMac, long startTimeMs) {
        this.flowId = flowId;
        this.sourceMac = sourceMac;
        this.destinationMac = destinationMac;
        this.flowStartTimeMs = startTimeMs;
        this.lastPacketTimeMs = startTimeMs;
    }

    public synchronized void recordPacket(boolean isForward, int packetSizeBytes, long arrivalTimeMs, int headerLen, boolean hasPsh, boolean hasUrg, int tcpWindowSize) {
        // Phase 4B: Record raw observation for shadow validation (before any accumulation)
        if (packetObservations.size() < MAX_SHADOW_OBSERVATIONS) {
            packetObservations.add(new PacketObservation(arrivalTimeMs, packetSizeBytes, isForward, headerLen, hasPsh, hasUrg, tcpWindowSize));
        } else {
            observationsTruncated = true;
        }

        // ===== Existing production accumulation (UNCHANGED) =====
        if (fwdPacketCount + bwdPacketCount > 0) { 
            long iat = arrivalTimeMs - lastPacketTimeMs;
            if (iat < 0) iat = 0; 
            
            flowIatMin = Math.min(flowIatMin, iat);
            flowIatMax = Math.max(flowIatMax, iat);
            
            int totalPkts = fwdPacketCount + bwdPacketCount + 1;
            double delta = iat - flowIatMean;
            flowIatMean += delta / (totalPkts - 1); 
            double delta2 = iat - flowIatMean;
            flowIatM2 += delta * delta2;
        }

        flowPktLenMin = Math.min(flowPktLenMin, packetSizeBytes);
        flowPktLenMax = Math.max(flowPktLenMax, packetSizeBytes);
        
        // CICFlowMeter bug replication: The first packet of the flow is added TWICE to flowLengthStats
        int totalPktsFlow = fwdPacketCount + bwdPacketCount + 2; // +1 for current pkt, +1 for duplicated first pkt
        if (fwdPacketCount == 0 && bwdPacketCount == 0) {
            // First time adding (bug replication)
            double flowDelta0 = packetSizeBytes - flowPktLenMean;
            flowPktLenMean += flowDelta0 / 1;
            double flowDelta2_0 = packetSizeBytes - flowPktLenMean;
            flowPktLenM2 += flowDelta0 * flowDelta2_0;
            totalPktsFlow = 2; // Now it will be 2 for the second (actual) addition of the first packet
        }
        
        // Actual addition
        double flowDelta = packetSizeBytes - flowPktLenMean;
        flowPktLenMean += flowDelta / totalPktsFlow;
        double flowDelta2 = packetSizeBytes - flowPktLenMean;
        flowPktLenM2 += flowDelta * flowDelta2;

        if (fwdPacketCount == 0 && bwdPacketCount == 0) {
            if (isForward) {
                if (hasPsh) fwdPshFlags++;
                if (hasUrg) fwdUrgFlags++;
            } else {
                if (hasPsh) bwdPshFlags++;
                if (hasUrg) bwdUrgFlags++;
            }
        }

        if (isForward) {
            if (lastFwdPacketTimeMs != -1) {
                long fwdIat = arrivalTimeMs - lastFwdPacketTimeMs;
                if (fwdIat < 0) fwdIat = 0;
                fwdIatTotal += fwdIat;
                fwdIatMin = Math.min(fwdIatMin, fwdIat);
                fwdIatMax = Math.max(fwdIatMax, fwdIat);
                
                double delta = fwdIat - fwdIatMean;
                fwdIatMean += delta / fwdPacketCount; 
                double delta2 = fwdIat - fwdIatMean;
                fwdIatM2 += delta * delta2;
            }
            lastFwdPacketTimeMs = arrivalTimeMs;

            fwdPacketCount++;
            fwdTotalBytes += packetSizeBytes;
            fwdHeaderLen += headerLen;
            
            fwdPktLenMin = Math.min(fwdPktLenMin, packetSizeBytes);
            fwdPktLenMax = Math.max(fwdPktLenMax, packetSizeBytes);
            
            double delta = packetSizeBytes - fwdPktLenMean;
            fwdPktLenMean += delta / fwdPacketCount;
            double delta2 = packetSizeBytes - fwdPktLenMean;
            fwdPktLenM2 += delta * delta2;
            
            fwdSegSizeMin = Math.min(fwdSegSizeMin, headerLen);
            if (fwdPacketCount == 1) { // 1 because it was just incremented
                initFwdWinByts = tcpWindowSize;
            }
            
        } else {
            if (lastBwdPacketTimeMs != -1) {
                long bwdIat = arrivalTimeMs - lastBwdPacketTimeMs;
                if (bwdIat < 0) bwdIat = 0;
                bwdIatTotal += bwdIat;
                bwdIatMin = Math.min(bwdIatMin, bwdIat);
                bwdIatMax = Math.max(bwdIatMax, bwdIat);
                
                double delta = bwdIat - bwdIatMean;
                bwdIatMean += delta / bwdPacketCount; 
                double delta2 = bwdIat - bwdIatMean;
                bwdIatM2 += delta * delta2;
            }
            lastBwdPacketTimeMs = arrivalTimeMs;

            bwdPacketCount++;
            bwdTotalBytes += packetSizeBytes;
            bwdHeaderLen += headerLen;
            
            bwdPktLenMin = Math.min(bwdPktLenMin, packetSizeBytes);
            bwdPktLenMax = Math.max(bwdPktLenMax, packetSizeBytes);
            
            double delta = packetSizeBytes - bwdPktLenMean;
            bwdPktLenMean += delta / bwdPacketCount;
            double delta2 = packetSizeBytes - bwdPktLenMean;
            bwdPktLenM2 += delta * delta2;
            
            if (bwdPacketCount == 1) {
                initBwdWinByts = tcpWindowSize;
            }
        }

        lastPacketTimeMs = arrivalTimeMs;
    }

    public String getFlowId() { return flowId; }
    public String getSourceMac() { return sourceMac; }
    public String getDestinationMac() { return destinationMac; }
    public long getLastPacketTimeMs() { return lastPacketTimeMs; }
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
    public double getFlowPktLenStd() { 
        int n = fwdPacketCount + bwdPacketCount + 1; // +1 because of CIC double-count bug
        return n > 1 ? Math.sqrt(flowPktLenM2 / (n - 1)) : 0; 
    }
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
    public long getFwdIatTotal() { return fwdPacketCount > 1 ? fwdIatTotal : 0; }
    
    public double getBwdIatMean() { return bwdPacketCount > 1 ? bwdIatMean : 0; }
    public double getBwdIatStd() { return bwdPacketCount > 2 ? Math.sqrt(bwdIatM2 / (bwdPacketCount - 2)) : 0; }
    public long getBwdIatMin() { return bwdPacketCount > 1 ? bwdIatMin : 0; }
    public long getBwdIatMax() { return bwdPacketCount > 1 ? bwdIatMax : 0; }
    public long getBwdIatTotal() { return bwdPacketCount > 1 ? bwdIatTotal : 0; }
    
    public int getFwdHeaderLen() { return fwdHeaderLen; }
    public int getBwdHeaderLen() { return bwdHeaderLen; }
    public int getFwdPshFlags() { return fwdPshFlags; }
    public int getBwdPshFlags() { return bwdPshFlags; }
    public int getFwdUrgFlags() { return fwdUrgFlags; }
    public int getBwdUrgFlags() { return bwdUrgFlags; }
    
    public int getInitFwdWinByts() { return initFwdWinByts; }
    public int getInitBwdWinByts() { return initBwdWinByts; }
    public int getFwdSegSizeMin() { return fwdSegSizeMin == Integer.MAX_VALUE ? 0 : fwdSegSizeMin; }
    
    public double getFlowPktLenVar() { 
        int n = fwdPacketCount + bwdPacketCount + 1; // +1 because of CIC double-count bug
        return n > 1 ? flowPktLenM2 / (n - 1) : 0; 
    }

    // ===== Phase 4B: Shadow Observation Getters =====
    public List<PacketObservation> getPacketObservations() {
        return Collections.unmodifiableList(packetObservations);
    }

    public boolean isObservationsTruncated() {
        return observationsTruncated;
    }
}
