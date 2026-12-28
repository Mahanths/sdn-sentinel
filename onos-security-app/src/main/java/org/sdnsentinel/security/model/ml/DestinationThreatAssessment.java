package org.sdnsentinel.security.model.ml;

import org.onlab.packet.IpAddress;

public class DestinationThreatAssessment {
    private final IpAddress dstIp;
    private final int severity; // 0 = Normal, 1 = Suspicious, 2 = Under Attack
    private final double packetRate;
    private final double newFlowRate;
    private final int uniqueSources;
    private final String reason;

    public DestinationThreatAssessment(IpAddress dstIp, int severity, double packetRate, double newFlowRate, int uniqueSources, String reason) {
        this.dstIp = dstIp;
        this.severity = severity;
        this.packetRate = packetRate;
        this.newFlowRate = newFlowRate;
        this.uniqueSources = uniqueSources;
        this.reason = reason;
    }

    public IpAddress getDstIp() { return dstIp; }
    public int getSeverity() { return severity; }
    public double getPacketRate() { return packetRate; }
    public double getNewFlowRate() { return newFlowRate; }
    public int getUniqueSources() { return uniqueSources; }
    public String getReason() { return reason; }
}
