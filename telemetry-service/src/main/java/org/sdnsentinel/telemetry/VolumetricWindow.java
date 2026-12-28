package org.sdnsentinel.telemetry;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

public class VolumetricWindow {
    private final String dstIp;
    private final long captureWindowStartMs;
    
    private long packetCount = 0;
    private long byteCount = 0;
    private long synCount = 0;
    private long ackCount = 0;
    
    private long tcpPacketCount = 0;
    private long tcpByteCount = 0;
    private long udpPacketCount = 0;
    private long udpByteCount = 0;
    
    private final Set<String> uniqueSourceIps;
    private boolean uniqueSourceIpsCapped = false;
    private static final int MAX_SOURCES = 1000;
    
    private final Set<Integer> uniqueDestinationPorts;
    private boolean uniqueDestinationPortsCapped = false;
    private static final int MAX_PORTS = 100;

    public VolumetricWindow(String dstIp, long captureWindowStartMs) {
        this.dstIp = dstIp;
        this.captureWindowStartMs = captureWindowStartMs;
        
        this.uniqueSourceIps = new java.util.HashSet<>();
        this.uniqueDestinationPorts = new java.util.HashSet<>();
    }

    public void addPacket(long byteLen, boolean isSyn, boolean isAck, String srcIp, int dstPort, int protocol) {
        packetCount++;
        byteCount += byteLen;
        if (isSyn) synCount++;
        if (isAck) ackCount++;
        
        if (protocol == 6) {
            tcpPacketCount++;
            tcpByteCount += byteLen;
        } else if (protocol == 17) {
            udpPacketCount++;
            udpByteCount += byteLen;
        }
        
        if (!uniqueSourceIpsCapped) {
            uniqueSourceIps.add(srcIp);
            if (uniqueSourceIps.size() >= MAX_SOURCES) {
                uniqueSourceIpsCapped = true;
            }
        }
        
        if (dstPort > 0 && !uniqueDestinationPortsCapped) {
            uniqueDestinationPorts.add(dstPort);
            if (uniqueDestinationPorts.size() >= MAX_PORTS) {
                uniqueDestinationPortsCapped = true;
            }
        }
    }

    public String getDstIp() { return dstIp; }
    public long getCaptureWindowStartMs() { return captureWindowStartMs; }
    public long getPacketCount() { return packetCount; }
    public long getByteCount() { return byteCount; }
    public long getSynCount() { return synCount; }
    public long getAckCount() { return ackCount; }
    public long getTcpPacketCount() { return tcpPacketCount; }
    public long getTcpByteCount() { return tcpByteCount; }
    public long getUdpPacketCount() { return udpPacketCount; }
    public long getUdpByteCount() { return udpByteCount; }
    public int getUniqueSourceCount() { return uniqueSourceIps.size(); }
    public boolean isUniqueSourceIpsCapped() { return uniqueSourceIpsCapped; }
    public int getUniqueDestinationPortCount() { return uniqueDestinationPorts.size(); }
    public boolean isUniqueDestinationPortsCapped() { return uniqueDestinationPortsCapped; }
}
