package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Tracks runtime telemetry, traffic statistics, and enforcement counts for an endpoint.
 */
public class HostStatistics implements Serializable {
    private static final long serialVersionUID = 1L;

    private long totalPacketsSent;
    private long totalPacketsReceived;
    private long totalBytesSent;
    private long totalBytesReceived;
    private int enforcementActionsCount;
    private int violationsCount;
    private final Map<String, Integer> protocolHistogram = new HashMap<>();

    public HostStatistics() {
    }

    public synchronized void recordTraffic(long packetsSent, long packetsReceived, long bytesSent, long bytesReceived) {
        this.totalPacketsSent += packetsSent;
        this.totalPacketsReceived += packetsReceived;
        this.totalBytesSent += bytesSent;
        this.totalBytesReceived += bytesReceived;
    }

    public synchronized void incrementProtocol(String protocol) {
        protocolHistogram.put(protocol, protocolHistogram.getOrDefault(protocol, 0) + 1);
    }

    public synchronized void incrementEnforcementCount() {
        this.enforcementActionsCount++;
    }

    public synchronized void incrementViolationCount() {
        this.violationsCount++;
    }

    public synchronized long getTotalPacketsSent() { return totalPacketsSent; }
    public synchronized long getTotalPacketsReceived() { return totalPacketsReceived; }
    public synchronized long getTotalBytesSent() { return totalBytesSent; }
    public synchronized long getTotalBytesReceived() { return totalBytesReceived; }
    public synchronized int getEnforcementActionsCount() { return enforcementActionsCount; }
    public synchronized int getViolationsCount() { return violationsCount; }
    public synchronized Map<String, Integer> getProtocolHistogram() { return new HashMap<>(protocolHistogram); }

    @Override
    public synchronized boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        HostStatistics that = (HostStatistics) o;
        return totalPacketsSent == that.totalPacketsSent &&
               totalPacketsReceived == that.totalPacketsReceived &&
               totalBytesSent == that.totalBytesSent &&
               totalBytesReceived == that.totalBytesReceived &&
               enforcementActionsCount == that.enforcementActionsCount &&
               violationsCount == that.violationsCount;
    }

    @Override
    public synchronized int hashCode() {
        return Objects.hash(totalPacketsSent, totalPacketsReceived, totalBytesSent, totalBytesReceived, enforcementActionsCount, violationsCount);
    }
}
