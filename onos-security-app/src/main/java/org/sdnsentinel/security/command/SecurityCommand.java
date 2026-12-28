package org.sdnsentinel.security.command;

import java.io.Serializable;
import java.util.Objects;

/**
 * Base abstract class for typed, prioritized commands submitted to the Command Bus.
 * Commands are ordered by priority (descending) and timestamp (ascending) in the execution queue.
 */
public abstract class SecurityCommand implements Comparable<SecurityCommand>, Serializable {
    private static final long serialVersionUID = 1L;

    private final String transactionId;
    private final String correlationId;
    private final String mac;
    private final String ip;
    private final String source;
    private final int priority;
    private final long timestamp;

    public SecurityCommand(String transactionId, String correlationId, String mac, String ip, String source, int priority) {
        this.transactionId = transactionId;
        this.correlationId = correlationId;
        this.mac = mac;
        this.ip = ip;
        this.source = source;
        this.priority = priority;
        this.timestamp = System.currentTimeMillis();
    }

    public String getTransactionId() { return transactionId; }
    public String getCorrelationId() { return correlationId; }
    public String getMac() { return mac; }
    public String getIp() { return ip; }
    public String getSource() { return source; }
    public int getPriority() { return priority; }
    public long getTimestamp() { return timestamp; }

    public abstract String getCommandType();

    @Override
    public int compareTo(SecurityCommand other) {
        // Higher priority number = executed first
        int prioCompare = Integer.compare(other.priority, this.priority);
        if (prioCompare != 0) {
            return prioCompare;
        }
        // If equal priority, earlier timestamp executed first (FIFO)
        return Long.compare(this.timestamp, other.timestamp);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        SecurityCommand that = (SecurityCommand) o;
        return priority == that.priority &&
               timestamp == that.timestamp &&
               Objects.equals(transactionId, that.transactionId) &&
               Objects.equals(correlationId, that.correlationId) &&
               Objects.equals(mac, that.mac) &&
               Objects.equals(ip, that.ip) &&
               Objects.equals(source, that.source);
    }

    @Override
    public int hashCode() {
        return Objects.hash(transactionId, correlationId, mac, ip, source, priority, timestamp);
    }

    @Override
    public String toString() {
        return getCommandType() + "{" +
               "txId='" + transactionId + '\'' +
               ", mac='" + mac + '\'' +
               ", prio=" + priority +
               ", src='" + source + '\'' +
               '}';
    }
}
