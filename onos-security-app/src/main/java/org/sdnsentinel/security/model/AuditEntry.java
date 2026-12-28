package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable audit log record capturing an enforcement action, simulation, or policy evaluation.
 */
public class AuditEntry implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String transactionId;
    private final String correlationId;
    private final String mac;
    private final String source;
    private final SecurityState fromState;
    private final SecurityState toState;
    private final String actionProfile;
    private final int policyVersion;
    private final int flowsInstalled;
    private final int metersCreated;
    private final long latencyMs;
    private final String result;
    private final long timestamp;

    public AuditEntry(String transactionId, String correlationId, String mac, String source,
                      SecurityState fromState, SecurityState toState, String actionProfile,
                      int policyVersion, int flowsInstalled, int metersCreated,
                      long latencyMs, String result, long timestamp) {
        this.transactionId = transactionId;
        this.correlationId = correlationId;
        this.mac = mac;
        this.source = source;
        this.fromState = fromState;
        this.toState = toState;
        this.actionProfile = actionProfile;
        this.policyVersion = policyVersion;
        this.flowsInstalled = flowsInstalled;
        this.metersCreated = metersCreated;
        this.latencyMs = latencyMs;
        this.result = result;
        this.timestamp = timestamp;
    }

    public String getTransactionId() { return transactionId; }
    public String getCorrelationId() { return correlationId; }
    public String getMac() { return mac; }
    public String getSource() { return source; }
    public SecurityState getFromState() { return fromState; }
    public SecurityState getToState() { return toState; }
    public String getActionProfile() { return actionProfile; }
    public int getPolicyVersion() { return policyVersion; }
    public int getFlowsInstalled() { return flowsInstalled; }
    public int getMetersCreated() { return metersCreated; }
    public long getLatencyMs() { return latencyMs; }
    public String getResult() { return result; }
    public long getTimestamp() { return timestamp; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        AuditEntry that = (AuditEntry) o;
        return policyVersion == that.policyVersion &&
               flowsInstalled == that.flowsInstalled &&
               metersCreated == that.metersCreated &&
               latencyMs == that.latencyMs &&
               timestamp == that.timestamp &&
               Objects.equals(transactionId, that.transactionId) &&
               Objects.equals(correlationId, that.correlationId) &&
               Objects.equals(mac, that.mac) &&
               Objects.equals(source, that.source) &&
               fromState == that.fromState &&
               toState == that.toState &&
               Objects.equals(actionProfile, that.actionProfile) &&
               Objects.equals(result, that.result);
    }

    @Override
    public int hashCode() {
        return Objects.hash(transactionId, correlationId, mac, source, fromState, toState, actionProfile, policyVersion, flowsInstalled, metersCreated, latencyMs, result, timestamp);
    }

    @Override
    public String toString() {
        return "AuditEntry{" +
               "txId='" + transactionId + '\'' +
               ", corId='" + correlationId + '\'' +
               ", mac='" + mac + '\'' +
               ", state=" + fromState + "->" + toState +
               ", profile='" + actionProfile + '\'' +
               ", flows=" + flowsInstalled +
               ", meters=" + metersCreated +
               ", latency=" + latencyMs + "ms" +
               ", result='" + result + '\'' +
               '}';
    }
}
