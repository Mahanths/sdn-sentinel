package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Captures an immutable record of a state transition for an endpoint within the Security State Machine.
 */
public class StateTransition implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String transactionId;
    private final SecurityState fromState;
    private final SecurityState toState;
    private final String reason;
    private final float trustScore;
    private final int policyVersion;
    private final long timestamp;
    private final String source;

    public StateTransition(String transactionId, SecurityState fromState, SecurityState toState,
                           String reason, float trustScore, int policyVersion, long timestamp, String source) {
        this.transactionId = transactionId;
        this.fromState = fromState;
        this.toState = toState;
        this.reason = reason;
        this.trustScore = trustScore;
        this.policyVersion = policyVersion;
        this.timestamp = timestamp;
        this.source = source;
    }

    public String getTransactionId() { return transactionId; }
    public SecurityState getFromState() { return fromState; }
    public SecurityState getToState() { return toState; }
    public String getReason() { return reason; }
    public float getTrustScore() { return trustScore; }
    public int getPolicyVersion() { return policyVersion; }
    public long getTimestamp() { return timestamp; }
    public String getSource() { return source; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        StateTransition that = (StateTransition) o;
        return Float.compare(that.trustScore, trustScore) == 0 &&
               policyVersion == that.policyVersion &&
               timestamp == that.timestamp &&
               Objects.equals(transactionId, that.transactionId) &&
               fromState == that.fromState &&
               toState == that.toState &&
               Objects.equals(reason, that.reason) &&
               Objects.equals(source, that.source);
    }

    @Override
    public int hashCode() {
        return Objects.hash(transactionId, fromState, toState, reason, trustScore, policyVersion, timestamp, source);
    }

    @Override
    public String toString() {
        return "StateTransition{" +
               "txId='" + transactionId + '\'' +
               ", from=" + fromState +
               ", to=" + toState +
               ", reason='" + reason + '\'' +
               ", trust=" + trustScore +
               ", version=" + policyVersion +
               ", ts=" + timestamp +
               ", src='" + source + '\'' +
               '}';
    }
}
