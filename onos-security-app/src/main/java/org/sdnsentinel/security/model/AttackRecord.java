package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable historical record of a detected attack or security violation associated with an endpoint.
 */
public class AttackRecord implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String attackType;
    private final String severity;
    private final String details;
    private final float trustImpact;
    private final long timestamp;

    public AttackRecord(String attackType, String severity, String details, float trustImpact, long timestamp) {
        this.attackType = attackType;
        this.severity = severity;
        this.details = details;
        this.trustImpact = trustImpact;
        this.timestamp = timestamp;
    }

    public String getAttackType() { return attackType; }
    public String getSeverity() { return severity; }
    public String getDetails() { return details; }
    public float getTrustImpact() { return trustImpact; }
    public long getTimestamp() { return timestamp; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        AttackRecord that = (AttackRecord) o;
        return Float.compare(that.trustImpact, trustImpact) == 0 &&
               timestamp == that.timestamp &&
               Objects.equals(attackType, that.attackType) &&
               Objects.equals(severity, that.severity) &&
               Objects.equals(details, that.details);
    }

    @Override
    public int hashCode() {
        return Objects.hash(attackType, severity, details, trustImpact, timestamp);
    }

    @Override
    public String toString() {
        return "AttackRecord{" +
               "type='" + attackType + '\'' +
               ", severity='" + severity + '\'' +
               ", impact=" + trustImpact +
               ", ts=" + timestamp +
               '}';
    }
}
