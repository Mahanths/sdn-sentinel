package org.sdnsentinel.security.event;

import org.onosproject.event.AbstractEvent;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;

/**
 * Versioned domain event representing a state transition in the enforcement lifecycle (`v1.0.0`).
 * Strictly emitted in monotonic order by the {@link org.sdnsentinel.security.impl.coordinator.EnforcementTransactionCoordinator}.
 */
public class EnforcementEvent extends AbstractEvent<EnforcementEvent.Type, EnforcementTransactionRecord> {

    public static final String SCHEMA_VERSION = "1.0.0";

    public enum Type {
        QUEUED,
        PLAN_COMPILED,
        VALIDATED,
        INSTALLING,
        INSTALLED,
        VERIFYING,
        VERIFIED,
        FAILED,
        RETRYING,
        ROLLING_BACK,
        ROLLED_BACK,
        CANCELLED,
        FAILED_TIMEOUT
    }

    private final String schemaVersion;
    private final String transactionId;
    private final String correlationId;
    private final String hostMac;
    private final String policyId;

    /**
     * Constructs a new enforcement event.
     *
     * @param type    the event type
     * @param subject the transaction record snapshot representing the state at the time of the event
     */
    public EnforcementEvent(Type type, EnforcementTransactionRecord subject) {
        super(type, subject);
        this.schemaVersion = SCHEMA_VERSION;
        this.transactionId = subject != null ? subject.getTransactionId() : "UNKNOWN";
        this.correlationId = subject != null ? subject.getCorrelationId() : "UNKNOWN";
        this.hostMac = subject != null ? subject.getHostMac() : "UNKNOWN";
        this.policyId = subject != null ? subject.getPolicyId() : "UNKNOWN";
    }

    /**
     * Returns the schema version of this event.
     */
    public String getSchemaVersion() {
        return schemaVersion;
    }

    /**
     * Returns the unique execution ID of the transaction.
     */
    public String getTransactionId() {
        return transactionId;
    }

    /**
     * Returns the correlation ID linking this transaction to a user command or trigger.
     */
    public String getCorrelationId() {
        return correlationId;
    }

    /**
     * Returns the MAC address of the target host.
     */
    public String getHostMac() {
        return hostMac;
    }

    /**
     * Returns the assigned security policy ID.
     */
    public String getPolicyId() {
        return policyId;
    }

    @Override
    public String toString() {
        return "EnforcementEvent{" +
                "type=" + type() +
                ", version='" + schemaVersion + '\'' +
                ", transactionId='" + transactionId + '\'' +
                ", hostMac='" + hostMac + '\'' +
                '}';
    }
}
