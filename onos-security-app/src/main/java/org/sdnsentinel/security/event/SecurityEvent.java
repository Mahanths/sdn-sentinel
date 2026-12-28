package org.sdnsentinel.security.event;

import org.onosproject.event.AbstractEvent;
import org.sdnsentinel.security.model.HostSecurityRecord;

import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Event published across the ONOS EventBus when an endpoint changes security state,
 * triggers an enforcement action, records a violation, or when infrastructure lifecycle changes occur.
 */
public class SecurityEvent extends AbstractEvent<SecurityEvent.Type, HostSecurityRecord> {

    private static final AtomicLong GLOBAL_SEQ = new AtomicLong(1);

    public enum Type {
        // Domain Events
        HOST_DISCOVERED,
        HOST_REMOVED,
        STATE_CHANGED,
        ENFORCEMENT_APPLIED,
        ENFORCEMENT_REMOVED,
        VIOLATION_DETECTED,
        ROLLBACK_TRIGGERED,
        DRIFT_REPAIRED,
        SIMULATION_REJECTED,
        HOST_RECONCILED,
        POLICY_ASSIGNED,
        TRUST_SCORE_UPDATED,

        // Frozen Stage 5 EventBus Contract Events
        PLAN_COMPILED,
        INSTALL_STARTED,
        INSTALL_SUCCESS,
        VERIFY_STARTED,
        VERIFY_SUCCESS,
        VERIFY_FAILED,
        RETRY_TRIGGERED,
        ROLLBACK_STARTED,
        ROLLBACK_SUCCESS,
        ENFORCEMENT_FAILED,

        // Infrastructure Events
        ASSETS_REGISTRY_READY,
        CONFIG_RELOADED,
        CLUSTER_READY,

        // Commands
        REGISTER_HOST,
        ASSIGN_POLICY,
        UPDATE_STATE
    }

    private final int schemaVersion = 1;
    private final long sequenceNumber;
    private final long occurredAt;
    private final String transactionId;
    private final String correlationId;
    private final Map<String, Object> payload;

    public SecurityEvent(Type type, HostSecurityRecord subject, String transactionId, String correlationId, Map<String, Object> payload) {
        super(type, subject);
        this.sequenceNumber = GLOBAL_SEQ.getAndIncrement();
        this.occurredAt = System.currentTimeMillis();
        this.transactionId = transactionId;
        this.correlationId = correlationId != null ? correlationId : UUID.randomUUID().toString();
        this.payload = payload != null ? new HashMap<>(payload) : new HashMap<>();
    }

    public SecurityEvent(Type type, HostSecurityRecord subject, long time, String transactionId, String correlationId, Map<String, Object> payload) {
        super(type, subject, time);
        this.sequenceNumber = GLOBAL_SEQ.getAndIncrement();
        this.occurredAt = time;
        this.transactionId = transactionId;
        this.correlationId = correlationId != null ? correlationId : UUID.randomUUID().toString();
        this.payload = payload != null ? new HashMap<>(payload) : new HashMap<>();
    }

    public SecurityEvent(Type type, HostSecurityRecord subject, long sequenceNumber, long occurredAt, String transactionId, String correlationId, Map<String, Object> payload) {
        super(type, subject, occurredAt);
        this.sequenceNumber = sequenceNumber;
        this.occurredAt = occurredAt;
        this.transactionId = transactionId;
        this.correlationId = correlationId != null ? correlationId : UUID.randomUUID().toString();
        this.payload = payload != null ? new HashMap<>(payload) : new HashMap<>();
    }

    public int getSchemaVersion() { return schemaVersion; }
    public long getSequenceNumber() { return sequenceNumber; }
    public long getOccurredAt() { return occurredAt; }
    public String getTransactionId() { return transactionId; }
    public String getCorrelationId() { return correlationId; }
    public Map<String, Object> getPayload() { return new HashMap<>(payload); }

    @Override
    public String toString() {
        return "SecurityEvent{" +
               "type=" + type() +
               ", subject=" + (subject() != null ? subject().getMac() : "null") +
               ", seq=" + sequenceNumber +
               ", occurredAt=" + occurredAt +
               ", txId='" + transactionId + '\'' +
               ", corId='" + correlationId + '\'' +
               ", schema=" + schemaVersion +
               '}';
    }
}

