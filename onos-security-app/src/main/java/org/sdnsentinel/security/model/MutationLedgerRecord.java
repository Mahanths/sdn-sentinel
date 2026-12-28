package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Arrays;
import java.util.Objects;

/**
 * Durable log entry stored in the distributed MutationLedger (ConsistentMap).
 * Captures mutation intents with cryptographic hashes and fencing tokens prior to applying
 * state changes to HostSecurityRecord.
 */
public final class MutationLedgerRecord implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String correlationId;
    private final HostKey targetKey;
    private final FencingToken fencingToken;
    private final String payloadHash;
    private final byte[] payload;
    private final LedgerState state;
    private final long createdAt;
    private final long updatedAt;
    private final FencingToken resolvedByToken;
    private final String conflictReason;

    /**
     * Default constructor for Kryo serialization.
     */
    public MutationLedgerRecord() {
        this.correlationId = "";
        this.targetKey = null;
        this.fencingToken = null;
        this.payloadHash = "";
        this.payload = new byte[0];
        this.state = LedgerState.RESERVED;
        this.createdAt = 0L;
        this.updatedAt = 0L;
        this.resolvedByToken = null;
        this.conflictReason = null;
    }

    public MutationLedgerRecord(String correlationId,
                                HostKey targetKey,
                                FencingToken fencingToken,
                                String payloadHash,
                                byte[] payload,
                                LedgerState state,
                                long createdAt,
                                long updatedAt,
                                FencingToken resolvedByToken,
                                String conflictReason) {
        this.correlationId = Objects.requireNonNull(correlationId, "correlationId cannot be null");
        this.targetKey = Objects.requireNonNull(targetKey, "targetKey cannot be null");
        this.fencingToken = Objects.requireNonNull(fencingToken, "fencingToken cannot be null");
        this.payloadHash = Objects.requireNonNull(payloadHash, "payloadHash cannot be null");
        this.payload = payload != null ? Arrays.copyOf(payload, payload.length) : new byte[0];
        this.state = Objects.requireNonNull(state, "state cannot be null");
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
        this.resolvedByToken = resolvedByToken;
        this.conflictReason = conflictReason;
    }

    public static MutationLedgerRecord reserve(String correlationId,
                                               HostKey targetKey,
                                               FencingToken fencingToken,
                                               String payloadHash,
                                               byte[] payload) {
        long now = System.currentTimeMillis();
        return new MutationLedgerRecord(correlationId, targetKey, fencingToken, payloadHash, payload,
                LedgerState.RESERVED, now, now, null, null);
    }

    public static MutationLedgerRecord newReserved(String correlationId,
                                                   HostKey hostKey,
                                                   byte[] payload,
                                                   FencingToken token) {
        String hash = computePayloadHash(payload);
        return reserve(correlationId, hostKey, token, hash, payload);
    }

    public static String computePayloadHash(byte[] payload) {
        if (payload == null || payload.length == 0) return "";
        try {
            java.security.MessageDigest md = java.security.MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(payload);
            StringBuilder sb = new StringBuilder();
            for (byte b : digest) {
                sb.append(String.format("%02x", b));
            }
            return sb.toString();
        } catch (Exception e) {
            return "";
        }
    }

    public MutationLedgerRecord withState(LedgerState newState, FencingToken resolvedBy, String reason) {
        MutationLedgerStateMachine.validateTransition(this.state, newState);
        return new MutationLedgerRecord(this.correlationId, this.targetKey, this.fencingToken,
                this.payloadHash, this.payload, newState, this.createdAt, System.currentTimeMillis(),
                resolvedBy, reason);
    }

    public MutationLedgerRecord withCommitted(FencingToken token) {
        return withState(LedgerState.COMMITTED, token, null);
    }

    public MutationLedgerRecord withAborted(FencingToken token) {
        return withState(LedgerState.ABORTED, token, null);
    }

    public MutationLedgerRecord withConflict(FencingToken token, String reason) {
        return withState(LedgerState.CONFLICT, token, reason);
    }

    public String getCorrelationId() {
        return correlationId;
    }

    public HostKey getTargetKey() {
        return targetKey;
    }

    public HostKey getHostKey() {
        return targetKey;
    }

    public FencingToken getFencingToken() {
        return fencingToken;
    }

    public String getPayloadHash() {
        return payloadHash;
    }

    public byte[] getPayload() {
        return Arrays.copyOf(payload, payload.length);
    }

    public LedgerState getState() {
        return state;
    }

    public long getCreatedAt() {
        return createdAt;
    }

    public long getUpdatedAt() {
        return updatedAt;
    }

    public FencingToken getResolvedByToken() {
        return resolvedByToken;
    }

    public String getConflictReason() {
        return conflictReason;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        MutationLedgerRecord that = (MutationLedgerRecord) o;
        return Objects.equals(correlationId, that.correlationId) &&
               Objects.equals(targetKey, that.targetKey) &&
               Objects.equals(fencingToken, that.fencingToken) &&
               Objects.equals(payloadHash, that.payloadHash) &&
               state == that.state;
    }

    @Override
    public int hashCode() {
        return Objects.hash(correlationId, targetKey, fencingToken, payloadHash, state);
    }

    @Override
    public String toString() {
        return "MutationLedgerRecord{" +
                "correlationId='" + correlationId + '\'' +
                ", targetKey=" + targetKey +
                ", token=" + fencingToken +
                ", state=" + state +
                '}';
    }
}
