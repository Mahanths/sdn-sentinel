package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Structured, strictly monotonic fencing token.
 * Sourced from cluster leadership terms and consensus-backed sequence numbers.
 * Employs 64-bit unsigned lexicographical comparison to eliminate bit-packing truncation
 * and two's complement sign-inversion hazards.
 */
public final class FencingToken implements Serializable, Comparable<FencingToken> {
    private static final long serialVersionUID = 1L;

    private final long leadershipTerm;
    private final long sequenceNumber;
    private final String workerId;

    /**
     * Default constructor for Kryo serialization.
     */
    public FencingToken() {
        this.leadershipTerm = 0L;
        this.sequenceNumber = 0L;
        this.workerId = "UNKNOWN";
    }

    public FencingToken(long leadershipTerm, long sequenceNumber, String workerId) {
        this.leadershipTerm = leadershipTerm;
        this.sequenceNumber = sequenceNumber;
        this.workerId = Objects.requireNonNull(workerId, "workerId cannot be null");
    }

    public static FencingToken of(long term, long seq, String workerId) {
        return new FencingToken(term, seq, workerId);
    }

    public long leadershipTerm() {
        return leadershipTerm;
    }

    public long getLeadershipTerm() {
        return leadershipTerm;
    }

    public long sequenceNumber() {
        return sequenceNumber;
    }

    public long getSequenceNumber() {
        return sequenceNumber;
    }

    public String workerId() {
        return workerId;
    }

    public String getWorkerId() {
        return workerId;
    }

    public long composedValue() {
        return (leadershipTerm << 32) | (sequenceNumber & 0xFFFFFFFFL);
    }

    @Override
    public int compareTo(FencingToken other) {
        if (other == null) {
            return 1;
        }
        // 1. Leadership Term dominates lexicographically using 64-bit unsigned comparison
        int termCmp = Long.compareUnsigned(this.leadershipTerm, other.leadershipTerm);
        if (termCmp != 0) {
            return termCmp;
        }
        // 2. Sequence Number breaks ties within the same term
        int seqCmp = Long.compareUnsigned(this.sequenceNumber, other.sequenceNumber);
        if (seqCmp != 0) {
            return seqCmp;
        }
        // 3. Worker ID breaks ties to satisfy (x.compareTo(y) == 0) <=> (x.equals(y))
        return this.workerId.compareTo(other.workerId);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        FencingToken that = (FencingToken) o;
        return leadershipTerm == that.leadershipTerm &&
               sequenceNumber == that.sequenceNumber &&
               Objects.equals(workerId, that.workerId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(leadershipTerm, sequenceNumber, workerId);
    }

    @Override
    public String toString() {
        return String.format("FencingToken{term=%s, seq=%s, worker=%s}",
                Long.toUnsignedString(leadershipTerm),
                Long.toUnsignedString(sequenceNumber),
                workerId);
    }
}
