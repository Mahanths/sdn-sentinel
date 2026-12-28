package org.sdnsentinel.security.model;

/**
 * 5-state lifecycle enum for durable mutation reservations in the MutationLedger.
 */
public enum LedgerState {
    /**
     * Mutation intent has been durably reserved and assigned a fencing token.
     * Intermediate, non-terminal state.
     */
    RESERVED,

    /**
     * Mutation was successfully applied to the host record and durably committed.
     * Terminal state (immutable).
     */
    COMMITTED,

    /**
     * Mutation was aborted without being applied to the host record.
     * Terminal state (immutable).
     */
    ABORTED,

    /**
     * Mutation reservation was preempted by a successor worker or lease expiry.
     * Terminal state (immutable).
     */
    PREEMPTED,

    /**
     * Payload hash mismatch or state violation detected during recovery.
     * Host is quarantined/isolated before transitioning to this state.
     * Terminal state (immutable).
     */
    CONFLICT;

    /**
     * Checks if this state represents a terminal (immutable) state.
     *
     * @return true if terminal, false if intermediate (RESERVED)
     */
    public boolean isTerminal() {
        return this != RESERVED;
    }
}

