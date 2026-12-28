package org.sdnsentinel.security.model;

/**
 * Centralized state transition validator for MutationLedgerRecord.
 * Enforces terminal state immutability (COMMITTED, ABORTED, PREEMPTED, CONFLICT).
 */
public final class MutationLedgerStateMachine {

    private MutationLedgerStateMachine() {
        // Prevent instantiation
    }

    /**
     * Validates if a transition from currentState to targetState is legally permitted.
     *
     * @param current current ledger state
     * @param target target ledger state
     * @return true if permitted, false otherwise
     */
    public static boolean isValidTransition(LedgerState current, LedgerState target) {
        if (current == null || target == null) {
            return false;
        }
        // Idempotent retry on same state is always permitted
        if (current == target) {
            return true;
        }

        switch (current) {
            case RESERVED:
                // RESERVED can transition to any terminal state
                return target == LedgerState.COMMITTED ||
                       target == LedgerState.ABORTED ||
                       target == LedgerState.PREEMPTED ||
                       target == LedgerState.CONFLICT;

            case COMMITTED:
            case ABORTED:
            case PREEMPTED:
            case CONFLICT:
                // Terminal states are strictly IMMUTABLE
                return false;

            default:
                return false;
        }
    }

    /**
     * Asserts that a state transition is legal, throwing IllegalStateException on violation.
     */
    public static void validateTransition(LedgerState current, LedgerState target) {
        if (!isValidTransition(current, target)) {
            throw new IllegalStateException(String.format(
                    "Illegal MutationLedger state transition: cannot transition from %s to %s",
                    current, target));
        }
    }
}

