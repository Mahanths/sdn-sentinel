package org.sdnsentinel.security.validation;

import org.sdnsentinel.security.model.EnforcementState;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;

/**
 * Validates state transitions across the 15-stage enforcement lifecycle (`Rule 5` & `Refinement 5`).
 * Centralizes all enforcement state machine transition logic and query helpers (`isTerminal`, `isRecoverable`, `canRetry`, `requiresRollback`).
 */
public final class EnforcementStateValidator {

    private static final Logger log = LoggerFactory.getLogger(EnforcementStateValidator.class);
    private static final Map<EnforcementState, Set<EnforcementState>> VALID_EDGES = new EnumMap<>(EnforcementState.class);

    static {
        VALID_EDGES.put(EnforcementState.NEW, EnumSet.of(
                EnforcementState.POLICY_ASSIGNED,
                EnforcementState.QUEUED,
                EnforcementState.SKIPPED_ALREADY_EXECUTED,
                EnforcementState.CANCELLED,
                EnforcementState.FAILED
        ));

        VALID_EDGES.put(EnforcementState.POLICY_ASSIGNED, EnumSet.of(
                EnforcementState.PLAN_COMPILED,
                EnforcementState.FAILED,
                EnforcementState.CANCELLED
        ));

        VALID_EDGES.put(EnforcementState.PLAN_COMPILED, EnumSet.of(
                EnforcementState.VALIDATED,
                EnforcementState.FAILED,
                EnforcementState.CANCELLED
        ));

        VALID_EDGES.put(EnforcementState.VALIDATED, EnumSet.of(
                EnforcementState.QUEUED,
                EnforcementState.PENDING_INSTALL,
                EnforcementState.FAILED,
                EnforcementState.CANCELLED
        ));

        VALID_EDGES.put(EnforcementState.QUEUED, EnumSet.of(
                EnforcementState.PENDING_INSTALL,
                EnforcementState.INSTALLING,
                EnforcementState.CANCELLED,
                EnforcementState.FAILED_TIMEOUT,
                EnforcementState.FAILED
        ));

        VALID_EDGES.put(EnforcementState.PENDING_INSTALL, EnumSet.of(
                EnforcementState.INSTALLING,
                EnforcementState.FAILED,
                EnforcementState.CANCELLED,
                EnforcementState.FAILED_TIMEOUT
        ));

        VALID_EDGES.put(EnforcementState.INSTALLING, EnumSet.of(
                EnforcementState.INSTALLED,
                EnforcementState.FAILED,
                EnforcementState.FAILED_TIMEOUT,
                EnforcementState.ROLLBACK_PENDING
        ));

        VALID_EDGES.put(EnforcementState.INSTALLED, EnumSet.of(
                EnforcementState.VERIFYING,
                EnforcementState.VERIFIED,
                EnforcementState.FAILED,
                EnforcementState.RETRY_PENDING
        ));

        VALID_EDGES.put(EnforcementState.VERIFYING, EnumSet.of(
                EnforcementState.VERIFIED,
                EnforcementState.FAILED,
                EnforcementState.RETRY_PENDING,
                EnforcementState.ROLLBACK_PENDING
        ));

        VALID_EDGES.put(EnforcementState.FAILED, EnumSet.of(
                EnforcementState.RETRY_PENDING,
                EnforcementState.ROLLBACK_PENDING,
                EnforcementState.CANCELLED
        ));

        VALID_EDGES.put(EnforcementState.RETRY_PENDING, EnumSet.of(
                EnforcementState.RETRYING,
                EnforcementState.ROLLBACK_PENDING,
                EnforcementState.CANCELLED
        ));

        VALID_EDGES.put(EnforcementState.RETRYING, EnumSet.of(
                EnforcementState.INSTALLING,
                EnforcementState.VERIFYING,
                EnforcementState.FAILED,
                EnforcementState.ROLLBACK_PENDING
        ));

        VALID_EDGES.put(EnforcementState.ROLLBACK_PENDING, EnumSet.of(
                EnforcementState.ROLLING_BACK,
                EnforcementState.ROLLED_BACK,
                EnforcementState.CANCELLED
        ));

        VALID_EDGES.put(EnforcementState.ROLLING_BACK, EnumSet.of(
                EnforcementState.ROLLED_BACK,
                EnforcementState.FAILED_TIMEOUT,
                EnforcementState.RECOVERED
        ));

        VALID_EDGES.put(EnforcementState.VERIFIED, EnumSet.of(EnforcementState.VERIFIED));
        VALID_EDGES.put(EnforcementState.ROLLED_BACK, EnumSet.of(EnforcementState.ROLLED_BACK));
        VALID_EDGES.put(EnforcementState.SKIPPED_ALREADY_EXECUTED, EnumSet.of(EnforcementState.SKIPPED_ALREADY_EXECUTED));
        VALID_EDGES.put(EnforcementState.CANCELLED, EnumSet.of(EnforcementState.CANCELLED));
        VALID_EDGES.put(EnforcementState.RECOVERED, EnumSet.of(EnforcementState.RECOVERED));
        VALID_EDGES.put(EnforcementState.FAILED_TIMEOUT, EnumSet.of(EnforcementState.FAILED_TIMEOUT, EnforcementState.ROLLBACK_PENDING));
    }

    private EnforcementStateValidator() {}

    /**
     * Checks if transitioning from {@code from} state to {@code to} state is architecturally permitted.
     */
    public static boolean isValidTransition(EnforcementState from, EnforcementState to) {
        if (from == null || to == null) {
            log.warn("[EnforcementStateValidator] Transition check rejected due to null state(s)");
            return false;
        }
        if (from == to) {
            return true;
        }
        Set<EnforcementState> allowed = VALID_EDGES.get(from);
        boolean valid = allowed != null && allowed.contains(to);
        if (!valid) {
            log.warn("[EnforcementStateValidator] ILLEGAL TRANSITION REJECTED: {} -> {}", from, to);
        }
        return valid;
    }

    /**
     * Throws an {@link IllegalStateException} if the requested transition is illegal.
     */
    public static void requireValidTransition(EnforcementState from, EnforcementState to) {
        if (!isValidTransition(from, to)) {
            throw new IllegalStateException(String.format("Illegal enforcement state transition from %s to %s", from, to));
        }
    }

    /**
     * Checks whether this state represents a final terminal state where no further execution steps occur.
     */
    public static boolean isTerminal(EnforcementState state) {
        return state != null && state.isTerminal();
    }

    /**
     * Checks whether this state is recoverable via boot-time hardware reconciliation or retry loops.
     */
    public static boolean isRecoverable(EnforcementState state) {
        if (state == null) return false;
        return state == EnforcementState.FAILED ||
               state == EnforcementState.FAILED_TIMEOUT ||
               state == EnforcementState.ROLLING_BACK ||
               state == EnforcementState.INSTALLING ||
               state == EnforcementState.VERIFYING;
    }

    /**
     * Checks whether this state is eligible to enter a retry loop (`RETRY_PENDING`).
     */
    public static boolean canRetry(EnforcementState state) {
        if (state == null) return false;
        return state == EnforcementState.FAILED ||
               state == EnforcementState.INSTALLED ||
               state == EnforcementState.VERIFYING;
    }

    /**
     * Checks whether this state mandates rollback withdrawal (`ROLLBACK_PENDING` / `ROLLING_BACK`).
     */
    public static boolean requiresRollback(EnforcementState state) {
        if (state == null) return false;
        return state == EnforcementState.FAILED ||
               state == EnforcementState.FAILED_TIMEOUT ||
               state == EnforcementState.RETRY_PENDING ||
               state == EnforcementState.RETRYING;
    }

    /**
     * Returns an unmodifiable set of allowed next states from the given state.
     */
    public static Set<EnforcementState> allowedNextStates(EnforcementState state) {
        if (state == null) return Collections.emptySet();
        Set<EnforcementState> allowed = VALID_EDGES.get(state);
        return allowed != null ? Collections.unmodifiableSet(allowed) : Collections.emptySet();
    }
}
