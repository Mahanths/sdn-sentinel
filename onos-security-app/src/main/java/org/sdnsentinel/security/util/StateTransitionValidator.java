package org.sdnsentinel.security.util;

import org.sdnsentinel.security.model.SecurityState;

/**
 * Centralized, stateless validator isolating legal {@link SecurityState} transition logic.
 * Enforces strict finite state machine (FSM) rules across the SDN Sentinel architecture so that
 * storage, policy, and rollback engines share a unified transition contract.
 */
public final class StateTransitionValidator {

    private StateTransitionValidator() {
        // Stateless utility class
    }

    /**
     * Evaluates whether transitioning from {@code current} to {@code next} is legal.
     *
     * @param current current security state
     * @param next    desired target security state
     * @return true if the transition is permitted, false otherwise
     */
    public static boolean isValidTransition(SecurityState current, SecurityState next) {
        if (current == null || next == null) return false;
        if (current == next) return true;
        if (next == SecurityState.OFFLINE) return true;

        switch (current) {
            case UNKNOWN:
                return next == SecurityState.LEARNING || next == SecurityState.MONITORED || next == SecurityState.TRUSTED
                        || next == SecurityState.RATE_LIMITED || next == SecurityState.ISOLATED || next == SecurityState.BLOCKED;
            case LEARNING:
                return next == SecurityState.MONITORED || next == SecurityState.TRUSTED
                        || next == SecurityState.RATE_LIMITED || next == SecurityState.ISOLATED || next == SecurityState.BLOCKED;
            case MONITORED:
                return next == SecurityState.TRUSTED || next == SecurityState.RATE_LIMITED
                        || next == SecurityState.ISOLATED || next == SecurityState.BLOCKED;
            case TRUSTED:
                return next == SecurityState.MONITORED || next == SecurityState.RATE_LIMITED
                        || next == SecurityState.ISOLATED || next == SecurityState.BLOCKED;
            case RATE_LIMITED:
                return next == SecurityState.MONITORED || next == SecurityState.TRUSTED
                        || next == SecurityState.RECOVERING
                        || next == SecurityState.ISOLATED || next == SecurityState.BLOCKED;
            case ISOLATED:
                return next == SecurityState.RATE_LIMITED || next == SecurityState.BLOCKED || next == SecurityState.RECOVERING
                        || next == SecurityState.MONITORED || next == SecurityState.TRUSTED;
            case BLOCKED:
                return next == SecurityState.RECOVERING || next == SecurityState.ISOLATED || next == SecurityState.RATE_LIMITED
                        || next == SecurityState.MONITORED || next == SecurityState.TRUSTED;
            case RECOVERING:
                return next == SecurityState.MONITORED || next == SecurityState.TRUSTED
                        || next == SecurityState.ISOLATED || next == SecurityState.BLOCKED;
            case OFFLINE:
                return next == SecurityState.UNKNOWN || next == SecurityState.LEARNING
                        || next == SecurityState.MONITORED || next == SecurityState.TRUSTED
                        || next == SecurityState.RATE_LIMITED || next == SecurityState.ISOLATED
                        || next == SecurityState.BLOCKED || next == SecurityState.RECOVERING;
            default:
                return false;
        }
    }
}
