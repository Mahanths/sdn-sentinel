package org.sdnsentinel.security.model;

/**
 * Represents the comprehensive security state machine for an endpoint.
 * Every endpoint in the network belongs to exactly one state at any given time.
 */
public enum SecurityState {
    /** Newly discovered endpoint; initial observation period before policy assignment. */
    UNKNOWN,

    /** Endpoint is under active behavioral and traffic profiling; no enforcement applied. */
    LEARNING,

    /** Endpoint has completed learning or has dropped slightly from trusted; mirrored or observed closely. */
    MONITORED,

    /** Endpoint has demonstrated sustained high trust (>= 80); baseline normal forwarding. */
    TRUSTED,

    /** Endpoint has exhibited medium risk or trust drop below 50; bandwidth throttled via meter. */
    RATE_LIMITED,

    /** Endpoint has exhibited high risk or trust drop below 20; restricted to DHCP/DNS or specific quarantine profile. */
    ISOLATED,

    /** Endpoint has exhibited critical risk, active attack, or trust drop below 5; all traffic dropped. */
    BLOCKED,

    /** Endpoint was previously blocked and has passed the recovery timeout without further attacks. */
    RECOVERING,

    /** Endpoint has disconnected or disappeared from the network; historical record retained for audit/ML. */
    OFFLINE;

    /**
     * Checks whether this state represents an active enforcement/restriction state.
     *
     * @return true if rate limited, isolated, or blocked
     */
    public boolean isEnforced() {
        return this == RATE_LIMITED || this == ISOLATED || this == BLOCKED;
    }
}
