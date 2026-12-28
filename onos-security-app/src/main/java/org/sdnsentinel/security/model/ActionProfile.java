package org.sdnsentinel.security.model;

/**
 * Defines granular action profiles for Block, Isolate, and Rate-Limit enforcements.
 * Each profile defines exactly which protocols and flows are permitted vs dropped.
 */
public enum ActionProfile {
    // --- Block Profiles ---
    /** Drops user traffic (TCP/UDP/ICMP/DNS) but preserves DHCP and ARP for IP retention and logging. */
    SOFT_BLOCK,

    /** Drops all traffic from/to the host without exception (no DHCP, no ARP, no DNS). */
    HARD_BLOCK,

    /** Highest priority drop triggered by critical threats; triggers immediate controller alerts and priority 50000 flows. */
    EMERGENCY_BLOCK,

    // --- Isolation Profiles ---
    /** Permits DHCP, DNS, and controller/API server communication; blocks all Internet and east-west LAN access. */
    QUARANTINE,

    /** Permits Internet and controller communication for telemetry/monitoring; blocks east-west LAN access to other clients. */
    OBSERVATION,

    /** Permits only DHCP renew packets; blocks all DNS, Internet, and LAN communication. */
    TOTAL_ISOLATION,

    // --- Rate Limit Profiles ---
    RATE_LIMIT_LOW,
    RATE_LIMIT_MEDIUM,
    RATE_LIMIT_HIGH,

    // --- Baseline ---
    /** Normal forwarding with no restrictions. */
    ALLOW_NORMAL
}
