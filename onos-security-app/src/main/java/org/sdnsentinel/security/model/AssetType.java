package org.sdnsentinel.security.model;

/**
 * Categorization of protected infrastructure assets inside the SDN Sentinel fabric.
 */
public enum AssetType {
    GATEWAY_MAC,
    DHCP_SERVER,
    DNS_SERVER,
    CONTROLLER_IFACE,
    INFRA_SWITCH,
    MULTICAST_RESERVATION,
    BROADCAST_RESERVATION
}
