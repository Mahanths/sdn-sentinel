package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.HostSecurityRecord;

import java.util.List;

/**
 * Service interface tracking endpoint discovery, location updates, and IP/MAC associations.
 * Collaborates with ONOS HostService to maintain real-time location and identity awareness.
 */
public interface HostRegistryService {

    /**
     * Registers a newly discovered or updated endpoint into the tracking registry.
     *
     * @param mac MAC address string
     * @param ip IP address string
     * @param switchId Device ID string
     * @param portNumber Port number string
     * @return created or updated HostSecurityRecord
     */
    HostSecurityRecord registerOrUpdateHost(String mac, String ip, String switchId, String portNumber);

    /**
     * Retrieves the host security context record by MAC address.
     *
     * @param mac MAC address string
     * @return HostSecurityRecord if registered, or null
     */
    HostSecurityRecord getHostByMac(String mac);

    /**
     * Retrieves all tracked endpoints across the fabric.
     *
     * @return list of host records
     */
    List<HostSecurityRecord> getTrackedHosts();

    /**
     * Checks whether the specified MAC address belongs to a critical protected infrastructure asset
     * (such as the default gateway or access point) that must never be isolated or blocked.
     *
     * @param mac MAC address string
     * @return true if protected, false otherwise
     */
    boolean isProtectedAsset(String mac);
}
