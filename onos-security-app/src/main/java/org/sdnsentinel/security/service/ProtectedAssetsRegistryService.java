package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.AssetType;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.RegistryState;
import org.sdnsentinel.security.model.ReloadResult;

import java.util.Set;

/**
 * Service interface governing the Protected Assets Registry within the SDN Sentinel architecture.
 * Manages both runtime registration of critical infrastructure assets and transactional
 * configuration reloads from persistent storage (`protected-assets.json`).
 */
public interface ProtectedAssetsRegistryService {

    /**
     * Registers or updates a protected asset inside the registry.
     *
     * @param asset protected asset to register
     */
    void registerAsset(ProtectedAsset asset);

    /**
     * Removes a protected asset by its unique asset ID.
     *
     * @param assetId asset identifier
     * @return true if the asset existed and was removed, false otherwise
     */
    boolean removeAsset(String assetId);

    /**
     * Retrieves a protected asset by its unique ID.
     *
     * @param assetId asset identifier
     * @return protected asset or null if not found
     */
    ProtectedAsset getAsset(String assetId);

    /**
     * Retrieves a protected asset by MAC address and VLAN ID.
     *
     * @param macAddress MAC address (normalized to uppercase)
     * @param vlanId     VLAN ID
     * @return protected asset or null if not found
     */
    ProtectedAsset getAssetByMac(String macAddress, String vlanId);

    /**
     * Checks if a given endpoint MAC address on a VLAN is a registered protected asset.
     *
     * @param macAddress MAC address
     * @param vlanId     VLAN ID
     * @return true if protected, false otherwise
     */
    boolean isProtected(String macAddress, String vlanId);

    /**
     * Checks if a given IP address belongs to any registered protected asset.
     *
     * @param ipAddress IPv4 or IPv6 address
     * @return true if protected, false otherwise
     */
    boolean isProtectedIp(String ipAddress);

    /**
     * Retrieves all protected assets belonging to a specific asset classification type.
     *
     * @param type asset categorization type
     * @return set of matching protected assets
     */
    Set<ProtectedAsset> getAssetsByType(AssetType type);

    /**
     * Retrieves all registered protected assets across the fabric.
     *
     * @return unmodifiable set of all protected assets
     */
    Set<ProtectedAsset> getAllAssets();

    /**
     * Executes a transactional configuration reload from disk (`protected-assets.json`).
     * Enforces strict schema version checking (`version = 1`) and fail-fast validation.
     * If validation fails at any point, the existing registry state is preserved without partial updates.
     *
     * @return diagnostic result describing the outcome, warnings, loaded count, and duration
     */
    ReloadResult reloadFromConfiguration();

    /**
     * Executes internal acceptance tests for verification of schema validation and atomic swapping.
     *
     * @return summary string of acceptance test results
     */
    String runAcceptanceTests();

    /**
     * Returns the current operational state of the configuration loader.
     *
     * @return current {@link RegistryState}
     */
    RegistryState getRegistryState();
}
