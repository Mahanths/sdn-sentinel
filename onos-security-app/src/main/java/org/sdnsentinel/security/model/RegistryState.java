package org.sdnsentinel.security.model;

/**
 * Lifecycle states of the transactional {@link org.sdnsentinel.security.service.ProtectedAssetsRegistryService}.
 */
public enum RegistryState {
    /**
     * Registry has not yet attempted to load configuration.
     */
    NOT_INITIALIZED,

    /**
     * Registry is actively reading and validating configuration from disk/storage.
     */
    LOADING,

    /**
     * Configuration loaded successfully and atomically swapped into distributed ConsistentMap.
     */
    READY,

    /**
     * Configuration loading failed due to validation errors (schema version mismatch, malformed entries, duplicates).
     * Previous working state remains preserved.
     */
    FAILED
}
