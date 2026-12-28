package org.sdnsentinel.security.service;

/**
 * Service interface monitoring system storage health, cluster readiness, and serializer status.
 * Consumed by Dashboard, REST APIs, and CLI for instant diagnostics.
 */
public interface HealthService {

    /**
     * Checks if the distributed storage backend (ConsistentMap) is healthy and operational.
     * @return true if healthy, false otherwise
     */
    boolean isStorageHealthy();

    /**
     * Checks if all required distributed maps are initialized and ready for CRUD operations.
     * @return true if maps ready, false otherwise
     */
    boolean isMapsReady();

    /**
     * Checks if the centralized Kryo serializer namespace is registered and operational.
     * @return true if serializer ready, false otherwise
     */
    boolean isSerializerReady();

    /**
     * Checks if the ONOS controller cluster is ready and connected.
     * @return true if cluster ready, false otherwise
     */
    boolean isClusterReady();

    /**
     * Returns the name of the active storage backend engine.
     * @return storage backend name (e.g. "Atomix ConsistentMap")
     */
    String getStorageBackend();

    /**
     * Returns the total number of active controller nodes in the ONOS cluster.
     * @return node count
     */
    int getClusterNodeCount();

    /**
     * Returns the local controller node identifier.
     * @return node ID string
     */
    String getCurrentNodeId();

    /**
     * Returns whether the local controller node is currently the partition leader or follower.
     * @return leader status string
     */
    String getLeaderStatus();

    /**
     * Returns the version and name of the active serializer namespace.
     * @return serializer version string
     */
    String getSerializerVersion();

    /**
     * Returns the schema version of the persistent storage engine.
     * @return store version string
     */
    String getStoreVersion();

    /**
     * Returns a comprehensive formatted summary report of system health.
     * @return health report summary string
     */
    String getHealthReport();
}
