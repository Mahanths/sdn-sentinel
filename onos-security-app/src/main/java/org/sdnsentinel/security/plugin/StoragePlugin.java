package org.sdnsentinel.security.plugin;

import org.sdnsentinel.security.model.AuditEntry;

/**
 * Plugin interface allowing external persistence connectors (e.g., Elasticsearch, PostgreSQL,
 * InfluxDB, Kafka) to sink audit entries or state transition histories out-of-band.
 */
public interface StoragePlugin {

    /**
     * Gets the unique identifier name of this storage plugin.
     *
     * @return plugin name string
     */
    String getPluginName();

    /**
     * Persists an audit log entry or security transaction record to an external storage sink.
     *
     * @param entry AuditEntry to store
     */
    void persistAuditEntry(AuditEntry entry);
}
