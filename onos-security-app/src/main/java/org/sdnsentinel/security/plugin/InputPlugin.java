package org.sdnsentinel.security.plugin;

import java.util.Map;

/**
 * Plugin interface for ingesting raw telemetry, threat intelligence feeds,
 * or behavioral features from external data sources into the platform.
 */
public interface InputPlugin {

    /**
     * Gets the unique identifier name of this input plugin.
     *
     * @return plugin name string
     */
    String getPluginName();

    /**
     * Ingests raw or structured external data payload for processing.
     *
     * @param source source identifier (e.g., "CIC-IDS-2018-Stream")
     * @param payload key-value map of external feature attributes
     */
    void ingestData(String source, Map<String, Object> payload);
}
