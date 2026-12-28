package org.sdnsentinel.security.plugin;

import java.util.Map;

/**
 * Plugin interface allowing external visualization generators, React dashboard widgets,
 * or Grafana exporters to transform internal metric snapshots into custom display payloads.
 */
public interface VisualizationPlugin {

    /**
     * Gets the unique identifier name of this visualization plugin.
     *
     * @return plugin name string
     */
    String getPluginName();

    /**
     * Transforms raw operational metrics into a visualization-ready data structure.
     *
     * @param rawMetrics snapshot map of operational metrics from MetricsService
     * @return transformed data payload suitable for UI rendering
     */
    Object renderVisualization(Map<String, Object> rawMetrics);
}
