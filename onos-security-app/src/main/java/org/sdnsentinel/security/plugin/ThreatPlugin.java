package org.sdnsentinel.security.plugin;

import org.sdnsentinel.security.model.HostSecurityRecord;

import java.util.Map;

/**
 * Plugin interface allowing custom threat intelligence engines, anomaly detectors,
 * or ML score evaluators to assess the threat level of tracked endpoints.
 */
public interface ThreatPlugin {

    /**
     * Gets the unique identifier name of this threat plugin.
     *
     * @return plugin name string
     */
    String getPluginName();

    /**
     * Assesses the threat level of an endpoint based on its security context and historical telemetry.
     *
     * @param host target host record
     * @return map containing "riskScore", "threatLevel", and optional "recommendedAction"
     */
    Map<String, Object> assessThreat(HostSecurityRecord host);
}
