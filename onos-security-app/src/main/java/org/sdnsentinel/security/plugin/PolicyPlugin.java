package org.sdnsentinel.security.plugin;

import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.Policy;

import java.util.Map;

/**
 * Plugin interface allowing custom policy evaluation modules or external rule engines
 * to participate in assigning security policies to endpoints.
 */
public interface PolicyPlugin {

    /**
     * Gets the unique identifier name of this policy plugin.
     *
     * @return plugin name string
     */
    String getPluginName();

    /**
     * Evaluates custom policy logic for an endpoint based on its security context and threat assessment.
     *
     * @param host target host record
     * @param threatAssessment map of threat assessment metrics
     * @return recommended Policy, or null to defer to default PolicyEngine
     */
    Policy evaluatePolicy(HostSecurityRecord host, Map<String, Object> threatAssessment);
}
