package org.sdnsentinel.security.plugin;

import org.sdnsentinel.security.model.ExecutionPlan;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.Policy;

/**
 * Plugin interface allowing custom enforcement modules to contribute custom data plane rules
 * or execution steps when a security policy is enforced.
 */
public interface EnforcementPlugin {

    /**
     * Gets the unique identifier name of this enforcement plugin.
     *
     * @return plugin name string
     */
    String getPluginName();

    /**
     * Generates custom execution plan steps for enforcing a policy against an endpoint.
     *
     * @param policy target Policy
     * @param host target host record
     * @return custom ExecutionPlan, or null to defer to default ExecutionPlanner
     */
    ExecutionPlan planCustomEnforcement(Policy policy, HostSecurityRecord host);
}
