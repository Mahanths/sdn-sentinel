package org.sdnsentinel.security.rest;

import org.onlab.rest.AbstractWebApplication;
import org.sdnsentinel.security.rest.exception.SecurityExceptionMapper;
import org.sdnsentinel.security.rest.filter.AuthenticationFilter;
import org.sdnsentinel.security.rest.filter.AuthorizationFilter;

import java.util.Set;

/**
 * SDN Sentinel Security Platform REST API Web Application (`/onos/v1/security`).
 * Registers JAX-RS resource controllers, error exception mappers, and security request filters.
 */
public class SecurityWebApplication extends AbstractWebApplication {

    @Override
    public Set<Class<?>> getClasses() {
        Set<Class<?>> classes = new java.util.HashSet<>(super.getClasses(
                SecurityWebResource.class,
                ProtectedAssetsWebResource.class,
                PolicyWebResource.class,
                EnforcementCommandResource.class,
                EnforcementDashboardWebResource.class,
                TelemetryWebResource.class,
                PredictionWebResource.class,
                ValidationWebResource.class,
                SecurityExceptionMapper.class,
                JacksonJsonBodyWriter.class,
                AuthenticationFilter.class,
                AuthorizationFilter.class
        ));
        
        // Remove ONOS default AuthorizationFilter in favor of SDN Sentinel's fail-closed AuthenticationFilter + AuthorizationFilter
        classes.removeIf(c -> c.getName().endsWith("AuthorizationFilter") && !c.getName().startsWith("org.sdnsentinel"));
        
        return classes;
    }
}
