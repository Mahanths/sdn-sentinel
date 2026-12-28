package org.sdnsentinel.security.rest.filter;

import org.sdnsentinel.security.model.OperatorRole;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Priority;
import javax.ws.rs.Priorities;
import javax.ws.rs.container.ContainerRequestContext;
import javax.ws.rs.container.ContainerRequestFilter;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import javax.ws.rs.ext.Provider;
import java.io.IOException;
import java.util.Locale;

/**
 * JAX-RS RBAC authorization filter ({@code @Provider}) for SDN Sentinel REST endpoints.
 * Enforces server-verified caller roles from {@link AuthenticationFilter} on every mutating route.
 * Fails closed with HTTP 401/403 when unauthenticated or under-privileged.
 */
@Provider
@Priority(Priorities.AUTHORIZATION)
public class AuthorizationFilter implements ContainerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(AuthorizationFilter.class);

    @Override
    public void filter(ContainerRequestContext requestContext) throws IOException {
        if (requestContext == null) {
            return;
        }
        String method = requestContext.getMethod() != null ? requestContext.getMethod().toUpperCase(Locale.ROOT) : "GET";
        boolean mutating = "POST".equals(method) || "PUT".equals(method)
                || "DELETE".equals(method) || "PATCH".equals(method);
        if (!mutating) {
            return;
        }

        Object verifiedProp = requestContext.getProperty(AuthenticationFilter.ATTR_AUTH_VERIFIED);
        Object roleObj = requestContext.getProperty(AuthenticationFilter.ATTR_VERIFIED_ROLE);
        Object opObj = requestContext.getProperty(AuthenticationFilter.ATTR_VERIFIED_OPERATOR);
        if (!Boolean.TRUE.equals(verifiedProp) || !(roleObj instanceof OperatorRole) || opObj == null) {
            abort(requestContext, Response.Status.UNAUTHORIZED, "ERR_AUTH_001", "Server authentication required");
            return;
        }

        OperatorRole verifiedRole = (OperatorRole) roleObj;
        String path = normalizePath(requestContext);

        OperatorRole requiredRole = requiredMinimumRoleForPath(path);
        if (!verifiedRole.hasMinimumPrivilege(requiredRole)) {
            log.warn("[AuthorizationFilter] Denied {} {} for operator '{}' role={} (required={})",
                    method, path, opObj, verifiedRole, requiredRole);
            abort(requestContext, Response.Status.FORBIDDEN, "ERR_AUTH_002",
                    "Insufficient permissions: requires " + requiredRole.name());
        }
    }

    public static OperatorRole requiredMinimumRoleForPath(String normalizedPath) {
        if (normalizedPath == null) {
            return OperatorRole.SECURITY_ADMIN;
        }
        if (normalizedPath.startsWith("assets/reload")
                || normalizedPath.startsWith("command/cancel")
                || normalizedPath.startsWith("command/demo")) {
            return OperatorRole.SECURITY_ADMIN;
        }
        if (normalizedPath.startsWith("policies/evaluate")) {
            return OperatorRole.NETWORK_ENGINEER;
        }
        if (normalizedPath.startsWith("prediction/ingest")
                || normalizedPath.startsWith("validation/telemetry-event")) {
            return OperatorRole.NETWORK_ENGINEER;
        }
        if (normalizedPath.startsWith("command/manual")) {
            // Fine-grained ActionProfile RBAC enforced in EnforcementCommandResource
            return OperatorRole.OPERATOR;
        }
        // Fail closed for any unknown mutating path
        return OperatorRole.SECURITY_ADMIN;
    }

    private static String normalizePath(ContainerRequestContext ctx) {
        String raw = ctx.getUriInfo() != null ? ctx.getUriInfo().getPath() : "";
        if (raw == null) return "";
        String clean = raw.trim().toLowerCase(Locale.ROOT);
        while (clean.startsWith("/")) {
            clean = clean.substring(1);
        }
        return clean;
    }

    private static void abort(ContainerRequestContext ctx, Response.Status status, String code, String message) {
        ctx.abortWith(Response.status(status)
                .type(MediaType.APPLICATION_JSON)
                .entity("{\"errorCode\":\"" + code + "\",\"message\":\"" + message + "\"}")
                .build());
    }
}
