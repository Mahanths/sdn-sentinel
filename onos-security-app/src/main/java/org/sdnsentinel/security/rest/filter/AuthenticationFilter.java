package org.sdnsentinel.security.rest.filter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.sdnsentinel.security.model.OperatorRole;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.annotation.Priority;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import javax.ws.rs.Priorities;
import javax.ws.rs.container.ContainerRequestContext;
import javax.ws.rs.container.ContainerRequestFilter;
import javax.ws.rs.core.MediaType;
import javax.ws.rs.core.Response;
import javax.ws.rs.core.SecurityContext;
import javax.ws.rs.ext.Provider;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.Principal;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * JAX-RS authentication filter ({@code @Provider}) for SDN Sentinel REST endpoints.
 * Validates server-side credentials (HMAC operator bridge token, configured API keys,
 * env-configured BasicAuth credentials, or authenticated container SecurityContext)
 * and binds verified principal identity/role onto request properties. Fails closed (401).
 */
@Provider
@Priority(Priorities.AUTHENTICATION)
public class AuthenticationFilter implements ContainerRequestFilter {

    public static final String ATTR_AUTH_VERIFIED = "sentinel.auth.verified";
    public static final String ATTR_VERIFIED_OPERATOR = "sentinel.auth.operator";
    public static final String ATTR_VERIFIED_ROLE = "sentinel.auth.role";
    public static final String HEADER_BRIDGE_TOKEN = "X-Sentinel-Operator-Token";
    public static final String HEADER_API_KEY = "X-API-Key";
    public static final String HEADER_CLAIMED_ROLE = "X-Operator-Role";

    private static final Logger log = LoggerFactory.getLogger(AuthenticationFilter.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();

    public static final class VerifiedIdentity {
        private final String operator;
        private final OperatorRole role;

        public VerifiedIdentity(String operator, OperatorRole role) {
            this.operator = operator;
            this.role = role;
        }

        public String getOperator() {
            return operator;
        }

        public OperatorRole getRole() {
            return role;
        }
    }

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

        VerifiedIdentity verified = authenticateRequest(requestContext);
        if (verified == null) {
            log.warn("[AuthenticationFilter] Rejected unauthenticated {} request to {}",
                    method, requestContext.getUriInfo() != null ? requestContext.getUriInfo().getPath() : "<unknown>");
            abortUnauthorized(requestContext, "ERR_AUTH_001", "Server authentication required");
            return;
        }

        String claimedRoleHdr = requestContext.getHeaderString(HEADER_CLAIMED_ROLE);
        if (claimedRoleHdr != null && !claimedRoleHdr.trim().isEmpty()) {
            OperatorRole claimed = parseExactRole(claimedRoleHdr);
            if (claimed == null || claimed != verified.getRole()) {
                log.warn("[AuthenticationFilter] Rejected role mismatch header '{}' for verified operator {} ({})",
                        claimedRoleHdr, verified.getOperator(), verified.getRole());
                abortForbidden(requestContext, "ERR_AUTH_002",
                        "Client-supplied operator role mismatch rejected");
                return;
            }
        }

        requestContext.setProperty(ATTR_AUTH_VERIFIED, Boolean.TRUE);
        requestContext.setProperty(ATTR_VERIFIED_OPERATOR, verified.getOperator());
        requestContext.setProperty(ATTR_VERIFIED_ROLE, verified.getRole());
    }

    public static VerifiedIdentity authenticateRequest(ContainerRequestContext requestContext) {
        if (requestContext == null) {
            return null;
        }

        VerifiedIdentity transportIdentity = null;
        String authHeader = requestContext.getHeaderString("Authorization");
        String apiKeyHeader = requestContext.getHeaderString(HEADER_API_KEY);
        String bridgeToken = requestContext.getHeaderString(HEADER_BRIDGE_TOKEN);

        if (authHeader != null && authHeader.regionMatches(true, 0, "Basic ", 0, 6)) {
            transportIdentity = verifyBasicAuthHeader(authHeader.substring(6).trim());
            if (transportIdentity == null) {
                return null;
            }
        } else if (authHeader != null && authHeader.regionMatches(true, 0, "Bearer ", 0, 7)) {
            transportIdentity = verifySignedOperatorToken(authHeader.substring(7).trim());
            if (transportIdentity == null) {
                return null;
            }
        }

        if (apiKeyHeader != null && !apiKeyHeader.trim().isEmpty()) {
            VerifiedIdentity keyId = verifyApiKey(apiKeyHeader.trim());
            if (keyId == null) {
                return null;
            }
            transportIdentity = keyId;
        }

        if (transportIdentity == null) {
            SecurityContext sc = requestContext.getSecurityContext();
            transportIdentity = resolveFromContainerSecurityContext(sc);
        }

        if (bridgeToken != null && !bridgeToken.trim().isEmpty()) {
            VerifiedIdentity attested = verifySignedOperatorToken(bridgeToken.trim());
            if (attested == null) {
                // Invalid or tampered bridge token must fail closed
                return null;
            }
            if (transportIdentity != null
                    && !transportIdentity.getRole().hasMinimumPrivilege(OperatorRole.SECURITY_ADMIN)
                    && attested.getRole().hasMinimumPrivilege(transportIdentity.getRole())
                    && attested.getRole() != transportIdentity.getRole()) {
                log.warn("[AuthenticationFilter] Rejected bridge token escalation {} over transport role {}",
                        attested.getRole(), transportIdentity.getRole());
                return null;
            }
            return attested;
        }

        return transportIdentity;
    }

    public static VerifiedIdentity resolveFromContainerSecurityContext(SecurityContext securityContext) {
        if (securityContext == null) {
            return null;
        }
        Principal principal = securityContext.getUserPrincipal();
        if (principal == null || principal.getName() == null) {
            return null;
        }
        String name = principal.getName().trim();
        if (name.isEmpty() || "ANONYMOUS".equalsIgnoreCase(name)) {
            return null;
        }
        OperatorRole mapped = resolveServerRoleForPrincipal(name, securityContext);
        if (mapped == null) {
            return null;
        }
        return new VerifiedIdentity(name, mapped);
    }

    private static OperatorRole resolveServerRoleForPrincipal(String username, SecurityContext sc) {
        Map<String, OperatorRole> configuredUsers = loadConfiguredUserRoles();
        OperatorRole fromUsers = configuredUsers.get(username);
        if (fromUsers != null) {
            return fromUsers;
        }
        String onosUser = envTrim("ONOS_USERNAME");
        if (!onosUser.isEmpty() && constantTimeEquals(onosUser, username)) {
            OperatorRole envRole = parseExactRole(envTrim("SENTINEL_ONOS_PRINCIPAL_ROLE"));
            return envRole != null ? envRole : OperatorRole.SECURITY_ADMIN;
        }
        if (sc != null) {
            if (sc.isUserInRole("SYSTEM")) return OperatorRole.SYSTEM;
            if (sc.isUserInRole("SECURITY_ADMIN") || sc.isUserInRole("admin")) return OperatorRole.SECURITY_ADMIN;
            if (sc.isUserInRole("NETWORK_ENGINEER")) return OperatorRole.NETWORK_ENGINEER;
            if (sc.isUserInRole("OPERATOR")) return OperatorRole.OPERATOR;
        }
        return null;
    }

    private static VerifiedIdentity verifyBasicAuthHeader(String base64Creds) {
        if (base64Creds == null || base64Creds.isEmpty()) {
            return null;
        }
        try {
            byte[] decoded = Base64.getDecoder().decode(base64Creds);
            String raw = new String(decoded, StandardCharsets.UTF_8);
            int sep = raw.indexOf(':');
            if (sep <= 0) {
                return null;
            }
            String user = raw.substring(0, sep).trim();
            String pass = raw.substring(sep + 1);
            if (user.isEmpty() || pass.isEmpty() || "ANONYMOUS".equalsIgnoreCase(user)) {
                return null;
            }

            // 1. Check configured ONOS controller credentials from environment (never hardcoded)
            String envUser = envTrim("ONOS_USERNAME");
            String envPass = envTrim("ONOS_PASSWORD");
            if (!envUser.isEmpty() && !envPass.isEmpty()
                    && constantTimeEquals(envUser, user)
                    && constantTimeEquals(envPass, pass)) {
                OperatorRole onosRole = parseExactRole(envTrim("SENTINEL_ONOS_PRINCIPAL_ROLE"));
                return new VerifiedIdentity(user, onosRole != null ? onosRole : OperatorRole.SECURITY_ADMIN);
            }

            // 2. Check configured SENTINEL_OPERATOR_USERS_JSON if present
            String usersJson = envTrim("SENTINEL_OPERATOR_USERS_JSON");
            if (!usersJson.isEmpty()) {
                JsonNode root = MAPPER.readTree(usersJson);
                if (root.isObject() && root.has(user)) {
                    JsonNode entry = root.get(user);
                    if (verifyUserNodePassword(pass, entry)) {
                        OperatorRole r = parseExactRole(entry.path("role").asText(""));
                        if (r != null) {
                            return new VerifiedIdentity(user, r);
                        }
                    }
                } else if (root.isArray()) {
                    for (JsonNode entry : root) {
                        if (user.equals(entry.path("username").asText("").trim()) && verifyUserNodePassword(pass, entry)) {
                            OperatorRole r = parseExactRole(entry.path("role").asText(""));
                            if (r != null) {
                                return new VerifiedIdentity(user, r);
                            }
                        }
                    }
                }
            }
        } catch (Exception e) {
            log.debug("[AuthenticationFilter] Failed validating BasicAuth header: {}", e.getMessage());
        }
        return null;
    }

    private static boolean verifyUserNodePassword(String plainPass, JsonNode entry) {
        if (entry == null || !entry.isObject() || plainPass == null || plainPass.isEmpty()) {
            return false;
        }
        String sha = entry.path("password_sha256").asText("").trim().toLowerCase(Locale.ROOT);
        if (!sha.isEmpty()) {
            try {
                MessageDigest md = MessageDigest.getInstance("SHA-256");
                byte[] digest = md.digest(plainPass.getBytes(StandardCharsets.UTF_8));
                StringBuilder hex = new StringBuilder();
                for (byte b : digest) {
                    hex.append(String.format("%02x", b));
                }
                return constantTimeEquals(hex.toString(), sha);
            } catch (Exception e) {
                return false;
            }
        }
        String expected = entry.path("password").asText("");
        return !expected.isEmpty() && constantTimeEquals(plainPass, expected);
    }

    private static VerifiedIdentity verifyApiKey(String presentedKey) {
        if (presentedKey == null || presentedKey.isEmpty()) {
            return null;
        }
        String sysKey = envTrim("SENTINEL_SYSTEM_API_KEY");
        if (!sysKey.isEmpty() && constantTimeEquals(sysKey, presentedKey)) {
            return new VerifiedIdentity("sentinel-system", OperatorRole.SYSTEM);
        }
        for (String envName : new String[]{"SENTINEL_ONOS_API_KEYS_JSON", "SENTINEL_OPERATOR_KEYS_JSON"}) {
            String rawJson = envTrim(envName);
            if (rawJson.isEmpty()) continue;
            try {
                JsonNode root = MAPPER.readTree(rawJson);
                if (root.isObject()) {
                    java.util.Iterator<Map.Entry<String, JsonNode>> fields = root.fields();
                    while (fields.hasNext()) {
                        Map.Entry<String, JsonNode> e = fields.next();
                        if (constantTimeEquals(e.getKey(), presentedKey)) {
                            JsonNode meta = e.getValue();
                            if (meta.isTextual()) {
                                OperatorRole r = parseExactRole(meta.asText());
                                if (r != null) {
                                    return new VerifiedIdentity("key-" + r.name().toLowerCase(Locale.ROOT), r);
                                }
                            } else if (meta.isObject()) {
                                OperatorRole r = parseExactRole(meta.path("role").asText(""));
                                String op = meta.path("operator").asText("").trim();
                                if (r != null && !op.isEmpty()) {
                                    return new VerifiedIdentity(op, r);
                                }
                            }
                        }
                    }
                }
            } catch (Exception e) {
                log.warn("[AuthenticationFilter] Failed parsing {}: {}", envName, e.getMessage());
            }
        }
        return null;
    }

    /**
     * Verifies HMAC-SHA256 bridge token with format {@code base64url(payloadJson).base64url(sig)}
     * signed using {@code SENTINEL_ONOS_BRIDGE_SECRET} or {@code SENTINEL_AUTH_SECRET}.
     */
    public static VerifiedIdentity verifySignedOperatorToken(String token) {
        if (token == null || !token.contains(".")) {
            return null;
        }
        String secret = envTrim("SENTINEL_ONOS_BRIDGE_SECRET");
        if (secret.isEmpty()) {
            secret = envTrim("SENTINEL_AUTH_SECRET");
        }
        if (secret.isEmpty()) {
            return null;
        }
        try {
            String[] parts = token.split("\\.", 2);
            if (parts.length != 2) return null;
            String payloadB64 = parts[0];
            String sigB64 = parts[1];

            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] expectedSig = mac.doFinal(payloadB64.getBytes(StandardCharsets.US_ASCII));
            byte[] providedSig = Base64.getUrlDecoder().decode(sigB64);
            if (!MessageDigest.isEqual(expectedSig, providedSig)) {
                return null;
            }

            byte[] payloadBytes = Base64.getUrlDecoder().decode(payloadB64);
            JsonNode payload = MAPPER.readTree(new String(payloadBytes, StandardCharsets.UTF_8));
            String op = payload.path("sub").asText(payload.path("operator").asText("")).trim();
            OperatorRole role = parseExactRole(payload.path("role").asText(""));
            long exp = payload.path("exp").asLong(0L);
            long nowSec = System.currentTimeMillis() / 1000L;
            if (op.isEmpty() || "ANONYMOUS".equalsIgnoreCase(op) || role == null || exp <= nowSec) {
                return null;
            }
            return new VerifiedIdentity(op, role);
        } catch (Exception e) {
            return null;
        }
    }

    private static Map<String, OperatorRole> loadConfiguredUserRoles() {
        String raw = envTrim("SENTINEL_OPERATOR_USERS_JSON");
        if (raw.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<String, OperatorRole> roles = new HashMap<>();
        try {
            JsonNode root = MAPPER.readTree(raw);
            if (root.isObject()) {
                root.fields().forEachRemaining(e -> {
                    OperatorRole r = parseExactRole(e.getValue().path("role").asText(""));
                    if (r != null) roles.put(e.getKey(), r);
                });
            } else if (root.isArray()) {
                for (JsonNode entry : root) {
                    String u = entry.path("username").asText("").trim();
                    OperatorRole r = parseExactRole(entry.path("role").asText(""));
                    if (!u.isEmpty() && r != null) roles.put(u, r);
                }
            }
        } catch (Exception ignored) {
            return Collections.emptyMap();
        }
        return roles;
    }

    public static OperatorRole parseExactRole(String roleStr) {
        if (roleStr == null || roleStr.trim().isEmpty()) {
            return null;
        }
        try {
            return OperatorRole.valueOf(roleStr.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String envTrim(String name) {
        String v = System.getenv(name);
        if (v == null || v.trim().isEmpty()) {
            v = System.getProperty(name);
        }
        return v != null ? v.trim() : "";
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) return false;
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    private static void abortUnauthorized(ContainerRequestContext ctx, String code, String msg) {
        ctx.abortWith(Response.status(Response.Status.UNAUTHORIZED)
                .type(MediaType.APPLICATION_JSON)
                .entity("{\"errorCode\":\"" + code + "\",\"message\":\"" + msg + "\"}")
                .build());
    }

    private static void abortForbidden(ContainerRequestContext ctx, String code, String msg) {
        ctx.abortWith(Response.status(Response.Status.FORBIDDEN)
                .type(MediaType.APPLICATION_JSON)
                .entity("{\"errorCode\":\"" + code + "\",\"message\":\"" + msg + "\"}")
                .build());
    }
}
