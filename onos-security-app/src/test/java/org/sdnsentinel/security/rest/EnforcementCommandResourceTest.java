package org.sdnsentinel.security.rest;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.model.CommandContext;
import org.sdnsentinel.security.model.CommandStatus;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.OperatorRole;
import org.sdnsentinel.security.service.EnforcementCommandBus;
import org.sdnsentinel.security.service.command.CommandDispatchResult;
import org.sdnsentinel.security.service.command.EnforcementCommand;

import javax.ws.rs.core.Response;
import javax.ws.rs.core.SecurityContext;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.Principal;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests for {@link EnforcementCommandResource} verifying REST -> Authorization -> CommandBus wiring (`Sub-Slice 6.5`).
 * Proves that unauthorized requests (`ERR_AUTH_001`, `ERR_AUTH_002`) are rejected before command bus dispatch (`Rule 7`).
 */
public class EnforcementCommandResourceTest {

    private EnforcementCommandResource resource;
    private MockCommandBus mockBus;
    private final ObjectMapper mapper = new ObjectMapper();

    private static class MockCommandBus implements EnforcementCommandBus {
        int dispatchCount = 0;
        EnforcementCommand lastDispatchedCommand;
        CommandContext lastDispatchedContext;

        @Override
        public String submitCommand(HostSecurityRecord host, PolicyDecision decision, String correlationId) {
            return "TX-100";
        }

        @Override
        public boolean dispatchContext(EnforcementContext context) {
            return true;
        }

        @Override
        public boolean isDuplicateCommand(String mac, String policyId) {
            return false;
        }

        @Override
        public EnforcementContext getContext(String executionId) {
            return null;
        }

        @Override
        public int retryPendingCommands() {
            return 0;
        }

        @Override
        public CommandDispatchResult dispatch(EnforcementCommand command) {
            this.dispatchCount++;
            this.lastDispatchedCommand = command;
            return CommandDispatchResult.dispatched(command.getCommandId(), "EXEC-123", command.getIdempotencyKey(), "Dispatched via mock bus");
        }

        @Override
        public CommandDispatchResult dispatchWithContext(EnforcementCommand command, CommandContext context) {
            this.dispatchCount++;
            this.lastDispatchedCommand = command;
            this.lastDispatchedContext = context;
            return CommandDispatchResult.dispatched(command.getCommandId(), "EXEC-CTX-123", command.getIdempotencyKey(), "Dispatched with context via mock bus");
        }
    }

    @Before
    public void setUp() throws Exception {
        mockBus = new MockCommandBus();
        resource = createResourceWithRole("admin", OperatorRole.SECURITY_ADMIN);
    }

    private EnforcementCommandResource createResourceWithRole(String operator, OperatorRole role) throws Exception {
        EnforcementCommandResource res = new EnforcementCommandResource() {
            @Override
            @SuppressWarnings("unchecked")
            public <T> T get(Class<T> serviceClass) {
                if (serviceClass == EnforcementCommandBus.class) {
                    return (T) mockBus;
                }
                return null;
            }
        };
        if (role != null) {
            SecurityContext sc = new SecurityContext() {
                @Override public Principal getUserPrincipal() { return () -> operator; }
                @Override public boolean isUserInRole(String r) { return role.name().equals(r); }
                @Override public boolean isSecure() { return true; }
                @Override public String getAuthenticationScheme() { return "SENTINEL_TEST"; }
            };
            Field f = EnforcementCommandResource.class.getDeclaredField("securityContext");
            f.setAccessible(true);
            f.set(res, sc);
        }
        return res;
    }

    @Test
    public void testSubmitManualCommandUnauthenticatedReturns401Unauthorized() throws Exception {
        EnforcementCommandResource unauthRes = createResourceWithRole(null, null);
        String json = "{" +
                "\"commandId\": \"CMD-100\"," +
                "\"operator\": \"admin\"," +
                "\"ticket\": \"TICKET-SEC-001\"," +
                "\"operatorRole\": \"SECURITY_ADMIN\"," +
                "\"actionProfile\": \"HARD_BLOCK\"," +
                "\"hostMac\": \"00:11:22:33:44:55\"," +
                "\"policyId\": \"POL-BLOCK\"" +
                "}";
        Response resp = unauthRes.submitManualCommand(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)));
        assertEquals(401, resp.getStatus());
        assertEquals(0, mockBus.dispatchCount);
    }

    @Test
    public void testSubmitManualCommandSuccess() throws Exception {
        String json = "{" +
                "\"commandId\": \"CMD-101\"," +
                "\"operator\": \"admin\"," +
                "\"ticket\": \"TICKET-SEC-001\"," +
                "\"operatorRole\": \"SECURITY_ADMIN\"," +
                "\"actionProfile\": \"HARD_BLOCK\"," +
                "\"hostMac\": \"00:11:22:33:44:55\"," +
                "\"policyId\": \"POL-BLOCK\"" +
                "}";

        InputStream stream = new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8));
        Response resp = resource.submitManualCommand(stream);

        assertEquals("Valid command must be accepted (202)", 202, resp.getStatus());
        assertEquals("Command bus dispatch must be invoked exactly once", 1, mockBus.dispatchCount);
        assertNotNull(mockBus.lastDispatchedCommand);
        assertEquals("CMD-101", mockBus.lastDispatchedCommand.getCommandId());
    }

    @Test
    public void testSubmitManualCommandMissingTicketReturns403Forbidden() throws Exception {
        String json = "{" +
                "\"commandId\": \"CMD-102\"," +
                "\"operator\": \"admin\"," +
                "\"ticket\": \"\"," + // empty ticket -> ERR_AUTH_001
                "\"operatorRole\": \"SECURITY_ADMIN\"," +
                "\"actionProfile\": \"RATE_LIMIT_LOW\"," +
                "\"hostMac\": \"00:11:22:33:44:55\"," +
                "\"policyId\": \"POL-LIMIT\"" +
                "}";

        InputStream stream = new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8));
        Response resp = resource.submitManualCommand(stream);

        assertEquals("Missing ticket must return 403 Forbidden", 403, resp.getStatus());
        assertEquals("Command bus must NOT be called when authorization fails", 0, mockBus.dispatchCount);

        ObjectNode node = (ObjectNode) resp.getEntity();
        assertEquals("ERR_AUTH_001", node.get("errorCode").asText());
    }

    @Test
    public void testSubmitManualCommandInsufficientRoleReturns403Forbidden() throws Exception {
        EnforcementCommandResource opResource = createResourceWithRole("operator_user", OperatorRole.OPERATOR);
        String json = "{" +
                "\"commandId\": \"CMD-103\"," +
                "\"operator\": \"operator_user\"," +
                "\"ticket\": \"TICKET-VALID\"," +
                "\"operatorRole\": \"OPERATOR\"," +
                "\"actionProfile\": \"HARD_BLOCK\"," + // OPERATOR cannot execute HARD_BLOCK -> ERR_AUTH_002
                "\"hostMac\": \"00:11:22:33:44:55\"," +
                "\"policyId\": \"POL-BLOCK\"" +
                "}";

        InputStream stream = new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8));
        Response resp = opResource.submitManualCommand(stream);

        assertEquals("Insufficient role must return 403 Forbidden", 403, resp.getStatus());
        assertEquals("Command bus must NOT be called on insufficient role", 0, mockBus.dispatchCount);

        ObjectNode node = (ObjectNode) resp.getEntity();
        assertEquals("ERR_AUTH_002", node.get("errorCode").asText());
    }

    @Test
    public void testCancelCommandSuccess() throws Exception {
        String json = "{" +
                "\"operator\": \"admin\"," +
                "\"ticket\": \"TICKET-CANCEL-1\"," +
                "\"operatorRole\": \"SECURITY_ADMIN\"," +
                "\"reason\": \"Incident resolved\"" +
                "}";

        InputStream stream = new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8));
        Response resp = resource.cancelCommand("TX-999", stream);

        assertEquals(202, resp.getStatus());
        assertEquals(1, mockBus.dispatchCount);
        assertNotNull(mockBus.lastDispatchedCommand);
    }

    @Test
    public void testRunDemoCommandSuccess() throws Exception {
        String json = "{" +
                "\"operator\": \"admin\"," +
                "\"ticket\": \"TICKET-DEMO-1\"," +
                "\"operatorRole\": \"SECURITY_ADMIN\"" +
                "}";

        InputStream stream = new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8));
        Response resp = resource.runDemoCommand("PORT_SCAN", stream);

        assertEquals(202, resp.getStatus());
        assertEquals(1, mockBus.dispatchCount);
        assertNotNull(mockBus.lastDispatchedCommand);
    }

    @Test
    public void testRunDemoCommandUnauthorizedRoleReturns403() throws Exception {
        EnforcementCommandResource opResource = createResourceWithRole("standard_op", OperatorRole.OPERATOR);
        String json = "{" +
                "\"operator\": \"standard_op\"," +
                "\"ticket\": \"TICKET-DEMO-2\"," +
                "\"operatorRole\": \"OPERATOR\"" + // OPERATOR cannot trigger demos
                "}";

        InputStream stream = new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8));
        Response resp = opResource.runDemoCommand("PORT_SCAN", stream);

        assertEquals(403, resp.getStatus());
        assertEquals(0, mockBus.dispatchCount);

        ObjectNode node = (ObjectNode) resp.getEntity();
        assertEquals("ERR_AUTH_002", node.get("errorCode").asText());
    }
}
