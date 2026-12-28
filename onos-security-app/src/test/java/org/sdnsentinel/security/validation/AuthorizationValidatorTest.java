package org.sdnsentinel.security.validation;

import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.OperatorRole;
import org.sdnsentinel.security.service.command.EnforcementCommand;
import org.sdnsentinel.security.service.command.ManualEnforcementCommand;
import org.sdnsentinel.security.service.command.RunDemoScenarioCommand;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link AuthorizationValidator} RBAC rules (`Sub-Slice 6.4A` & `ERROR_CODE_REGISTRY.md`).
 */
public class AuthorizationValidatorTest {

    @Test
    public void testValidTicketAndRoleSuccess() {
        AuthorizationResult result = AuthorizationValidator.authorizeTicket("alice", "TICKET-TOKEN-101", OperatorRole.OPERATOR);
        assertTrue("Valid ticket must authorize cleanly", result.isAuthorized());
        assertEquals("SUCCESS", result.getErrorCode());
        assertEquals("alice", result.getOperator());
        assertEquals(OperatorRole.OPERATOR, result.getRole());
    }

    @Test
    public void testMissingOrExpiredTicketReturnsErrAuth001() {
        AuthorizationResult nullOperator = AuthorizationValidator.authorizeTicket(null, "TICKET-TOKEN-101", OperatorRole.OPERATOR);
        assertFalse(nullOperator.isAuthorized());
        assertEquals("ERR_AUTH_001", nullOperator.getErrorCode());

        AuthorizationResult emptyTicket = AuthorizationValidator.authorizeTicket("alice", "   ", OperatorRole.OPERATOR);
        assertFalse(emptyTicket.isAuthorized());
        assertEquals("ERR_AUTH_001", emptyTicket.getErrorCode());

        AuthorizationResult anonymous = AuthorizationValidator.authorizeTicket("ANONYMOUS", "TICKET-TOKEN-101", OperatorRole.OPERATOR);
        assertFalse(anonymous.isAuthorized());
        assertEquals("ERR_AUTH_001", anonymous.getErrorCode());
    }

    @Test
    public void testOperatorCannotExecuteHardBlockErrAuth002() {
        AuthorizationResult result = AuthorizationValidator.authorizeActionProfile("alice", OperatorRole.OPERATOR, ActionProfile.HARD_BLOCK);
        assertFalse("OPERATOR role must not execute HARD_BLOCK action profile", result.isAuthorized());
        assertEquals("ERR_AUTH_002", result.getErrorCode());
        assertEquals(OperatorRole.OPERATOR, result.getRole());
    }

    @Test
    public void testSecurityAdminCanExecuteHardBlock() {
        AuthorizationResult result = AuthorizationValidator.authorizeActionProfile("admin", OperatorRole.SECURITY_ADMIN, ActionProfile.HARD_BLOCK);
        assertTrue("SECURITY_ADMIN must execute HARD_BLOCK cleanly", result.isAuthorized());
        assertEquals("SUCCESS", result.getErrorCode());
    }

    @Test
    public void testOperatorCannotRunDemoScenarioErrAuth002() {
        EnforcementCommand demoCmd = new RunDemoScenarioCommand("CMD-201", "IDEMP-201", "alice", "INC-001", "Demo test", null, null, "PORT_SCAN");
        AuthorizationResult result = AuthorizationValidator.authorizeCommand(demoCmd, OperatorRole.OPERATOR);
        assertFalse("OPERATOR cannot run demo scenarios", result.isAuthorized());
        assertEquals("ERR_AUTH_002", result.getErrorCode());
    }

    @Test
    public void testSecurityAdminCanRunDemoScenario() {
        EnforcementCommand demoCmd = new RunDemoScenarioCommand("CMD-202", "IDEMP-202", "admin", "CHG-102", "Demo test", null, null, "PORT_SCAN");
        AuthorizationResult result = AuthorizationValidator.authorizeCommand(demoCmd, OperatorRole.SECURITY_ADMIN);
        assertTrue("SECURITY_ADMIN can run demo scenarios", result.isAuthorized());
        assertEquals("SUCCESS", result.getErrorCode());
    }

    @Test
    public void testManualCommandAuthorizationByRole() {
        EnforcementCommand quarantineCmd = new ManualEnforcementCommand("CMD-301", "IDEMP-301", "alice", "INC-100", "Incident response", null, null, "00:11:22:33:44:55", "POL-1", ActionProfile.QUARANTINE, null, 0.0, null);
        AuthorizationResult result1 = AuthorizationValidator.authorizeCommand(quarantineCmd, OperatorRole.OPERATOR);
        assertTrue("OPERATOR can execute quarantine command", result1.isAuthorized());

        EnforcementCommand hardBlockCmd = new ManualEnforcementCommand("CMD-302", "IDEMP-302", "alice", "INC-101", "Incident response", null, null, "00:11:22:33:44:55", "POL-2", ActionProfile.HARD_BLOCK, null, 0.0, null);
        AuthorizationResult result2 = AuthorizationValidator.authorizeCommand(hardBlockCmd, OperatorRole.OPERATOR);
        assertFalse("OPERATOR cannot execute hard block command", result2.isAuthorized());
        assertEquals("ERR_AUTH_002", result2.getErrorCode());
    }
}
