package org.sdnsentinel.security.validation;

import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.OperatorRole;
import org.sdnsentinel.security.service.command.EnforcementCommand;
import org.sdnsentinel.security.service.command.ManualEnforcementCommand;
import org.sdnsentinel.security.service.command.RunDemoScenarioCommand;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Pre-execution authorization validator (`Sub-Slice 6.4A` & `Rule 14`).
 * Verifies operator ticket integrity (`ERR_AUTH_001`) and role-based access permissions (`ERR_AUTH_002`)
 * before commands are admitted to the {@link org.sdnsentinel.security.service.EnforcementCommandBus}.
 */
public final class AuthorizationValidator {

    private static final Logger log = LoggerFactory.getLogger(AuthorizationValidator.class);

    private static final java.util.regex.Pattern VALID_TICKET_PATTERN =
            java.util.regex.Pattern.compile("^[A-Za-z0-9._:/-]{2,64}$");

    private AuthorizationValidator() {}

    /**
     * Validates whether an operator possesses a valid identity and non-empty ticket token.
     * Rejects placeholder, AUTO-, null/none/n/a/undefined, and malformed tickets (`ERR_AUTH_001`).
     */
    public static AuthorizationResult authorizeTicket(String operator, String ticketToken, OperatorRole assignedRole) {
        if (operator == null || operator.trim().isEmpty() || "ANONYMOUS".equalsIgnoreCase(operator.trim())) {
            log.warn("[AuthorizationValidator] Rejected anonymous or null operator identity");
            return AuthorizationResult.unauthorizedTicket(operator);
        }
        String cleanTicket = ticketToken != null ? ticketToken.trim() : "";
        String upperTicket = cleanTicket.toUpperCase(java.util.Locale.ROOT);
        String lowerTicket = cleanTicket.toLowerCase(java.util.Locale.ROOT);
        if (cleanTicket.isEmpty()
                || upperTicket.startsWith("AUTO-")
                || "none".equals(lowerTicket)
                || "null".equals(lowerTicket)
                || "n/a".equals(lowerTicket)
                || "undefined".equals(lowerTicket)
                || !VALID_TICKET_PATTERN.matcher(cleanTicket).matches()) {
            log.warn("[AuthorizationValidator] Rejected invalid/auto/missing ticket token for operator: {}", operator);
            return AuthorizationResult.unauthorizedTicket(operator);
        }
        if (upperTicket.startsWith("SYS-ML-") && assignedRole != OperatorRole.SYSTEM) {
            log.warn("[AuthorizationValidator] Rejected SYS-ML ticket outside SYSTEM role for operator: {}", operator);
            return AuthorizationResult.unauthorizedTicket(operator);
        }
        if (assignedRole == null) {
            log.warn("[AuthorizationValidator] Rejected missing server-verified role for operator: {}", operator);
            return AuthorizationResult.insufficientRole(operator, OperatorRole.OPERATOR, "MISSING_VERIFIED_ROLE");
        }
        return AuthorizationResult.success(operator.trim(), assignedRole);
    }

    /**
     * Authorizes an operator role against a specific target action profile policy.
     *
     * @param operator operator username
     * @param role assigned operator role
     * @param profile target action profile
     * @return {@link AuthorizationResult} success or {@code ERR_AUTH_002}
     */
    public static AuthorizationResult authorizeActionProfile(String operator, OperatorRole role, ActionProfile profile) {
        if (operator == null || operator.trim().isEmpty()) {
            return AuthorizationResult.unauthorizedTicket(operator);
        }
        if (role == null) {
            return AuthorizationResult.insufficientRole(operator, OperatorRole.OPERATOR, "MISSING_VERIFIED_ROLE");
        }
        OperatorRole effectiveRole = role;
        if (!effectiveRole.canExecute(profile)) {
            log.warn("[AuthorizationValidator] Insufficient role privileges: Operator '{}' ({}) cannot execute profile {}",
                    operator, effectiveRole, profile);
            return AuthorizationResult.insufficientRole(operator, effectiveRole, profile != null ? profile.name() : "NULL_PROFILE");
        }
        return AuthorizationResult.success(operator, effectiveRole);
    }

    /**
     * Authorizes a complete enforcement command before dispatch.
     *
     * @param command target enforcement command
     * @param role operator role assigned to command's operator
     * @return {@link AuthorizationResult}
     */
    public static AuthorizationResult authorizeCommand(EnforcementCommand command, OperatorRole role) {
        if (command == null) {
            return AuthorizationResult.failure("ERR_AUTH_001", "Command cannot be null", "NULL");
        }
        String operator = command.getOperator();
        if (operator == null || operator.trim().isEmpty() || "ANONYMOUS".equalsIgnoreCase(operator.trim())) {
            return AuthorizationResult.unauthorizedTicket(operator);
        }
        if (role == null) {
            return AuthorizationResult.insufficientRole(operator, OperatorRole.OPERATOR, "MISSING_VERIFIED_ROLE");
        }
        OperatorRole effectiveRole = role;

        // Specific authorization checks for known command types
        if (command instanceof ManualEnforcementCommand) {
            ManualEnforcementCommand manualCmd = (ManualEnforcementCommand) command;
            ActionProfile profile = manualCmd.getActionProfile();
            return authorizeActionProfile(operator, effectiveRole, profile);
        } else if (command instanceof RunDemoScenarioCommand) {
            // Running demonstration scenarios requires SECURITY_ADMIN or SYSTEM privileges
            if (!effectiveRole.hasMinimumPrivilege(OperatorRole.SECURITY_ADMIN)) {
                log.warn("[AuthorizationValidator] Insufficient privileges for demo scenario: Operator '{}' ({}) must be SECURITY_ADMIN",
                        operator, effectiveRole);
                return AuthorizationResult.insufficientRole(operator, effectiveRole, "RUN_DEMO_SCENARIO");
            }
        }
        return AuthorizationResult.success(operator, effectiveRole);
    }
}
