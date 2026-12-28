package org.sdnsentinel.security.validation;

import org.sdnsentinel.security.model.OperatorRole;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable diagnostic result envelope for operator role authorization (`Sub-Slice 6.4A` & `ERROR_CODE_REGISTRY.md`).
 * Returns explicit error codes (`ERR_AUTH_001`, `ERR_AUTH_002`) upon authorization failures.
 */
public final class AuthorizationResult implements Serializable {

    private static final long serialVersionUID = 1L;

    private final boolean authorized;
    private final String errorCode;
    private final String message;
    private final String operator;
    private final OperatorRole role;

    private AuthorizationResult(boolean authorized, String errorCode, String message, String operator, OperatorRole role) {
        this.authorized = authorized;
        this.errorCode = errorCode != null ? errorCode : (authorized ? "SUCCESS" : "ERR_AUTH_001");
        this.message = message != null ? message : (authorized ? "Operator authorized successfully" : "Authorization failed");
        this.operator = operator != null ? operator : "ANONYMOUS";
        this.role = role != null ? role : OperatorRole.OPERATOR;
    }

    public static AuthorizationResult success(String operator, OperatorRole role) {
        return new AuthorizationResult(true, "SUCCESS", "Operator '" + operator + "' authorized with role " + role, operator, role);
    }

    public static AuthorizationResult failure(String errorCode, String message, String operator) {
        return new AuthorizationResult(false, errorCode, message, operator, null);
    }

    public static AuthorizationResult unauthorizedTicket(String operator) {
        return failure("ERR_AUTH_001", "Missing, invalid, or expired operator authorization ticket or identity", operator);
    }

    public static AuthorizationResult insufficientRole(String operator, OperatorRole currentRole, String requiredAction) {
        String msg = String.format("Operator '%s' with role %s possesses insufficient privileges for action '%s'",
                operator, currentRole != null ? currentRole : "ANONYMOUS", requiredAction);
        return new AuthorizationResult(false, "ERR_AUTH_002", msg, operator, currentRole);
    }

    public boolean isAuthorized() {
        return authorized;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public String getMessage() {
        return message;
    }

    public String getOperator() {
        return operator;
    }

    public OperatorRole getRole() {
        return role;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        AuthorizationResult that = (AuthorizationResult) o;
        return authorized == that.authorized &&
               errorCode.equals(that.errorCode) &&
               message.equals(that.message) &&
               operator.equals(that.operator) &&
               role == that.role;
    }

    @Override
    public int hashCode() {
        return Objects.hash(authorized, errorCode, message, operator, role);
    }

    @Override
    public String toString() {
        return String.format("AuthorizationResult{authorized=%b, code='%s', msg='%s', operator='%s', role=%s}",
                authorized, errorCode, message, operator, role);
    }
}
