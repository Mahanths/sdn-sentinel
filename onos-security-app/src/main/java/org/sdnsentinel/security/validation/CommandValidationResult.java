package org.sdnsentinel.security.validation;

import java.io.Serializable;
import java.util.Objects;

/**
 * Structured validation result for {@link CommandValidator} (`Rule 7` & `Refinement 2`).
 * Provides comprehensive pre-execution diagnostics: error codes, severity, retry eligibility, and host lock status.
 */
public final class CommandValidationResult implements Serializable {

    private static final long serialVersionUID = 1L;

    private final boolean valid;
    private final String errorCode;
    private final String message;
    private final String severity;
    private final boolean retryable;
    private final boolean duplicate;
    private final boolean hostLocked;
    private final String invalidField;

    private CommandValidationResult(boolean valid, String errorCode, String message, String severity,
                                    boolean retryable, boolean duplicate, boolean hostLocked, String invalidField) {
        this.valid = valid;
        this.errorCode = errorCode != null ? errorCode : (valid ? "SUCCESS" : "ERR_VALIDATION");
        this.message = message != null ? message : (valid ? "Command passed all validation checks" : "Validation failed");
        this.severity = severity != null ? severity : (valid ? "INFO" : "ERROR");
        this.retryable = retryable;
        this.duplicate = duplicate;
        this.hostLocked = hostLocked;
        this.invalidField = invalidField != null ? invalidField : "NONE";
    }

    public static CommandValidationResult success() {
        return new CommandValidationResult(true, "SUCCESS", "Command passed all validation checks", "INFO", false, false, false, "NONE");
    }

    public static CommandValidationResult failure(String errorCode, String message, String invalidField) {
        return new CommandValidationResult(false, errorCode, message, "ERROR", false, false, false, invalidField);
    }

    public static CommandValidationResult skippedDuplicate(String executionId) {
        return new CommandValidationResult(false, "ERR_DUPLICATE_ID",
                "Idempotent skip: transaction already enqueued or executed for ID " + executionId,
                "INFO", false, true, false, "executionId");
    }

    public static CommandValidationResult hostLocked(String hostMac, String ownerExecutionId) {
        return new CommandValidationResult(false, "ERR_HOST_LOCKED",
                "Host MAC " + hostMac + " is currently locked by active execution " + ownerExecutionId,
                "WARNING", true, false, true, "hostMac");
    }

    public boolean isValid() { return valid; }
    public String getErrorCode() { return errorCode; }
    public String getMessage() { return message; }
    public String getSeverity() { return severity; }
    public boolean isRetryable() { return retryable; }
    public boolean isDuplicate() { return duplicate; }
    public boolean isHostLocked() { return hostLocked; }
    public String getInvalidField() { return invalidField; }
    public boolean isSkippedDuplicate() { return duplicate; }
    public String getReason() { return message; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        CommandValidationResult that = (CommandValidationResult) o;
        return valid == that.valid &&
               retryable == that.retryable &&
               duplicate == that.duplicate &&
               hostLocked == that.hostLocked &&
               errorCode.equals(that.errorCode) &&
               message.equals(that.message) &&
               severity.equals(that.severity) &&
               invalidField.equals(that.invalidField);
    }

    @Override
    public int hashCode() {
        return Objects.hash(valid, errorCode, message, severity, retryable, duplicate, hostLocked, invalidField);
    }

    @Override
    public String toString() {
        return String.format("CommandValidationResult{valid=%b, code='%s', msg='%s', severity='%s', retryable=%b, dup=%b, locked=%b, field='%s'}",
                valid, errorCode, message, severity, retryable, duplicate, hostLocked, invalidField);
    }
}
