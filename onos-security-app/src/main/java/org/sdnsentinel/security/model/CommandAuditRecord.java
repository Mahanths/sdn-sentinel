package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable audit entry tracking every command submitted to or validated by the system (`Refinement 1 & 4`).
 * Persisted by {@link org.sdnsentinel.security.service.AuditService} inside {@link org.sdnsentinel.security.service.EnforcementRepository}.
 */
public final class CommandAuditRecord implements Serializable {

    private static final long serialVersionUID = 1L;

    private final String commandId;
    private final String idempotencyKey;
    private final String executionId;
    private final AuditType auditType;
    private final String operator;
    private final String ticket;
    private final String reason;
    private final CommandStatus status;
    private final long timestamp;
    private final String details;

    public CommandAuditRecord(String commandId,
                              String idempotencyKey,
                              String executionId,
                              AuditType auditType,
                              String operator,
                              String ticket,
                              String reason,
                              CommandStatus status,
                              long timestamp,
                              String details) {
        this.commandId = Objects.requireNonNull(commandId, "commandId cannot be null");
        this.idempotencyKey = idempotencyKey != null ? idempotencyKey : "NONE";
        this.executionId = executionId != null ? executionId : "NONE";
        this.auditType = Objects.requireNonNull(auditType, "auditType cannot be null");
        this.operator = operator != null ? operator : "system";
        this.ticket = ticket != null ? ticket : "NONE";
        this.reason = reason != null ? reason : "Normal audit";
        this.status = status != null ? status : CommandStatus.RECEIVED;
        this.timestamp = timestamp > 0 ? timestamp : System.currentTimeMillis();
        this.details = details != null ? details : "";
    }

    public static CommandAuditRecord of(String commandId,
                                        String idempotencyKey,
                                        String executionId,
                                        AuditType auditType,
                                        String operator,
                                        String ticket,
                                        String reason,
                                        CommandStatus status,
                                        String details) {
        return new CommandAuditRecord(commandId, idempotencyKey, executionId, auditType, operator, ticket, reason, status, System.currentTimeMillis(), details);
    }

    public String getCommandId() { return commandId; }
    public String getIdempotencyKey() { return idempotencyKey; }
    public String getExecutionId() { return executionId; }
    public AuditType getAuditType() { return auditType; }
    public String getOperator() { return operator; }
    public String getTicket() { return ticket; }
    public String getReason() { return reason; }
    public CommandStatus getStatus() { return status; }
    public long getTimestamp() { return timestamp; }
    public String getDetails() { return details; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        CommandAuditRecord that = (CommandAuditRecord) o;
        return timestamp == that.timestamp &&
               commandId.equals(that.commandId) &&
               auditType == that.auditType &&
               status == that.status;
    }

    @Override
    public int hashCode() {
        return Objects.hash(commandId, auditType, status, timestamp);
    }

    @Override
    public String toString() {
        return String.format("CommandAuditRecord{cmd='%s', exec='%s', type=%s, operator='%s', status=%s}",
                commandId, executionId, auditType, operator, status);
    }
}
