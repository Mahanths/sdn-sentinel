package org.sdnsentinel.security.service.command;

import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandStatus;

import java.util.Objects;

/**
 * Immutable command representing an operator request to cancel an in-flight pre-install transaction (`Refinement 1`).
 */
public final class CancelTransactionCommand implements EnforcementCommand {

    private static final long serialVersionUID = 1L;

    private final String commandId;
    private final String idempotencyKey;
    private final String operator;
    private final String ticket;
    private final String reason;
    private final CommandTimestamps timestamps;
    private final CommandStatus status;
    private final String targetExecutionId;

    public CancelTransactionCommand(String commandId,
                                    String idempotencyKey,
                                    String operator,
                                    String ticket,
                                    String reason,
                                    CommandTimestamps timestamps,
                                    CommandStatus status,
                                    String targetExecutionId) {
        this.commandId = Objects.requireNonNull(commandId, "commandId cannot be null");
        this.idempotencyKey = Objects.requireNonNull(idempotencyKey, "idempotencyKey cannot be null");
        this.operator = operator != null ? operator : "system";
        this.ticket = ticket != null ? ticket : "NONE";
        this.reason = reason != null ? reason : "Operator cancellation";
        this.timestamps = timestamps != null ? timestamps : CommandTimestamps.initial();
        this.status = status != null ? status : CommandStatus.RECEIVED;
        this.targetExecutionId = Objects.requireNonNull(targetExecutionId, "targetExecutionId cannot be null");
    }

    @Override
    public String getCommandId() { return commandId; }

    @Override
    public String getIdempotencyKey() { return idempotencyKey; }

    @Override
    public String getOperator() { return operator; }

    @Override
    public String getTicket() { return ticket; }

    @Override
    public String getReason() { return reason; }

    @Override
    public CommandTimestamps getTimestamps() { return timestamps; }

    @Override
    public CommandStatus getStatus() { return status; }

    @Override
    public AuditType getAuditType() { return AuditType.TRANSACTION_CANCELLED; }

    public String getTargetExecutionId() { return targetExecutionId; }

    @Override
    public EnforcementCommand withStatus(CommandStatus newStatus, CommandTimestamps newTimestamps) {
        return new CancelTransactionCommand(
                this.commandId, this.idempotencyKey, this.operator, this.ticket, this.reason,
                newTimestamps != null ? newTimestamps : this.timestamps,
                newStatus != null ? newStatus : this.status,
                this.targetExecutionId
        );
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        CancelTransactionCommand that = (CancelTransactionCommand) o;
        return commandId.equals(that.commandId) &&
               idempotencyKey.equals(that.idempotencyKey) &&
               targetExecutionId.equals(that.targetExecutionId);
    }

    @Override
    public int hashCode() {
        return Objects.hash(commandId, idempotencyKey, targetExecutionId);
    }

    @Override
    public String toString() {
        return String.format("CancelTransactionCommand{cmd='%s', idemp='%s', target='%s', status=%s}",
                commandId, idempotencyKey, targetExecutionId, status);
    }
}
