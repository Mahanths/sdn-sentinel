package org.sdnsentinel.security.service.command;

import org.sdnsentinel.security.model.CommandStatus;

import java.io.Serializable;
import java.util.Objects;

/**
 * Immutable dispatch result returned by {@link org.sdnsentinel.security.service.EnforcementCommandBus#submit(EnforcementCommand)}.
 * Transports the independent command ID alongside the generated transaction execution ID and status.
 */
public final class CommandDispatchResult implements Serializable {

    private static final long serialVersionUID = 1L;

    private final boolean accepted;
    private final String commandId;
    private final String idempotencyKey;
    private final String executionId;
    private final CommandStatus status;
    private final String message;
    private final CommandTimestamps timestamps;

    public CommandDispatchResult(boolean accepted,
                                 String commandId,
                                 String idempotencyKey,
                                 String executionId,
                                 CommandStatus status,
                                 String message,
                                 CommandTimestamps timestamps) {
        this.accepted = accepted;
        this.commandId = Objects.requireNonNull(commandId, "commandId cannot be null");
        this.idempotencyKey = idempotencyKey != null ? idempotencyKey : "NONE";
        this.executionId = executionId != null ? executionId : "NONE";
        this.status = status != null ? status : CommandStatus.RECEIVED;
        this.message = message != null ? message : "";
        this.timestamps = timestamps != null ? timestamps : CommandTimestamps.initial();
    }

    public static CommandDispatchResult accepted(String commandId, String idempotencyKey, String executionId, CommandStatus status, String message, CommandTimestamps timestamps) {
        return new CommandDispatchResult(true, commandId, idempotencyKey, executionId, status, message, timestamps);
    }

    public static CommandDispatchResult dispatched(String commandId, String executionId, String idempotencyKey, String message) {
        return new CommandDispatchResult(true, commandId, idempotencyKey, executionId, CommandStatus.DISPATCHED, message, CommandTimestamps.initial());
    }

    public static CommandDispatchResult duplicate(String commandId, String executionId, String idempotencyKey, String message) {
        return new CommandDispatchResult(true, commandId, idempotencyKey, executionId, CommandStatus.DUPLICATE, message, CommandTimestamps.initial());
    }

    public static CommandDispatchResult rejected(String commandId, String idempotencyKey, String message, CommandTimestamps timestamps) {
        return new CommandDispatchResult(false, commandId, idempotencyKey, "NONE", CommandStatus.REJECTED, message, timestamps);
    }

    public static CommandDispatchResult rejected(String commandId, String idempotencyKey, String message) {
        return new CommandDispatchResult(false, commandId, idempotencyKey, "NONE", CommandStatus.REJECTED, message, CommandTimestamps.initial());
    }

    public boolean isAccepted() { return accepted; }
    public String getCommandId() { return commandId; }
    public String getIdempotencyKey() { return idempotencyKey; }
    public String getExecutionId() { return executionId; }
    public CommandStatus getStatus() { return status; }
    public String getMessage() { return message; }
    public CommandTimestamps getTimestamps() { return timestamps; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        CommandDispatchResult that = (CommandDispatchResult) o;
        return accepted == that.accepted &&
               commandId.equals(that.commandId) &&
               executionId.equals(that.executionId) &&
               status == that.status;
    }

    @Override
    public int hashCode() {
        return Objects.hash(accepted, commandId, executionId, status);
    }

    @Override
    public String toString() {
        return String.format("CommandDispatchResult{accepted=%b, cmd='%s', exec='%s', status=%s, msg='%s'}",
                accepted, commandId, executionId, status, message);
    }
}
