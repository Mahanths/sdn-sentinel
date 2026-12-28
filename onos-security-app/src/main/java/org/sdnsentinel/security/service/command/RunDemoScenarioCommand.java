package org.sdnsentinel.security.service.command;

import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandStatus;

import java.util.Objects;

/**
 * Immutable command representing an operator request to run a deterministic demonstration scenario (`Refinement 1`).
 */
public final class RunDemoScenarioCommand implements EnforcementCommand {

    private static final long serialVersionUID = 1L;

    private final String commandId;
    private final String idempotencyKey;
    private final String operator;
    private final String ticket;
    private final String reason;
    private final CommandTimestamps timestamps;
    private final CommandStatus status;
    private final String scenarioName;

    public RunDemoScenarioCommand(String commandId,
                                  String idempotencyKey,
                                  String operator,
                                  String ticket,
                                  String reason,
                                  CommandTimestamps timestamps,
                                  CommandStatus status,
                                  String scenarioName) {
        this.commandId = Objects.requireNonNull(commandId, "commandId cannot be null");
        this.idempotencyKey = Objects.requireNonNull(idempotencyKey, "idempotencyKey cannot be null");
        this.operator = operator != null ? operator : "system";
        this.ticket = ticket != null ? ticket : "DEMO";
        this.reason = reason != null ? reason : "Run demonstration scenario: " + scenarioName;
        this.timestamps = timestamps != null ? timestamps : CommandTimestamps.initial();
        this.status = status != null ? status : CommandStatus.RECEIVED;
        this.scenarioName = Objects.requireNonNull(scenarioName, "scenarioName cannot be null");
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
    public AuditType getAuditType() { return AuditType.DEMO_STARTED; }

    public String getScenarioName() { return scenarioName; }

    @Override
    public EnforcementCommand withStatus(CommandStatus newStatus, CommandTimestamps newTimestamps) {
        return new RunDemoScenarioCommand(
                this.commandId, this.idempotencyKey, this.operator, this.ticket, this.reason,
                newTimestamps != null ? newTimestamps : this.timestamps,
                newStatus != null ? newStatus : this.status,
                this.scenarioName
        );
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        RunDemoScenarioCommand that = (RunDemoScenarioCommand) o;
        return commandId.equals(that.commandId) &&
               idempotencyKey.equals(that.idempotencyKey) &&
               scenarioName.equals(that.scenarioName);
    }

    @Override
    public int hashCode() {
        return Objects.hash(commandId, idempotencyKey, scenarioName);
    }

    @Override
    public String toString() {
        return String.format("RunDemoScenarioCommand{cmd='%s', idemp='%s', scenario='%s', status=%s}",
                commandId, idempotencyKey, scenarioName, status);
    }
}
