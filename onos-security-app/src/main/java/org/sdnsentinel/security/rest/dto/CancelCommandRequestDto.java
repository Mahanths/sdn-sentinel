package org.sdnsentinel.security.rest.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Data Transfer Object (`Sub-Slice 6.5`) for cancellation requests (`POST /command/cancel/{id}`).
 */
public class CancelCommandRequestDto {

    @JsonProperty("commandId")
    private String commandId;

    @JsonProperty("idempotencyKey")
    private String idempotencyKey;

    @JsonProperty("operator")
    private String operator;

    @JsonProperty("ticket")
    private String ticket;

    @JsonProperty("reason")
    private String reason;

    @JsonProperty("targetExecutionId")
    private String targetExecutionId;

    @JsonProperty("operatorRole")
    private String operatorRole;

    public CancelCommandRequestDto() {}

    public String getCommandId() { return commandId; }
    public void setCommandId(String commandId) { this.commandId = commandId; }

    public String getIdempotencyKey() { return idempotencyKey; }
    public void setIdempotencyKey(String idempotencyKey) { this.idempotencyKey = idempotencyKey; }

    public String getOperator() { return operator; }
    public void setOperator(String operator) { this.operator = operator; }

    public String getTicket() { return ticket; }
    public void setTicket(String ticket) { this.ticket = ticket; }

    public String getReason() { return reason; }
    public void setReason(String reason) { this.reason = reason; }

    public String getTargetExecutionId() { return targetExecutionId; }
    public void setTargetExecutionId(String targetExecutionId) { this.targetExecutionId = targetExecutionId; }

    public String getOperatorRole() { return operatorRole; }
    public void setOperatorRole(String operatorRole) { this.operatorRole = operatorRole; }
}
