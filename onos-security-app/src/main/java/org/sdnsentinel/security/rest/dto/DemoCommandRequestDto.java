package org.sdnsentinel.security.rest.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Data Transfer Object (`Sub-Slice 6.5`) for demonstration scenario trigger requests (`POST /command/demo/{id}`).
 */
public class DemoCommandRequestDto {

    @JsonProperty("commandId")
    private String commandId;

    @JsonProperty("idempotencyKey")
    private String idempotencyKey;

    @JsonProperty("operator")
    private String operator;

    @JsonProperty("ticket")
    private String ticket;

    @JsonProperty("scenarioName")
    private String scenarioName;

    @JsonProperty("operatorRole")
    private String operatorRole;

    public DemoCommandRequestDto() {}

    public String getCommandId() { return commandId; }
    public void setCommandId(String commandId) { this.commandId = commandId; }

    public String getIdempotencyKey() { return idempotencyKey; }
    public void setIdempotencyKey(String idempotencyKey) { this.idempotencyKey = idempotencyKey; }

    public String getOperator() { return operator; }
    public void setOperator(String operator) { this.operator = operator; }

    public String getTicket() { return ticket; }
    public void setTicket(String ticket) { this.ticket = ticket; }

    public String getScenarioName() { return scenarioName; }
    public void setScenarioName(String scenarioName) { this.scenarioName = scenarioName; }

    public String getOperatorRole() { return operatorRole; }
    public void setOperatorRole(String operatorRole) { this.operatorRole = operatorRole; }
}
