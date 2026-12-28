package org.sdnsentinel.security.rest.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

/**
 * Data Transfer Object (`Sub-Slice 6.5`) for manual operator enforcement command requests (`POST /command/manual`).
 */
public class ManualCommandRequestDto {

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

    @JsonProperty("actionProfile")
    private String actionProfile;

    @JsonProperty("meterProfile")
    private String meterProfile;

    @JsonProperty("hostMac")
    private String hostMac;

    @JsonProperty("policyId")
    private String policyId;

    @JsonProperty("commandChecksum")
    private String commandChecksum;

    @JsonProperty("operatorRole")
    private String operatorRole;

    @JsonProperty("trustScore")
    private Double trustScore;

    @JsonProperty("rateKbps")
    private Integer rateKbps;

    @JsonProperty("manualOverride")
    private Boolean manualOverride;

    public ManualCommandRequestDto() {}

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

    public String getActionProfile() { return actionProfile; }
    public void setActionProfile(String actionProfile) { this.actionProfile = actionProfile; }

    public String getMeterProfile() { return meterProfile; }
    public void setMeterProfile(String meterProfile) { this.meterProfile = meterProfile; }

    public String getHostMac() { return hostMac; }
    public void setHostMac(String hostMac) { this.hostMac = hostMac; }

    public String getPolicyId() { return policyId; }
    public void setPolicyId(String policyId) { this.policyId = policyId; }

    public String getCommandChecksum() { return commandChecksum; }
    public void setCommandChecksum(String commandChecksum) { this.commandChecksum = commandChecksum; }

    public String getOperatorRole() { return operatorRole; }
    public void setOperatorRole(String operatorRole) { this.operatorRole = operatorRole; }

    public Double getTrustScore() { return trustScore; }
    public void setTrustScore(Double trustScore) { this.trustScore = trustScore; }

    public Integer getRateKbps() { return rateKbps; }
    public void setRateKbps(Integer rateKbps) { this.rateKbps = rateKbps; }

    public Boolean getManualOverride() { return manualOverride; }
    public void setManualOverride(Boolean manualOverride) { this.manualOverride = manualOverride; }
}
