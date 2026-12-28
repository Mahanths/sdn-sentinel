package org.sdnsentinel.security.service.command;

import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandStatus;
import org.sdnsentinel.security.model.MeterProfile;

import java.util.Objects;

/**
 * Immutable command representing an operator manual enforcement action (`Rule 4` & `Refinement 1`).
 * Transports target MAC, policy ID, action profile, and meter profile along with operator authorization milestones.
 */
public final class ManualEnforcementCommand implements EnforcementCommand {

    private static final long serialVersionUID = 1L;

    private final String commandId;
    private final String idempotencyKey;
    private final String operator;
    private final String ticket;
    private final String reason;
    private final CommandTimestamps timestamps;
    private final CommandStatus status;
    private final String hostMac;
    private final String policyId;
    private final ActionProfile actionProfile;
    private final MeterProfile meterProfile;
    private final Double trustScore;
    private final Integer customRateKbps;
    private final Boolean manualOverride;

    public ManualEnforcementCommand(String commandId,
                                    String idempotencyKey,
                                    String operator,
                                    String ticket,
                                    String reason,
                                    CommandTimestamps timestamps,
                                    CommandStatus status,
                                    String hostMac,
                                    String policyId,
                                    ActionProfile actionProfile,
                                    MeterProfile meterProfile,
                                    Double trustScore,
                                    Integer customRateKbps) {
        this(commandId, idempotencyKey, operator, ticket, reason, timestamps, status,
                hostMac, policyId, actionProfile, meterProfile, trustScore, customRateKbps, null);
    }

    public ManualEnforcementCommand(String commandId,
                                    String idempotencyKey,
                                    String operator,
                                    String ticket,
                                    String reason,
                                    CommandTimestamps timestamps,
                                    CommandStatus status,
                                    String hostMac,
                                    String policyId,
                                    ActionProfile actionProfile,
                                    MeterProfile meterProfile,
                                    Double trustScore,
                                    Integer customRateKbps,
                                    Boolean manualOverride) {
        this.commandId = Objects.requireNonNull(commandId, "commandId cannot be null");
        this.idempotencyKey = Objects.requireNonNull(idempotencyKey, "idempotencyKey cannot be null");
        this.operator = operator != null ? operator : "system";
        this.ticket = ticket != null ? ticket : "NONE";
        this.reason = reason != null ? reason : "Manual operator enforcement";
        this.timestamps = timestamps != null ? timestamps : CommandTimestamps.initial();
        this.status = status != null ? status : CommandStatus.RECEIVED;
        this.hostMac = Objects.requireNonNull(hostMac, "hostMac cannot be null");
        this.policyId = policyId != null ? policyId : "POLICY_MANUAL";
        this.actionProfile = actionProfile != null ? actionProfile : ActionProfile.ALLOW_NORMAL;
        this.meterProfile = meterProfile;
        this.trustScore = trustScore;
        this.customRateKbps = customRateKbps;
        this.manualOverride = manualOverride;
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
    public AuditType getAuditType() { return AuditType.MANUAL_REQUEST; }

    public String getHostMac() { return hostMac; }
    public String getPolicyId() { return policyId; }
    public ActionProfile getActionProfile() { return actionProfile; }
    public MeterProfile getMeterProfile() { return meterProfile; }
    public Double getTrustScore() { return trustScore; }
    public Integer getCustomRateKbps() { return customRateKbps; }
    public Boolean getManualOverride() { return manualOverride; }

    @Override
    public EnforcementCommand withStatus(CommandStatus newStatus, CommandTimestamps newTimestamps) {
        return new ManualEnforcementCommand(
                this.commandId, this.idempotencyKey, this.operator, this.ticket, this.reason,
                newTimestamps != null ? newTimestamps : this.timestamps,
                newStatus != null ? newStatus : this.status,
                this.hostMac, this.policyId, this.actionProfile, this.meterProfile,
                this.trustScore, this.customRateKbps, this.manualOverride
        );
    }

    @Override
    public boolean validate() {
        return EnforcementCommand.super.validate() &&
               hostMac != null && !hostMac.trim().isEmpty() &&
               policyId != null && !policyId.trim().isEmpty();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ManualEnforcementCommand that = (ManualEnforcementCommand) o;
        return commandId.equals(that.commandId) &&
               idempotencyKey.equals(that.idempotencyKey) &&
               status == that.status &&
               hostMac.equals(that.hostMac);
    }

    @Override
    public int hashCode() {
        return Objects.hash(commandId, idempotencyKey, status, hostMac);
    }

    @Override
    public String toString() {
        return String.format("ManualEnforcementCommand{cmd='%s', idemp='%s', mac='%s', policy='%s', action=%s, status=%s}",
                commandId, idempotencyKey, hostMac, policyId, actionProfile, status);
    }
}
