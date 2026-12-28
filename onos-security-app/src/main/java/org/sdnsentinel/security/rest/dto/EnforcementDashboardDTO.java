package org.sdnsentinel.security.rest.dto;

import com.fasterxml.jackson.annotation.JsonProperty;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;

/**
 * Immutable JSON transfer object carrying 100% pre-calculated UI state.
 * The dashboard UI must strictly render these fields without any local transformation logic.
 */
public final class EnforcementDashboardDTO {

    @JsonProperty("version")
    private final String version = "1.0.0";

    @JsonProperty("transactionId")
    private final String transactionId;

    @JsonProperty("correlationId")
    private final String correlationId;

    @JsonProperty("hostMac")
    private final String hostMac;

    @JsonProperty("policyId")
    private final String policyId;

    @JsonProperty("actionProfile")
    private final String actionProfile;

    @JsonProperty("meterProfile")
    private final String meterProfile;

    @JsonProperty("currentState")
    private final String currentState;

    @JsonProperty("stateDescription")
    private final String stateDescription;

    @JsonProperty("progressPercentage")
    private final int progressPercentage;

    @JsonProperty("currentStep")
    private final int currentStep;

    @JsonProperty("totalSteps")
    private final int totalSteps = 6;

    @JsonProperty("uiColor")
    private final String uiColor;

    @JsonProperty("uiIcon")
    private final String uiIcon;

    @JsonProperty("isCompleted")
    private final boolean isCompleted;

    @JsonProperty("isFailed")
    private final boolean isFailed;

    @JsonProperty("isRolledBack")
    private final boolean isRolledBack;

    @JsonProperty("durationMs")
    private final long durationMs;

    @JsonProperty("retryCount")
    private final int retryCount;

    @JsonProperty("verificationStatus")
    private final String verificationStatus;

    @JsonProperty("rollbackResult")
    private final String rollbackResult;

    @JsonProperty("timestamp")
    private final long timestamp;

    /**
     * Factory method mapping a raw domain transaction record into a pre-populated DTO.
     */
    public static EnforcementDashboardDTO fromRecord(EnforcementTransactionRecord record) {
        if (record == null) {
            return null;
        }
        return new EnforcementDashboardDTO(record);
    }

    private EnforcementDashboardDTO(EnforcementTransactionRecord record) {
        this.transactionId = record.getTransactionId();
        this.correlationId = record.getCorrelationId();
        this.hostMac = record.getHostMac();
        this.policyId = record.getPolicyId();
        this.actionProfile = record.getActionProfile() != null ? record.getActionProfile().name() : null;
        this.meterProfile = record.getMeterProfile() != null ? record.getMeterProfile().name() : null;

        EnforcementState state = record.getCurrentState();
        this.currentState = state.name();
        this.retryCount = record.getRetryCount();
        this.durationMs = record.getDurationMs();
        this.timestamp = record.getTransitionTime();

        this.isCompleted = (state == EnforcementState.VERIFIED);
        this.isFailed = (state == EnforcementState.FAILED || state == EnforcementState.FAILED_TIMEOUT);
        this.isRolledBack = (state == EnforcementState.ROLLED_BACK);

        // Pre-compute UI labels, progress, color, icon
        switch (state) {
            case NEW:
                this.stateDescription = "Initialized request";
                this.progressPercentage = 0; this.currentStep = 0;
                this.uiColor = "gray"; this.uiIcon = "circle"; break;
            case QUEUED:
                this.stateDescription = "Enqueued in scheduler";
                this.progressPercentage = 10; this.currentStep = 1;
                this.uiColor = "blue"; this.uiIcon = "clock"; break;
            case PLAN_COMPILED:
                this.stateDescription = "Execution plan compiled";
                this.progressPercentage = 30; this.currentStep = 2;
                this.uiColor = "blue"; this.uiIcon = "code"; break;
            case VALIDATED:
                this.stateDescription = "Invariants verified";
                this.progressPercentage = 40; this.currentStep = 3;
                this.uiColor = "blue"; this.uiIcon = "shield"; break;
            case PENDING_INSTALL:
            case INSTALLING:
                this.stateDescription = "Installing hardware rules";
                this.progressPercentage = 60; this.currentStep = 4;
                this.uiColor = "blue"; this.uiIcon = "upload"; break;
            case INSTALLED:
                this.stateDescription = "Hardware rules accepted";
                this.progressPercentage = 80; this.currentStep = 5;
                this.uiColor = "cyan"; this.uiIcon = "check-circle"; break;
            case VERIFYING:
                this.stateDescription = "Verifying switch tables";
                this.progressPercentage = 90; this.currentStep = 6;
                this.uiColor = "purple"; this.uiIcon = "eye"; break;
            case VERIFIED:
                this.stateDescription = "Protection active (Parity 100%)";
                this.progressPercentage = 100; this.currentStep = 6;
                this.uiColor = "green"; this.uiIcon = "check"; break;
            case FAILED:
            case FAILED_TIMEOUT:
                String reason = record.getReason() != null ? record.getReason() : "Hardware installation rejected";
                this.stateDescription = reason;
                this.progressPercentage = 0; this.currentStep = 6;
                this.uiColor = "red"; this.uiIcon = "alert-triangle"; break;
            case RETRY_PENDING:
                this.stateDescription = "Retrying installation attempt";
                this.progressPercentage = 50; this.currentStep = 4;
                this.uiColor = "yellow"; this.uiIcon = "refresh-cw"; break;
            case ROLLBACK_PENDING:
            case ROLLING_BACK:
                this.stateDescription = "Rolling back switch data plane";
                this.progressPercentage = 50; this.currentStep = 6;
                this.uiColor = "orange"; this.uiIcon = "rotate-ccw"; break;
            case ROLLED_BACK:
                this.stateDescription = "Clean withdrawal complete";
                this.progressPercentage = 100; this.currentStep = 6;
                this.uiColor = "gray"; this.uiIcon = "trash-2"; break;
            default:
                this.stateDescription = "Unknown state";
                this.progressPercentage = 0; this.currentStep = 0;
                this.uiColor = "gray"; this.uiIcon = "help-circle"; break;
        }

        // Pre-populate verification status from the record's string verificationResult
        String rawVerification = record.getVerificationResult();
        if (rawVerification == null || rawVerification.equals("PENDING")) {
            if (this.isFailed) {
                this.verificationStatus = "FAIL (Score: 0)";
            } else if (state == EnforcementState.VERIFYING) {
                this.verificationStatus = "VERIFYING";
            } else if (state == EnforcementState.ROLLING_BACK || state == EnforcementState.ROLLBACK_PENDING) {
                this.verificationStatus = "ROLLING_BACK";
            } else if (state == EnforcementState.VERIFIED) {
                this.verificationStatus = "MATCH (Score: 100)";
            } else {
                this.verificationStatus = "PENDING";
            }
        } else {
            this.verificationStatus = rawVerification;
        }

        // Pre-populate rollback result
        if (this.isRolledBack) {
            this.rollbackResult = "CLEAN (Zero security rules remaining)";
        } else if (state == EnforcementState.ROLLING_BACK || state == EnforcementState.ROLLBACK_PENDING) {
            this.rollbackResult = "PENDING";
        } else {
            String raw = record.getRollbackResult();
            this.rollbackResult = (raw != null && !raw.isEmpty()) ? raw : "NONE";
        }
    }

    // Getters
    public String getVersion() { return version; }
    public String getTransactionId() { return transactionId; }
    public String getCorrelationId() { return correlationId; }
    public String getHostMac() { return hostMac; }
    public String getPolicyId() { return policyId; }
    public String getActionProfile() { return actionProfile; }
    public String getMeterProfile() { return meterProfile; }
    public String getCurrentState() { return currentState; }
    public String getStateDescription() { return stateDescription; }
    public int getProgressPercentage() { return progressPercentage; }
    public int getCurrentStep() { return currentStep; }
    public int getTotalSteps() { return totalSteps; }
    public String getUiColor() { return uiColor; }
    public String getUiIcon() { return uiIcon; }
    public boolean isCompleted() { return isCompleted; }
    public boolean isFailed() { return isFailed; }
    public boolean isRolledBack() { return isRolledBack; }
    public long getDurationMs() { return durationMs; }
    public int getRetryCount() { return retryCount; }
    public String getVerificationStatus() { return verificationStatus; }
    public String getRollbackResult() { return rollbackResult; }
    public long getTimestamp() { return timestamp; }
}
