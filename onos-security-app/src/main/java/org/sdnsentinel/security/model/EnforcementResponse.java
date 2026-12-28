package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Data Transfer Object (DTO) returned by the REST API to provide rich transaction status,
 * verification results, execution time, and rule modification counts to the caller.
 */
public class EnforcementResponse implements Serializable {
    private static final long serialVersionUID = 1L;

    private String transactionId;
    private String correlationId;
    private String mac;
    private SecurityState oldState;
    private SecurityState newState;
    private String profile;
    private int policyVersion;
    private long executionTimeMs;
    private String verification; // PASSED, FAILED, ROLLED_BACK, SKIPPED
    private int flowsInstalled;
    private int metersRemoved;
    private int intentsRemoved;
    private boolean rollback;
    private int conflictsResolved;
    private boolean simulationPassed;
    private String message;

    public EnforcementResponse() {
    }

    public String getTransactionId() { return transactionId; }
    public void setTransactionId(String transactionId) { this.transactionId = transactionId; }

    public String getCorrelationId() { return correlationId; }
    public void setCorrelationId(String correlationId) { this.correlationId = correlationId; }

    public String getMac() { return mac; }
    public void setMac(String mac) { this.mac = mac; }

    public SecurityState getOldState() { return oldState; }
    public void setOldState(SecurityState oldState) { this.oldState = oldState; }

    public SecurityState getNewState() { return newState; }
    public void setNewState(SecurityState newState) { this.newState = newState; }

    public String getProfile() { return profile; }
    public void setProfile(String profile) { this.profile = profile; }

    public int getPolicyVersion() { return policyVersion; }
    public void setPolicyVersion(int policyVersion) { this.policyVersion = policyVersion; }

    public long getExecutionTimeMs() { return executionTimeMs; }
    public void setExecutionTimeMs(long executionTimeMs) { this.executionTimeMs = executionTimeMs; }

    public String getVerification() { return verification; }
    public void setVerification(String verification) { this.verification = verification; }

    public int getFlowsInstalled() { return flowsInstalled; }
    public void setFlowsInstalled(int flowsInstalled) { this.flowsInstalled = flowsInstalled; }

    public int getMetersRemoved() { return metersRemoved; }
    public void setMetersRemoved(int metersRemoved) { this.metersRemoved = metersRemoved; }

    public int getIntentsRemoved() { return intentsRemoved; }
    public void setIntentsRemoved(int intentsRemoved) { this.intentsRemoved = intentsRemoved; }

    public boolean isRollback() { return rollback; }
    public void setRollback(boolean rollback) { this.rollback = rollback; }

    public int getConflictsResolved() { return conflictsResolved; }
    public void setConflictsResolved(int conflictsResolved) { this.conflictsResolved = conflictsResolved; }

    public boolean isSimulationPassed() { return simulationPassed; }
    public void setSimulationPassed(boolean simulationPassed) { this.simulationPassed = simulationPassed; }

    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        EnforcementResponse that = (EnforcementResponse) o;
        return policyVersion == that.policyVersion &&
               executionTimeMs == that.executionTimeMs &&
               flowsInstalled == that.flowsInstalled &&
               metersRemoved == that.metersRemoved &&
               intentsRemoved == that.intentsRemoved &&
               rollback == that.rollback &&
               conflictsResolved == that.conflictsResolved &&
               simulationPassed == that.simulationPassed &&
               Objects.equals(transactionId, that.transactionId) &&
               Objects.equals(correlationId, that.correlationId) &&
               Objects.equals(mac, that.mac) &&
               oldState == that.oldState &&
               newState == that.newState &&
               Objects.equals(profile, that.profile) &&
               Objects.equals(verification, that.verification) &&
               Objects.equals(message, that.message);
    }

    @Override
    public int hashCode() {
        return Objects.hash(transactionId, correlationId, mac, oldState, newState, profile, policyVersion, executionTimeMs, verification, flowsInstalled, metersRemoved, intentsRemoved, rollback, conflictsResolved, simulationPassed, message);
    }
}
