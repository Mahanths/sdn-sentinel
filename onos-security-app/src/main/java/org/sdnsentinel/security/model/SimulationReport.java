package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.util.Objects;

/**
 * Detailed report produced by the SimulationEngine during pre-flight dry-run validation.
 * Captures exact impact metrics before any changes are committed to the data plane.
 */
public class SimulationReport implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String transactionId;
    private final String mac;
    private final String action;
    private final int flowsToInstall;
    private final int flowsToRemove;
    private final int metersToCreate;
    private final int metersToRemove;
    private final int intentsToSubmit;
    private final int intentsToWithdraw;
    private final boolean affectsProtectedAsset;
    private final long estimatedTimeMs;
    private final SecurityState expectedState;
    private final boolean passed;
    private final String reason;

    public SimulationReport(String transactionId, String mac, String action,
                            int flowsToInstall, int flowsToRemove,
                            int metersToCreate, int metersToRemove,
                            int intentsToSubmit, int intentsToWithdraw,
                            boolean affectsProtectedAsset, long estimatedTimeMs,
                            SecurityState expectedState, boolean passed, String reason) {
        this.transactionId = transactionId;
        this.mac = mac;
        this.action = action;
        this.flowsToInstall = flowsToInstall;
        this.flowsToRemove = flowsToRemove;
        this.metersToCreate = metersToCreate;
        this.metersToRemove = metersToRemove;
        this.intentsToSubmit = intentsToSubmit;
        this.intentsToWithdraw = intentsToWithdraw;
        this.affectsProtectedAsset = affectsProtectedAsset;
        this.estimatedTimeMs = estimatedTimeMs;
        this.expectedState = expectedState;
        this.passed = passed;
        this.reason = reason;
    }

    public String getTransactionId() { return transactionId; }
    public String getMac() { return mac; }
    public String getAction() { return action; }
    public int getFlowsToInstall() { return flowsToInstall; }
    public int getFlowsToRemove() { return flowsToRemove; }
    public int getMetersToCreate() { return metersToCreate; }
    public int getMetersToRemove() { return metersToRemove; }
    public int getIntentsToSubmit() { return intentsToSubmit; }
    public int getIntentsToWithdraw() { return intentsToWithdraw; }
    public boolean isAffectsProtectedAsset() { return affectsProtectedAsset; }
    public long getEstimatedTimeMs() { return estimatedTimeMs; }
    public SecurityState getExpectedState() { return expectedState; }
    public boolean isPassed() { return passed; }
    public String getReason() { return reason; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        SimulationReport that = (SimulationReport) o;
        return flowsToInstall == that.flowsToInstall &&
               flowsToRemove == that.flowsToRemove &&
               metersToCreate == that.metersToCreate &&
               metersToRemove == that.metersToRemove &&
               intentsToSubmit == that.intentsToSubmit &&
               intentsToWithdraw == that.intentsToWithdraw &&
               affectsProtectedAsset == that.affectsProtectedAsset &&
               estimatedTimeMs == that.estimatedTimeMs &&
               passed == that.passed &&
               Objects.equals(transactionId, that.transactionId) &&
               Objects.equals(mac, that.mac) &&
               Objects.equals(action, that.action) &&
               expectedState == that.expectedState &&
               Objects.equals(reason, that.reason);
    }

    @Override
    public int hashCode() {
        return Objects.hash(transactionId, mac, action, flowsToInstall, flowsToRemove, metersToCreate, metersToRemove, intentsToSubmit, intentsToWithdraw, affectsProtectedAsset, estimatedTimeMs, expectedState, passed, reason);
    }

    @Override
    public String toString() {
        return "SimulationReport{" +
               "txId='" + transactionId + '\'' +
               ", mac='" + mac + '\'' +
               ", action='" + action + '\'' +
               ", flows=" + flowsToInstall +
               ", meters=" + metersToCreate +
               ", protectedAsset=" + affectsProtectedAsset +
               ", passed=" + passed +
               ", reason='" + reason + '\'' +
               '}';
    }
}
