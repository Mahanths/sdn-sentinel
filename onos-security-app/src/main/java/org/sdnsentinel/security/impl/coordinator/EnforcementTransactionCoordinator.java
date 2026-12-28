package org.sdnsentinel.security.impl.coordinator;

import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import java.util.List;

/**
 * Central Hub of the Hub-and-Spoke Peer Orchestration architecture (`v5.0` & `Refinement 1`).
 * Directs execution across peer spokes (`TransactionScheduler`, `TransactionExecutor`,
 * `VerificationCoordinator`, `RollbackCoordinator`, `RecoveryCoordinator`) while exclusively owning
 * {@link EnforcementTransactionLockManager} and {@link EnforcementTimeoutConfig}.
 */
public interface EnforcementTransactionCoordinator {

    /**
     * Submits an enforcement transaction through the automated hub-and-spoke pipeline:
     * acquires host lock -> schedules -> executes -> verifies -> releases lock (or triggers rollback on failure).
     *
     * @param record transaction record to orchestrate
     * @return final transaction record reflecting terminal execution state (`VERIFIED`, `FAILED`, `ROLLED_BACK`)
     */
    EnforcementTransactionRecord submit(EnforcementTransactionRecord record);

    /**
     * Submits a manual enforcement request via the exact same hub-and-spoke pipeline as automatic enforcement (`Refinement 2`).
     *
     * @param record manual transaction record to orchestrate
     * @return final transaction record
     */
    EnforcementTransactionRecord submitManual(EnforcementTransactionRecord record);

    /**
     * Executes boot-time reconciliation via the {@link RecoveryCoordinator} spoke to recover
     * or roll back any in-flight transactions left across switch hardware during a crash or restart.
     *
     * @return list of reconciled transaction records
     */
    List<EnforcementTransactionRecord> runBootReconciliation();

    /**
     * Returns the active SLA step timeout configuration object.
     */
    EnforcementTimeoutConfig getTimeoutConfig();

    /**
     * Returns the MAC-based lock ledger owned exclusively by this coordinator hub (`Rule 4`).
     */
    EnforcementTransactionLockManager getLockManager();

    /**
     * Attempts to cancel an active or queued enforcement transaction (`Slice 6`).
     *
     * @param executionId execution transaction ID to cancel
     * @param reason cancellation justification
     * @return true if canceled or marked for cancellation, false if terminal or not found
     */
    default boolean cancelTransaction(String executionId, String reason) {
        return false;
    }
}
