package org.sdnsentinel.security.impl.coordinator;

import org.sdnsentinel.security.model.EnforcementTransactionRecord;

/**
 * Hub-and-spoke peer responsible for step-by-step LIFO rollback withdrawal (`Refinement 1`).
 */
public interface RollbackCoordinator {

    /**
     * Executes LIFO rollback withdrawal of previously installed rules for a failed transaction.
     * Transitions from {@code ROLLBACK_PENDING} / {@code FAILED} -> {@code ROLLING_BACK} -> {@code ROLLED_BACK}.
     *
     * @param record transaction record to roll back
     * @param config active step timeout bounds
     * @return updated transaction record in {@code ROLLED_BACK} state
     */
    EnforcementTransactionRecord rollback(EnforcementTransactionRecord record, EnforcementTimeoutConfig config);
}
