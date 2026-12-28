package org.sdnsentinel.security.impl.coordinator;

import org.sdnsentinel.security.model.EnforcementTransactionRecord;

/**
 * Hub-and-spoke peer responsible for executing compiled policy plans across the SDN data plane (`Refinement 1`).
 */
public interface TransactionExecutor {

    /**
     * Executes the installation of policy rules for the provided transaction record.
     * Transitions from {@code QUEUED} / {@code PENDING_INSTALL} -> {@code INSTALLING} -> {@code INSTALLED} or {@code FAILED}.
     *
     * @param record transaction record to execute
     * @param config active step timeout bounds
     * @return updated transaction record reflecting execution outcome
     */
    EnforcementTransactionRecord execute(EnforcementTransactionRecord record, EnforcementTimeoutConfig config);
}
