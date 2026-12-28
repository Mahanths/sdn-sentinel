package org.sdnsentinel.security.impl.coordinator;

import org.sdnsentinel.security.model.EnforcementTransactionRecord;

/**
 * Hub-and-spoke peer responsible for running layered post-installation verification (`Refinement 1`).
 */
public interface VerificationCoordinator {

    /**
     * Verifies that the rules installed for the given transaction are active on switch hardware and data paths.
     * Transitions from {@code INSTALLED} -> {@code VERIFYING} -> {@code VERIFIED} or {@code FAILED}.
     *
     * @param record transaction record to verify
     * @param config active step timeout bounds
     * @return updated transaction record reflecting verification confidence outcome
     */
    EnforcementTransactionRecord verify(EnforcementTransactionRecord record, EnforcementTimeoutConfig config);
}
