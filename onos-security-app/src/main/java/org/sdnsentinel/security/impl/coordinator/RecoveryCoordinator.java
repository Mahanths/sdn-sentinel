package org.sdnsentinel.security.impl.coordinator;

import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import java.util.List;

/**
 * Hub-and-spoke peer responsible for hardware-verified boot recovery and reconciliation (`Refinement 1`).
 */
public interface RecoveryCoordinator {

    /**
     * Executes boot-time reconciliation across all in-flight or crashed transactions:
     * `Read Repository` -> `Lock Host` -> `Read Switch` -> `Compare Desired vs Actual` -> `Resume/Rollback` -> `Unlock Host`.
     *
     * @param config active step timeout settings
     * @return list of reconciled transaction records that were either recovered or rolled back
     */
    List<EnforcementTransactionRecord> reconcileOnBoot(EnforcementTimeoutConfig config);

    /**
     * Reconciles a specific crashed or in-flight transaction record against switch hardware state.
     *
     * @param record transaction record to reconcile
     * @param config active step timeout settings
     * @return reconciled transaction record transitioned to {@code RECOVERED} or {@code ROLLED_BACK}
     */
    EnforcementTransactionRecord reconcile(EnforcementTransactionRecord record, EnforcementTimeoutConfig config);
}
