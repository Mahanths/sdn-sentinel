package org.sdnsentinel.security.model;

/**
 * Detailed status enum reporting the outcome of a cross-map crash recovery reconciliation.
 */
public enum ReconciliationResult {
    /**
     * Applied mutation in host map matched ledger hash; ledger successfully reconciled to COMMITTED.
     */
    COMMITTED_NEW,

    /**
     * Ledger record was already in terminal COMMITTED state.
     */
    ALREADY_COMMITTED,

    /**
     * Mutation was absent in host map and host fence was safely advanced; ledger reconciled to ABORTED.
     */
    ABORTED_NEW,

    /**
     * Ledger record was already in terminal ABORTED state.
     */
    ALREADY_ABORTED,

    /**
     * Ledger record was already in terminal CONFLICT state.
     */
    ALREADY_CONFLICT,

    /**
     * Applied payload hash did not match ledger payload hash.
     * Host was isolated in host map and ledger marked CONFLICT.
     */
    PAYLOAD_HASH_MISMATCH,

    /**
     * A higher fencing token or different recovery worker was detected on the host.
     * The recovery lease was superseded; recovery aborted without modifying the ledger.
     */
    OWNERSHIP_TAKEN_OVER,

    /**
     * Concurrent CAS replace failed on ledger; caller should retry reconciliation.
     */
    CONCURRENT_UPDATE_DETECTED,

    /**
     * Target host key does not exist in hostMap.
     */
    HOST_RECORD_MISSING,

    /**
     * Ledger record for the correlation ID was not found in ledgerMap.
     */
    LEDGER_RECORD_MISSING,

    /**
     * Transient condition encountered; reconciliation requires retry.
     */
    RETRY_REQUIRED
}

