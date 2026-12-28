package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.EnforcementTransactionRecord;

import java.util.List;

/**
 * Stage 5+ Enforcement Repository Interface (`Rule 4` & `Rule 6`).
 * Manages persistent storage of append-only transaction records and supports querying
 * non-terminal transactions (`INSTALLING`, `PENDING_INSTALL`, `VERIFYING`, `ROLLING_BACK`)
 * during controller boot-time crash recovery.
 */
public interface EnforcementRepository {

    /**
     * Appends and saves an immutable transaction record to the persistent store.
     *
     * @param record transaction record snapshot to save
     * @return true if saved successfully
     */
    boolean save(EnforcementTransactionRecord record);

    /**
     * Retrieves the latest transaction record for a given execution ID.
     *
     * @param executionId target transaction execution ID
     * @return latest record snapshot, or null if not found
     */
    EnforcementTransactionRecord get(String executionId);

    /**
     * Retrieves all transition records recorded for a specific execution ID in chronological order.
     *
     * @param executionId target transaction execution ID
     * @return list of historical transaction records
     */
    List<EnforcementTransactionRecord> getHistory(String executionId);

    /**
     * Retrieves all transaction records associated with a specific endpoint MAC address.
     *
     * @param mac target endpoint MAC address
     * @return list of records for that MAC
     */
    List<EnforcementTransactionRecord> getByMac(String mac);

    /**
     * Retrieves all transactions currently in a non-terminal state (`PENDING_INSTALL`, `INSTALLING`, `VERIFYING`, `ROLLING_BACK`).
     * Used exclusively during boot-time reconciliation after a controller restart.
     *
     * @return list of in-flight non-terminal transaction records
     */
    List<EnforcementTransactionRecord> getInFlightTransactions();

    /**
     * Retrieves all transaction records stored in the repository.
     *
     * @return complete list of records
     */
    List<EnforcementTransactionRecord> getAll();

    /**
     * Purges records older than the specified retention duration in milliseconds.
     *
     * @param retentionDurationMs age threshold beyond which records are cleaned
     * @return number of records removed
     */
    int cleanupOldRecords(long retentionDurationMs);
}
