package org.sdnsentinel.security.impl.coordinator;

/**
 * MAC-based transaction mutex manager preventing concurrent endpoint policy execution (`Refinement 3` & `Rule 4`).
 * Owned exclusively by the {@link EnforcementTransactionCoordinator} hub.
 */
public interface EnforcementTransactionLockManager {

    /**
     * Attempts to acquire an immediate non-blocking lock on the specified host MAC address.
     *
     * @param mac endpoint MAC address string
     * @param executionId unique execution identifier requesting the lock
     * @return true if acquired successfully, false if already locked by another execution
     */
    boolean tryLock(String mac, String executionId);

    /**
     * Attempts to acquire a lock on the specified host MAC address, blocking or retrying up to {@code timeoutMs}.
     *
     * @param mac endpoint MAC address string
     * @param executionId unique execution identifier requesting the lock
     * @param timeoutMs maximum time in milliseconds to wait for lock availability
     * @return true if acquired successfully before timeout, false otherwise
     */
    boolean lock(String mac, String executionId, long timeoutMs);

    /**
     * Releases the lock on the specified host MAC address if owned by {@code executionId}.
     *
     * @param mac endpoint MAC address string
     * @param executionId unique execution identifier that acquired the lock
     */
    void unlock(String mac, String executionId);

    /**
     * Checks whether the specified host MAC address is currently locked.
     *
     * @param mac endpoint MAC address string
     * @return true if locked by any active execution, false otherwise
     */
    boolean isLocked(String mac);

    /**
     * Returns the execution ID currently holding the lock on the specified host MAC address.
     *
     * @param mac endpoint MAC address string
     * @return owner execution ID or null if unlocked
     */
    String getOwner(String mac);

    /**
     * Automatically purges locks that have been held longer than {@code leaseDurationMs}.
     * Essential for recovering from crashed or timed-out transactions.
     *
     * @param leaseDurationMs maximum duration a lock may remain active without release
     * @return number of abandoned locks cleaned up
     */
    int cleanupAbandonedLocks(long leaseDurationMs);
}
