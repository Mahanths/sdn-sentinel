package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.HostSecurityRecord;

/**
 * Service interface governing the transactional enforcement command bus.
 * Decouples policy evaluation from physical data plane execution (`Rule 5.1`).
 * Supports asynchronous/synchronous dispatch, request deduplication, and retry queueing.
 */
public interface EnforcementCommandBus {

    /**
     * Submits a new policy decision for enforcement against an endpoint.
     * Generates a unified EnforcementContext and enqueues the transaction.
     *
     * @param host target host security record
     * @param decision target policy decision
     * @param correlationId traceability correlation ID from Stage 4
     * @return generated execution tracking ID (UUID string)
     */
    String submitCommand(HostSecurityRecord host, PolicyDecision decision, String correlationId);

    /**
     * Submits an already constructed EnforcementContext (used during retry loops or replay).
     *
     * @param context enforcement context envelope
     * @return true if enqueued/accepted, false if duplicate or rejected
     */
    boolean dispatchContext(EnforcementContext context);

    /**
     * Checks if an execution transaction or identical policy target is already active or verified for this endpoint.
     *
     * @param mac endpoint MAC address string
     * @param policyId policy identifier string
     * @return true if duplicate/idempotent transaction exists, false otherwise
     */
    boolean isDuplicateCommand(String mac, String policyId);

    /**
     * Retrieves the current tracking context for a given execution ID.
     *
     * @param executionId transaction tracking ID
     * @return EnforcementContext if found, null otherwise
     */
    EnforcementContext getContext(String executionId);

    /**
     * Re-attempts all pending or retrying enforcement commands currently in the queue.
     *
     * @return count of dispatched retry commands
     */
    int retryPendingCommands();

    /**
     * Dispatches an immutable Stage 5+ operator or demonstration command (`ManualEnforcementCommand`,
     * `CancelTransactionCommand`, or `RunDemoScenarioCommand`).
     *
     * @param command immutable enforcement command
     * @return result of the dispatch attempt
     */
    default org.sdnsentinel.security.service.command.CommandDispatchResult dispatch(org.sdnsentinel.security.service.command.EnforcementCommand command) {
        return org.sdnsentinel.security.service.command.CommandDispatchResult.rejected(
                command != null ? command.getCommandId() : "UNKNOWN",
                command != null ? command.getIdempotencyKey() : "UNKNOWN",
                "Command dispatch not supported by this bus implementation"
        );
    }

    /**
     * Dispatches an enforcement command accompanied by its cryptographic {@link org.sdnsentinel.security.model.CommandContext}.
     * Verifies cryptographic checksum and context integrity before dispatch (`ERR_CMD_003`).
     *
     * @param command immutable enforcement command
     * @param context immutable command context with cryptographic checksum
     * @return result of the dispatch attempt
     */
    default org.sdnsentinel.security.service.command.CommandDispatchResult dispatchWithContext(
            org.sdnsentinel.security.service.command.EnforcementCommand command,
            org.sdnsentinel.security.model.CommandContext context) {
        return dispatch(command);
    }

    /**
     * Checks whether a command with the given idempotency key has already been dispatched (`Slice 6 Idempotency Engine`).
     *
     * @param idempotencyKey idempotency key string
     * @return true if already dispatched or active, false otherwise
     */
    default boolean isDuplicate(String idempotencyKey) {
        return false;
    }

    /**
     * Checks if a manual operator override is currently active for this endpoint.
     */
    default boolean hasActiveManualOverride(String mac) {
        return false;
    }

    /**
     * Checks whether durable override hydration from SecurityStore has completed.
     */
    default boolean isHydrated() {
        return true;
    }

    /**
     * R09-01: Returns the latest hydration error diagnostic, or null when hydration is clean.
     */
    default String getHydrationError() {
        return null;
    }

    /**
     * R09-01: Returns the number of per-entry decode failures observed in the latest hydration pass.
     */
    default int getHydrationDecodeFailureCount() {
        return 0;
    }

    /**
     * R09-05: True when the bus has paused tight retries due to METER_TABLE_DIRTY.
     */
    default boolean isMeterDirtyBreakerOpen() {
        return false;
    }

    /**
     * Reconstructs/reconciles durable manual override state from SecurityStore.
     */
    default void reconcileOverridesFromStore() {
    }

    /**
     * Checks whether enforcement readback verification is still pending or failed for this MAC
     * (trust recovery must remain suppressed at 0.0 while true).
     */
    default boolean isEnforcementVerificationPending(String mac) {
        return false;
    }

    /**
     * Updates the enforcement verification-pending state for this MAC.
     */
    default void markEnforcementVerificationPending(String mac, boolean pending) {
    }

    /**
     * Re-applies and verifies a persisted restrictive or manual policy after host lifecycle recovery.
     *
     * @param host active host record holding persisted policy metadata
     * @return true if enforcement verification passed or was dispatched, false if failed/unavailable (fail closed)
     */
    default boolean reEnforcePersistedPolicy(HostSecurityRecord host) {
        return true;
    }

    /**
     * Re-enforces persisted policy, optionally clearing any previously exhausted retry state when
     * triggered by a genuine reconnection or recovery transition.
     */
    default boolean reEnforcePersistedPolicy(HostSecurityRecord host, boolean forceRecoveryReset) {
        return reEnforcePersistedPolicy(host);
    }

    /**
     * Immutable diagnostic snapshot of the bounded enforcement retry state for a MAC.
     */
    final class RetryStateSnapshot {
        private final String mac;
        private final String policyId;
        private final String executionId;
        private final long txGeneration;
        private final int retryCount;
        private final long nextRetryAtMs;
        private final boolean exhausted;
        private final boolean inFlight;
        private final boolean manualOverride;
        private final String lastFailureReason;

        public RetryStateSnapshot(String mac, String policyId, String executionId, long txGeneration,
                                  int retryCount, long nextRetryAtMs, boolean exhausted, boolean inFlight,
                                  boolean manualOverride, String lastFailureReason) {
            this.mac = mac;
            this.policyId = policyId;
            this.executionId = executionId;
            this.txGeneration = txGeneration;
            this.retryCount = retryCount;
            this.nextRetryAtMs = nextRetryAtMs;
            this.exhausted = exhausted;
            this.inFlight = inFlight;
            this.manualOverride = manualOverride;
            this.lastFailureReason = lastFailureReason;
        }

        public String getMac() { return mac; }
        public String getPolicyId() { return policyId; }
        public String getExecutionId() { return executionId; }
        public long getTxGeneration() { return txGeneration; }
        public int getRetryCount() { return retryCount; }
        public long getNextRetryAtMs() { return nextRetryAtMs; }
        public boolean isExhausted() { return exhausted; }
        public boolean isInFlight() { return inFlight; }
        public boolean isManualOverride() { return manualOverride; }
        public String getLastFailureReason() { return lastFailureReason; }
    }

    /**
     * Returns true ONLY if a non-exhausted retry is actively scheduled (finite positive deadline)
     * or currently in-flight for this MAC. Exhausted entries return false.
     */
    default boolean hasActiveScheduledRetry(String mac) {
        return false;
    }

    /**
     * Returns true iff this MAC's retry entry reached maxRetryAttempts and is marked exhausted.
     */
    default boolean isRetryExhausted(String mac) {
        return false;
    }

    /**
     * Returns the current retry state snapshot for a MAC, or null if no retry entry is tracked.
     */
    default RetryStateSnapshot getRetryStateSnapshot(String mac) {
        return null;
    }

    /**
     * Returns the current number of tracked retry entries on the command bus.
     */
    default int getActiveRetryQueueSize() {
        return 0;
    }

    /**
     * R10-M2: True while a non-meter ROLLBACK_INCOMPLETE cooldown window is active.
     */
    default boolean isRollbackIncompleteCooldownOpen() {
        return false;
    }
}
