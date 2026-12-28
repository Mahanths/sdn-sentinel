package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.FencingToken;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.MutationLedgerRecord;
import org.sdnsentinel.security.model.ReconciliationResult;

import java.util.List;

/**
 * Service managing durable write-ahead mutation ledger, fencing tokens,
 * and cross-map recovery reconciliation across generational security stores.
 */
public interface MutationLedgerService {

    /**
     * Reserves a new mutation entry in the durable ledger with state RESERVED.
     *
     * @param correlationId unique mutation tracking ID
     * @param hostKey target host key
     * @param payload serialized mutation payload
     * @param token allocated fencing token
     * @return created MutationLedgerRecord
     */
    MutationLedgerRecord reserveMutation(String correlationId, HostKey hostKey, byte[] payload, FencingToken token);

    /**
     * Atomically transitions a mutation in the ledger to COMMITTED if expectedVersion
     * and fencing token match.
     *
     * @param correlationId unique mutation tracking ID
     * @param expectedVersion expected version in ConsistentMap
     * @param token caller's fencing token
     * @return true if committed, false if rejected or version mismatch
     */
    boolean commitMutation(String correlationId, long expectedVersion, FencingToken token);

    /**
     * Atomically transitions a mutation in the ledger to ABORTED if expectedVersion
     * and fencing token match.
     *
     * @param correlationId unique mutation tracking ID
     * @param expectedVersion expected version in ConsistentMap
     * @param token caller's fencing token
     * @return true if aborted, false if rejected or version mismatch
     */
    boolean abortMutation(String correlationId, long expectedVersion, FencingToken token);

    /**
     * Atomically marks a mutation CONFLICT in the ledger with failure explanation.
     *
     * @param correlationId unique mutation tracking ID
     * @param expectedVersion expected version in ConsistentMap
     * @param token caller's fencing token
     * @param reason conflict explanation
     * @return true if conflict recorded, false if rejected
     */
    boolean markConflict(String correlationId, long expectedVersion, FencingToken token, String reason);

    /**
     * Performs pure cross-map recovery reconciliation on an unresolved ledger record.
     * Uses Raft CAS versioning, strict fencing token precedence, and ownership discrimination.
     *
     * @param correlationId unique mutation tracking ID
     * @param recoveryToken authoritative fencing token of recovery worker
     * @return ReconciliationResult outcome
     */
    ReconciliationResult reconcileAppliedMutation(String correlationId, FencingToken recoveryToken);

    /**
     * Retrieves a ledger record by correlation ID.
     *
     * @param correlationId unique mutation tracking ID
     * @return MutationLedgerRecord if found, or null
     */
    MutationLedgerRecord getRecord(String correlationId);

    /**
     * Allocates the next strictly monotonic fencing token backed by Raft AtomicCounter
     * and current leadership term.
     *
     * @param workerId worker identity string
     * @return allocated FencingToken
     */
    FencingToken allocateToken(String workerId);

    /**
     * Retrieves all pending/unresolved ledger records (state RESERVED).
     *
     * @return list of pending records
     */
    List<MutationLedgerRecord> getPendingRecords();
}

