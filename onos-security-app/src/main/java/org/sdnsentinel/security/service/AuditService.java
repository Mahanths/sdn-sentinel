package org.sdnsentinel.security.service;

import org.sdnsentinel.security.model.AuditEntry;
import org.sdnsentinel.security.model.CommandAuditRecord;

import java.util.Collections;
import java.util.List;

/**
 * Dedicated service responsible for persisting and retrieving immutable command and evaluation audit records (`Refinement 1`).
 * Decouples audit journaling from command dispatch and transaction lifecycle coordination.
 */
public interface AuditService {

    /**
     * Persists an immutable audit record for a command attempt (success, validation failure, or rejection).
     *
     * @param record audit record
     * @return true if successfully recorded
     */
    default boolean recordAudit(CommandAuditRecord record) {
        return false;
    }

    /**
     * Retrieves the chronological audit trail for a specific command ID (`CMD-xxxxx`) or execution ID (`TX-xxxxx`).
     *
     * @param commandOrExecutionId command ID or execution ID
     * @return list of audit records ordered chronologically
     */
    default List<CommandAuditRecord> getAuditTrail(String commandOrExecutionId) {
        return Collections.emptyList();
    }

    /**
     * Retrieves all recorded audit records across the platform.
     *
     * @return list of all audit records ordered chronologically
     */
    default List<CommandAuditRecord> getAllAuditRecords() {
        return Collections.emptyList();
    }

    // =========================================================================
    // Legacy Stage 4 Policy & Trust Evaluation Audit Methods (`Rule 6` Backwards Compatibility)
    // =========================================================================

    /**
     * Logs an audit entry for trust evaluations or security state mutations.
     *
     * @param entry legacy audit entry
     */
    default void logAudit(AuditEntry entry) {
    }

    /**
     * Retrieves the most recent legacy audit entries up to the given limit.
     *
     * @param limit maximum number of entries to retrieve
     * @return list of recent audit entries
     */
    default List<AuditEntry> getRecentAuditEntries(int limit) {
        return Collections.emptyList();
    }

    /**
     * Retrieves all legacy audit entries associated with a specific endpoint MAC address.
     *
     * @param mac target endpoint MAC address
     * @return list of audit entries for that MAC
     */
    default List<AuditEntry> getAuditEntriesByMac(String mac) {
        return Collections.emptyList();
    }

    /**
     * Retrieves all legacy audit entries matching a specific correlation ID.
     *
     * @param correlationId correlation identifier
     * @return list of audit entries for that correlation ID
     */
    default List<AuditEntry> getAuditEntriesByCorrelationId(String correlationId) {
        return Collections.emptyList();
    }
}
