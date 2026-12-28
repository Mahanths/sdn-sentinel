package org.sdnsentinel.security.service.command;

import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandStatus;

import java.io.Serializable;

/**
 * Base interface for all operator and demonstration commands submitted to the {@link org.sdnsentinel.security.service.EnforcementCommandBus} (`Refinement 1`).
 * Guarantees independent command IDs, explicit idempotency keys, operator attribution, and timestamp milestones.
 */
public interface EnforcementCommand extends Serializable {

    /**
     * Unique command identifier (`CMD-xxxxx`) generated immediately upon REST request receipt (`Refinement 2`).
     */
    String getCommandId();

    /**
     * Explicit idempotency key (`IDEMP-xxxxx`) supplied by operator or generated from request hash (`Refinement 2`).
     */
    String getIdempotencyKey();

    /**
     * Operator identity performing the action (`admin`, `operator`, `system`, etc.).
     */
    String getOperator();

    /**
     * Change management or incident ticket reference (`INC-2043`, `CHG-102`, etc.).
     */
    String getTicket();

    /**
     * Human-readable justification for the operator command.
     */
    String getReason();

    /**
     * Milestone timestamps tracking command progression (`receivedAt`, `validatedAt`, `queuedAt`, `dispatchedAt`, `completedAt`) (`Refinement 3`).
     */
    CommandTimestamps getTimestamps();

    /**
     * Current lifecycle state of this command inside the command bus.
     */
    CommandStatus getStatus();

    /**
     * The audit classification corresponding to this command type (`Refinement 4`).
     */
    AuditType getAuditType();

    /**
     * Returns a copy of this command with updated lifecycle status and timestamps.
     *
     * @param newStatus target status
     * @param newTimestamps updated milestone timestamps
     * @return new immutable command instance
     */
    EnforcementCommand withStatus(CommandStatus newStatus, CommandTimestamps newTimestamps);

    /**
     * Validates whether mandatory schema fields (command ID, idempotency key, etc.) are present and non-empty (`Slice 6`).
     *
     * @return true if valid, false otherwise
     */
    default boolean validate() {
        return getCommandId() != null && !getCommandId().trim().isEmpty() &&
               getIdempotencyKey() != null && !getIdempotencyKey().trim().isEmpty();
    }
}
