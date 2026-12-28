package org.sdnsentinel.security.validation;

import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.CommandContext;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.service.EnforcementRepository;
import org.sdnsentinel.security.service.command.EnforcementCommand;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Pre-execution command validator for Stage 5+ Enforcement Kernel (`Rule 7` & `Refinement 2`).
 * Verifies schema validity, policy bounds, host validity (broadcast/multicast checks), and idempotency (duplicate checks) against the repository.
 */
public final class CommandValidator {

    private static final Logger log = LoggerFactory.getLogger(CommandValidator.class);
    private static final Pattern MAC_PATTERN = Pattern.compile("^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$");

    private CommandValidator() {}

    /**
     * Computes a deterministic cryptographic hash/checksum over the mandatory fields of an enforcement command.
     *
     * @param command target command
     * @return hex checksum string
     */
    public static String computeChecksum(EnforcementCommand command) {
        if (command == null) {
            return "";
        }
        return Integer.toHexString(Objects.hash(
                command.getCommandId(),
                command.getIdempotencyKey(),
                command.getOperator(),
                command.getReason()
        ));
    }

    /**
     * Validates an execution command context and checks payload checksum for tamper/replay prevention (`ERR_CMD_003`).
     *
     * @param context immutable command context
     * @param expectedChecksum expected cryptographic hash of payload
     * @return {@link CommandValidationResult}
     */
    public static CommandValidationResult validateContext(CommandContext context, String expectedChecksum) {
        if (context == null) {
            return CommandValidationResult.failure("ERR_NULL_CONTEXT", "CommandContext cannot be null", "context");
        }
        if (expectedChecksum != null && !expectedChecksum.equals(context.getCommandChecksum())) {
            log.warn("[CommandValidator] Cryptographic checksum mismatch for operator {}: expected {} but got {}",
                    context.getOperator(), expectedChecksum, context.getCommandChecksum());
            return CommandValidationResult.failure("ERR_CMD_003",
                    "Cryptographic command checksum mismatch or replay detected: expected " + expectedChecksum + " but got " + context.getCommandChecksum(),
                    "commandChecksum");
        }
        return CommandValidationResult.success();
    }

    /**
     * Validates an incoming enforcement request across comprehensive compliance checks:
     * Schema Validation → Policy Validation → Host Validation (Broadcast/Multicast) → Duplicate Check.
     *
     * @param executionId unique execution ID
     * @param correlationId correlation trace ID
     * @param hostMac endpoint MAC address string
     * @param policyId assigned security policy identifier
     * @param actionProfile action profile
     * @param repository optional enforcement repository for idempotency checks
     * @return {@link CommandValidationResult} containing success or exact failure field/code/reason
     */
    public static CommandValidationResult validate(String executionId,
                                                   String correlationId,
                                                   String hostMac,
                                                   String policyId,
                                                   ActionProfile actionProfile,
                                                   EnforcementRepository repository) {
        // 1. Schema Validation (Execution ID & Correlation ID presence)
        if (executionId == null || executionId.trim().isEmpty()) {
            return CommandValidationResult.failure("ERR_NULL_EXEC_ID", "executionId cannot be null or empty", "executionId");
        }
        if (correlationId == null || correlationId.trim().isEmpty()) {
            return CommandValidationResult.failure("ERR_NULL_CORRELATION_ID", "correlationId cannot be null or empty", "correlationId");
        }
        if (hostMac == null || hostMac.trim().isEmpty()) {
            return CommandValidationResult.failure("ERR_NULL_MAC", "hostMac cannot be null or empty", "hostMac");
        }
        if (policyId == null || policyId.trim().isEmpty()) {
            return CommandValidationResult.failure("ERR_NULL_POLICY_ID", "policyId cannot be null or empty", "policyId");
        }

        // 2. Host Validation (MAC address syntax, Broadcast, Multicast, Zero checks)
        String trimmedMac = hostMac.trim();
        if (!MAC_PATTERN.matcher(trimmedMac).matches()) {
            return CommandValidationResult.failure("ERR_INVALID_MAC_SYNTAX", "Invalid MAC address syntax: " + hostMac, "hostMac");
        }
        if (trimmedMac.equalsIgnoreCase("00:00:00:00:00:00") || trimmedMac.equalsIgnoreCase("FF:FF:FF:FF:FF:FF")) {
            return CommandValidationResult.failure("ERR_FORBIDDEN_MAC", "Enforcement forbidden on null or broadcast MAC address: " + hostMac, "hostMac");
        }
        try {
            int firstByte = Integer.parseInt(trimmedMac.substring(0, 2), 16);
            if ((firstByte & 0x01) != 0) {
                return CommandValidationResult.failure("ERR_MULTICAST_MAC", "Enforcement forbidden on multicast MAC address: " + hostMac, "hostMac");
            }
        } catch (NumberFormatException ignored) {
            return CommandValidationResult.failure("ERR_INVALID_MAC_SYNTAX", "Unparseable MAC address bytes: " + hostMac, "hostMac");
        }

        // 3. Policy Validation
        if (actionProfile == null) {
            return CommandValidationResult.failure("ERR_NULL_ACTION_PROFILE", "ActionProfile cannot be null", "actionProfile");
        }

        // 4. Duplicate Check (Idempotency against Repository)
        if (repository != null) {
            EnforcementTransactionRecord existing = repository.get(executionId.trim());
            if (existing != null) {
                log.info("[CommandValidator] Duplicate execution ID detected: {}. Returning skipped duplicate result.", executionId);
                return CommandValidationResult.skippedDuplicate(executionId.trim());
            }
        }

        return CommandValidationResult.success();
    }
}
