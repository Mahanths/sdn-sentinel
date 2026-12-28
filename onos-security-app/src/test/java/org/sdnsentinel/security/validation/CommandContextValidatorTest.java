package org.sdnsentinel.security.validation;

import org.junit.Test;
import org.sdnsentinel.security.model.CommandContext;
import org.sdnsentinel.security.model.OperatorRole;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link CommandContext} immutability and {@link CommandValidator#validateContext}
 * cryptographic checksum replay protection (`Sub-Slice 6.4B` & `ERR_CMD_003`).
 */
public class CommandContextValidatorTest {

    @Test
    public void testCommandContextCreationAndGetters() {
        CommandContext ctx = CommandContext.of("admin", "TOKEN-ABC-123", OperatorRole.SECURITY_ADMIN, "192.168.1.100", "SHA256-HASH-XYZ");
        assertNotNull(ctx);
        assertEquals("admin", ctx.getOperator());
        assertEquals("TOKEN-ABC-123", ctx.getTicketToken());
        assertEquals(OperatorRole.SECURITY_ADMIN, ctx.getRole());
        assertEquals("192.168.1.100", ctx.getSourceIp());
        assertEquals("SHA256-HASH-XYZ", ctx.getCommandChecksum());
        assertTrue(ctx.getTimestampMs() > 0);
    }

    @Test
    public void testValidateContextChecksumSuccess() {
        CommandContext ctx = CommandContext.of("alice", "TOKEN-1", OperatorRole.OPERATOR, "10.0.0.5", "HASH-EXPECTED-99");
        CommandValidationResult result = CommandValidator.validateContext(ctx, "HASH-EXPECTED-99");
        assertTrue("Matching checksum must pass context validation", result.isValid());
        assertEquals("SUCCESS", result.getErrorCode());
    }

    @Test
    public void testValidateContextChecksumMismatchReturnsErrCmd003() {
        CommandContext ctx = CommandContext.of("alice", "TOKEN-1", OperatorRole.OPERATOR, "10.0.0.5", "HASH-REPLAYED-OR-ALTERED");
        CommandValidationResult result = CommandValidator.validateContext(ctx, "HASH-ORIGINAL-VALID");
        assertFalse("Checksum mismatch must reject validation", result.isValid());
        assertEquals("ERR_CMD_003", result.getErrorCode());
        assertEquals("commandChecksum", result.getInvalidField());
        assertTrue(result.getReason().contains("checksum mismatch or replay detected"));
    }

    @Test
    public void testValidateContextNullReturnsErrNullContext() {
        CommandValidationResult result = CommandValidator.validateContext(null, "HASH-ANY");
        assertFalse("Null CommandContext must reject validation", result.isValid());
        assertEquals("ERR_NULL_CONTEXT", result.getErrorCode());
        assertEquals("context", result.getInvalidField());
    }

    @Test
    public void testCommandContextEqualityAndHashCode() {
        CommandContext ctx1 = CommandContext.of("bob", "T-1", OperatorRole.NETWORK_ENGINEER, "172.16.0.2", "HASH-1", 1700000000000L);
        CommandContext ctx2 = CommandContext.of("bob", "T-1", OperatorRole.NETWORK_ENGINEER, "172.16.0.2", "HASH-1", 1700000000000L);
        CommandContext ctx3 = CommandContext.of("bob", "T-1", OperatorRole.NETWORK_ENGINEER, "172.16.0.2", "HASH-2", 1700000000000L);

        assertEquals("Equal contexts must equal()", ctx1, ctx2);
        assertEquals("Equal contexts must match hashCode()", ctx1.hashCode(), ctx2.hashCode());
        assertFalse("Different checksum contexts must not equal()", ctx1.equals(ctx3));
    }
}
