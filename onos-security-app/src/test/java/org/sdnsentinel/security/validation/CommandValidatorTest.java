package org.sdnsentinel.security.validation;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.impl.EnforcementRepositoryImpl;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.MeterProfile;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link CommandValidator} schema, policy, syntax, multicast, and duplicate checks.
 */
public class CommandValidatorTest {

    private EnforcementRepositoryImpl repository;

    @Before
    public void setUp() {
        repository = new EnforcementRepositoryImpl();
        repository.activate();
    }

    @After
    public void tearDown() {
        repository.deactivate();
    }

    @Test
    public void testValidCommandValidationSuccess() {
        CommandValidationResult result = CommandValidator.validate(
                "EXEC-501", "COR-501", "00:11:22:33:44:55", "POL-QUARANTINE",
                ActionProfile.QUARANTINE, repository
        );

        assertTrue("Valid command must pass validation cleanly", result.isValid());
        assertFalse(result.isSkippedDuplicate());
        assertEquals("SUCCESS", result.getErrorCode());
    }

    @Test
    public void testSchemaValidationFailures() {
        CommandValidationResult nullExec = CommandValidator.validate(
                null, "COR-502", "00:11:22:33:44:55", "POL-1", ActionProfile.QUARANTINE, repository
        );
        assertFalse(nullExec.isValid());
        assertEquals("executionId", nullExec.getInvalidField());
        assertEquals("ERR_NULL_EXEC_ID", nullExec.getErrorCode());

        CommandValidationResult nullCor = CommandValidator.validate(
                "EXEC-502", null, "00:11:22:33:44:55", "POL-1", ActionProfile.QUARANTINE, repository
        );
        assertFalse(nullCor.isValid());
        assertEquals("correlationId", nullCor.getInvalidField());
        assertEquals("ERR_NULL_CORRELATION_ID", nullCor.getErrorCode());

        CommandValidationResult emptyMac = CommandValidator.validate(
                "EXEC-503", "COR-503", "   ", "POL-1", ActionProfile.QUARANTINE, repository
        );
        assertFalse(emptyMac.isValid());
        assertEquals("hostMac", emptyMac.getInvalidField());
    }

    @Test
    public void testMacAddressSyntaxMulticastAndBroadcastRejection() {
        CommandValidationResult invalidMac = CommandValidator.validate(
                "EXEC-504", "COR-504", "INVALID_MAC", "POL-1", ActionProfile.QUARANTINE, repository
        );
        assertFalse(invalidMac.isValid());
        assertEquals("hostMac", invalidMac.getInvalidField());

        CommandValidationResult broadcastMac = CommandValidator.validate(
                "EXEC-505", "COR-505", "FF:FF:FF:FF:FF:FF", "POL-1", ActionProfile.QUARANTINE, repository
        );
        assertFalse(broadcastMac.isValid());
        assertEquals("ERR_FORBIDDEN_MAC", broadcastMac.getErrorCode());

        CommandValidationResult multicastMac = CommandValidator.validate(
                "EXEC-506", "COR-506", "01:00:5E:00:00:01", "POL-1", ActionProfile.QUARANTINE, repository
        );
        assertFalse(multicastMac.isValid());
        assertEquals("ERR_MULTICAST_MAC", multicastMac.getErrorCode());

        CommandValidationResult zeroMac = CommandValidator.validate(
                "EXEC-507", "COR-507", "00:00:00:00:00:00", "POL-1", ActionProfile.QUARANTINE, repository
        );
        assertFalse(zeroMac.isValid());
        assertEquals("ERR_FORBIDDEN_MAC", zeroMac.getErrorCode());
    }

    @Test
    public void testDuplicateExecutionIdSkipped() {
        EnforcementTransactionRecord existing = EnforcementTransactionRecord.initial(
                "EXEC-DUP-1", "COR-DUP-1", "AA:BB:CC:11:22:33", "POL-1", ActionProfile.QUARANTINE, MeterProfile.MEDIUM
        ).transitionTo(EnforcementState.INSTALLING, "Enqueued", 0, System.currentTimeMillis(), "PENDING", "NONE");
        repository.save(existing);

        CommandValidationResult dupResult = CommandValidator.validate(
                "EXEC-DUP-1", "COR-DUP-1", "AA:BB:CC:11:22:33", "POL-1", ActionProfile.QUARANTINE, repository
        );

        assertFalse("Duplicate execution ID must not be marked valid for re-installation", dupResult.isValid());
        assertTrue("Duplicate check must explicitly flag skippedDuplicate=true", dupResult.isSkippedDuplicate());
        assertEquals("ERR_DUPLICATE_ID", dupResult.getErrorCode());
        assertEquals("executionId", dupResult.getInvalidField());
    }
}
