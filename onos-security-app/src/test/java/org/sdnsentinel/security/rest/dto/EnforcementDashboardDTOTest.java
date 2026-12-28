package org.sdnsentinel.security.rest.dto;

import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.MeterProfile;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying exact {@link EnforcementDashboardDTO} pre-populated UI mappings.
 */
public class EnforcementDashboardDTOTest {

    private EnforcementTransactionRecord baseRecord() {
        return EnforcementTransactionRecord.initial(
                "TX-100", "COR-100", "00:11:22:33:44:55", "POL-99",
                ActionProfile.HARD_BLOCK, MeterProfile.LOW
        );
    }

    @Test
    public void testNullRecordReturnsNull() {
        assertFalse(EnforcementDashboardDTO.fromRecord(null) != null);
    }

    @Test
    public void testNewMapping() {
        EnforcementDashboardDTO dto = EnforcementDashboardDTO.fromRecord(baseRecord());
        assertNotNull(dto);
        assertEquals("1.0.0", dto.getVersion());
        assertEquals("NEW", dto.getCurrentState());
        assertEquals(0, dto.getProgressPercentage());
        assertEquals("gray", dto.getUiColor());
        assertEquals("circle", dto.getUiIcon());
        assertEquals("NONE", dto.getRollbackResult());
        assertEquals("PENDING", dto.getVerificationStatus());
    }

    @Test
    public void testQueuedMapping() {
        EnforcementTransactionRecord record = baseRecord().transitionTo(EnforcementState.QUEUED);
        EnforcementDashboardDTO dto = EnforcementDashboardDTO.fromRecord(record);

        assertEquals("QUEUED", dto.getCurrentState());
        assertEquals(10, dto.getProgressPercentage());
        assertEquals("blue", dto.getUiColor());
        assertEquals("clock", dto.getUiIcon());
        assertFalse(dto.isCompleted());
        assertFalse(dto.isFailed());
    }

    @Test
    public void testInstallingMapping() {
        EnforcementTransactionRecord record = baseRecord()
                .transitionTo(EnforcementState.QUEUED)
                .transitionTo(EnforcementState.PENDING_INSTALL)
                .transitionTo(EnforcementState.INSTALLING);
        EnforcementDashboardDTO dto = EnforcementDashboardDTO.fromRecord(record);

        assertEquals("INSTALLING", dto.getCurrentState());
        assertEquals(60, dto.getProgressPercentage());
        assertEquals("blue", dto.getUiColor());
        assertEquals("upload", dto.getUiIcon());
    }

    @Test
    public void testVerifiedMapping() {
        EnforcementTransactionRecord record = baseRecord()
                .transitionTo(EnforcementState.QUEUED)
                .transitionTo(EnforcementState.PENDING_INSTALL)
                .transitionTo(EnforcementState.INSTALLING)
                .transitionTo(EnforcementState.INSTALLED)
                .transitionTo(EnforcementState.VERIFYING)
                .transitionTo(EnforcementState.VERIFIED);

        EnforcementDashboardDTO dto = EnforcementDashboardDTO.fromRecord(record);

        assertEquals("VERIFIED", dto.getCurrentState());
        assertEquals(100, dto.getProgressPercentage());
        assertEquals("green", dto.getUiColor());
        assertEquals("check", dto.getUiIcon());
        assertTrue(dto.isCompleted());
        assertFalse(dto.isFailed());
        assertEquals("MATCH (Score: 100)", dto.getVerificationStatus());
        assertEquals("NONE", dto.getRollbackResult());
    }

    @Test
    public void testFailedMapping() {
        EnforcementTransactionRecord record = baseRecord()
                .transitionTo(EnforcementState.FAILED, "Device offline");
        EnforcementDashboardDTO dto = EnforcementDashboardDTO.fromRecord(record);

        assertEquals("FAILED", dto.getCurrentState());
        assertEquals(0, dto.getProgressPercentage());
        assertEquals("red", dto.getUiColor());
        assertEquals("alert-triangle", dto.getUiIcon());
        assertTrue(dto.isFailed());
        assertFalse(dto.isCompleted());
        assertEquals("Device offline", dto.getStateDescription());
        assertEquals("FAIL (Score: 0)", dto.getVerificationStatus());
    }

    @Test
    public void testRolledBackMapping() {
        EnforcementTransactionRecord record = baseRecord()
                .transitionTo(EnforcementState.FAILED, "Drift detected")
                .transitionTo(EnforcementState.ROLLBACK_PENDING)
                .transitionTo(EnforcementState.ROLLING_BACK)
                .transitionTo(EnforcementState.ROLLED_BACK);
        EnforcementDashboardDTO dto = EnforcementDashboardDTO.fromRecord(record);

        assertEquals("ROLLED_BACK", dto.getCurrentState());
        assertEquals(100, dto.getProgressPercentage());
        assertEquals("gray", dto.getUiColor());
        assertEquals("trash-2", dto.getUiIcon());
        assertTrue(dto.isRolledBack());
        assertFalse(dto.isFailed());
        assertEquals("CLEAN (Zero security rules remaining)", dto.getRollbackResult());
    }

    @Test
    public void testVerifyingMapping() {
        EnforcementTransactionRecord record = baseRecord()
                .transitionTo(EnforcementState.INSTALLED)
                .transitionTo(EnforcementState.VERIFYING);
        EnforcementDashboardDTO dto = EnforcementDashboardDTO.fromRecord(record);

        assertEquals("VERIFYING", dto.getCurrentState());
        assertEquals(90, dto.getProgressPercentage());
        assertEquals("purple", dto.getUiColor());
        assertEquals("eye", dto.getUiIcon());
        assertEquals("VERIFYING", dto.getVerificationStatus());
    }
}
