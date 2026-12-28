package org.sdnsentinel.security.event;

import org.junit.Test;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.MeterProfile;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link EnforcementEvent} schema fields mapping from the transaction record.
 */
public class EnforcementEventTest {

    @Test
    public void testEventMapping() {
        EnforcementTransactionRecord record = EnforcementTransactionRecord.initial(
                "TX-123", "CORR-456", "11:22:33:44:55:66", "POL-99",
                ActionProfile.HARD_BLOCK, MeterProfile.LOW
        );

        EnforcementEvent event = new EnforcementEvent(EnforcementEvent.Type.QUEUED, record);

        assertEquals(EnforcementEvent.Type.QUEUED, event.type());
        assertEquals("1.0.0", event.getSchemaVersion());
        assertEquals("TX-123", event.getTransactionId());
        assertEquals("CORR-456", event.getCorrelationId());
        assertEquals("11:22:33:44:55:66", event.getHostMac());
        assertEquals("POL-99", event.getPolicyId());
        assertNotNull(event.subject());
        assertTrue(event.time() > 0);
    }
}
