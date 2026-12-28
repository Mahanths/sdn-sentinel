package org.sdnsentinel.security.impl;

import org.junit.Before;
import org.junit.Test;
import org.sdnsentinel.security.event.EnforcementEvent;
import org.sdnsentinel.security.event.EnforcementEventListener;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.model.MeterProfile;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

/**
 * Unit tests verifying {@link EnforcementEventServiceImpl} dispatch mechanism.
 */
public class EnforcementEventServiceImplTest {

    private EnforcementEventServiceImpl eventService;

    @Before
    public void setUp() {
        eventService = new EnforcementEventServiceImpl();
        eventService.activate();
    }

    @Test
    public void testEventDispatch() {
        List<EnforcementEvent> receivedEvents = new ArrayList<>();
        EnforcementEventListener listener = new EnforcementEventListener() {
            @Override
            public void event(EnforcementEvent event) {
                receivedEvents.add(event);
            }
        };

        eventService.addListener(listener);

        EnforcementTransactionRecord record = EnforcementTransactionRecord.initial(
                "TX-999", "CORR-777", "11:22:33:44:55:66", "POL-99",
                ActionProfile.HARD_BLOCK, MeterProfile.LOW
        );

        eventService.post(new EnforcementEvent(EnforcementEvent.Type.QUEUED, record));
        eventService.post(new EnforcementEvent(EnforcementEvent.Type.PLAN_COMPILED, record));

        assertEquals(2, receivedEvents.size());
        assertEquals(EnforcementEvent.Type.QUEUED, receivedEvents.get(0).type());
        assertEquals(EnforcementEvent.Type.PLAN_COMPILED, receivedEvents.get(1).type());

        eventService.removeListener(listener);
        eventService.post(new EnforcementEvent(EnforcementEvent.Type.INSTALLING, record));

        // Listener was removed, should not receive the 3rd event
        assertEquals(2, receivedEvents.size());
    }
}
