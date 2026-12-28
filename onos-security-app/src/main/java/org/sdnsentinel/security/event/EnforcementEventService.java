package org.sdnsentinel.security.event;

import org.onosproject.event.ListenerService;

/**
 * Service for publishing and subscribing to versioned {@link EnforcementEvent} notifications.
 * Extends the ONOS {@link ListenerService} pattern.
 */
public interface EnforcementEventService extends ListenerService<EnforcementEvent, EnforcementEventListener> {

    /**
     * Publishes a new enforcement event to all registered listeners.
     * Only the {@link org.sdnsentinel.security.impl.coordinator.EnforcementTransactionCoordinator}
     * is permitted to invoke this method (`Rule 4` Single-Writer ownership).
     *
     * @param event the event to publish
     */
    void post(EnforcementEvent event);
}
