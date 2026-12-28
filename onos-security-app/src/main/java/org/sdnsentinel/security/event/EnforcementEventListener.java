package org.sdnsentinel.security.event;

import org.onosproject.event.EventListener;

/**
 * Entity capable of receiving and processing {@link EnforcementEvent} notifications emitted
 * exclusively by the {@link org.sdnsentinel.security.impl.coordinator.EnforcementTransactionCoordinator}.
 */
public interface EnforcementEventListener extends EventListener<EnforcementEvent> {
}
