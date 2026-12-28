package org.sdnsentinel.security.event;

import org.onosproject.event.EventListener;

/**
 * Entity capable of receiving and processing SecurityEvent notifications emitted by the platform.
 */
public interface SecurityListener extends EventListener<SecurityEvent> {
}
