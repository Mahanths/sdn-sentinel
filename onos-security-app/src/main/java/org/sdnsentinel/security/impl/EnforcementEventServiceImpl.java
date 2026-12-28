package org.sdnsentinel.security.impl;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.sdnsentinel.security.event.EnforcementEvent;
import org.sdnsentinel.security.event.EnforcementEventListener;
import org.sdnsentinel.security.event.EnforcementEventService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Set;
import java.util.concurrent.CopyOnWriteArraySet;

/**
 * Core event dispatch service for versioned enforcement lifecycle events.
 */
@Component(immediate = true, service = EnforcementEventService.class)
public class EnforcementEventServiceImpl implements EnforcementEventService {

    private final Logger log = LoggerFactory.getLogger(getClass());
    private final Set<EnforcementEventListener> listeners = new CopyOnWriteArraySet<>();

    @Activate
    protected void activate() {
        log.info("Activating EnforcementEventServiceImpl (Sub-Slice 5.2)...");
    }

    @Deactivate
    protected void deactivate() {
        listeners.clear();
        log.info("Deactivating EnforcementEventServiceImpl...");
    }

    @Override
    public void addListener(EnforcementEventListener listener) {
        if (listener != null) {
            listeners.add(listener);
        }
    }

    @Override
    public void removeListener(EnforcementEventListener listener) {
        if (listener != null) {
            listeners.remove(listener);
        }
    }

    @Override
    public void post(EnforcementEvent event) {
        if (event != null) {
            log.debug("Dispatching EnforcementEvent [type={}, txId={}]", event.type(), event.getTransactionId());
            for (EnforcementEventListener listener : listeners) {
                try {
                    listener.event(event);
                } catch (Exception e) {
                    log.error("Exception during event dispatch to listener", e);
                }
            }
        }
    }
}
