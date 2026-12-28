package org.sdnsentinel.security.plugin;

import org.sdnsentinel.security.event.SecurityEvent;

/**
 * Plugin interface allowing external alerting systems, SIEM connectors,
 * Slack/Teams webhooks, or email notifiers to subscribe to SecurityEvents.
 */
public interface NotificationPlugin {

    /**
     * Gets the unique identifier name of this notification plugin.
     *
     * @return plugin name string
     */
    String getPluginName();

    /**
     * Delivers an alert or notification when a security event occurs in the platform.
     *
     * @param event published SecurityEvent
     */
    void notifyEvent(SecurityEvent event);
}
