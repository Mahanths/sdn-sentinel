package org.sdnsentinel.security;

import org.onlab.packet.MacAddress;
import org.onosproject.core.ApplicationId;
import org.onosproject.core.CoreService;
import org.onosproject.event.AbstractListenerManager;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.model.EnforcementRequest;
import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.service.SecurityService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;

/**
 * Main OSGi Application Component for the SDN Sentinel Security Platform.
 * Registers the ONOS application ID and exposes top-level SecurityService operations.
 */
@Component(immediate = true, service = SecurityService.class)
public class AppComponent
        extends AbstractListenerManager<SecurityEvent, SecurityListener>
        implements SecurityService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected CoreService coreService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC)
    protected volatile org.sdnsentinel.security.service.HostRegistryService hostRegistryService;

    // Support dynamic binding
    protected void bindHostRegistryService(org.sdnsentinel.security.service.HostRegistryService service) {
        this.hostRegistryService = service;
    }

    protected void unbindHostRegistryService(org.sdnsentinel.security.service.HostRegistryService service) {
        if (this.hostRegistryService == service) {
            this.hostRegistryService = null;
        }
    }

    private ApplicationId appId;

    @Activate
    protected void activate() {
        if (eventDispatcher != null) {
            eventDispatcher.addSink(SecurityEvent.class, listenerRegistry);
        }
        appId = coreService.registerApplication(SecurityConstants.APP_NAME);
        log.info("SDN Sentinel Security Platform [{}] Activated with App ID: {}", SecurityConstants.APP_NAME, appId.id());
    }

    @Deactivate
    protected void deactivate() {
        if (eventDispatcher != null) {
            eventDispatcher.removeSink(SecurityEvent.class);
        }
        log.info("SDN Sentinel Security Platform [{}] Deactivated", SecurityConstants.APP_NAME);
    }

    @Override
    public EnforcementResponse submitEnforcement(EnforcementRequest request) {
        log.info("Received EnforcementRequest for MAC {} with action {}", request.getMac(), request.getAction());
        log.info("[STAGE-4/5-INSERTION-POINT] Enforcement pipeline extension hook reached for MAC {}", request.getMac());
        EnforcementResponse response = new EnforcementResponse();
        response.setMac(request.getMac());
        response.setVerification("SKIPPED");
        response.setMessage("Enforcement pipeline under modular construction across stages");
        return response;
    }

    @Override
    public HostSecurityRecord getHostRecord(String mac) {
        log.debug("Querying HostSecurityRecord for MAC: {}", mac);
        return hostRegistryService != null ? hostRegistryService.getHostByMac(mac) : null;
    }

    @Override
    public List<HostSecurityRecord> getAllHostRecords() {
        return hostRegistryService != null ? hostRegistryService.getTrackedHosts() : new ArrayList<>();
    }

    @Override
    public boolean clearHostEnforcement(String mac) {
        log.info("Clearing host enforcement for MAC: {}", mac);
        return false;
    }

    @Override
    public int clearAllEnforcements() {
        log.info("Clearing all fabric enforcements");
        return 0;
    }

    @Override
    public void publish(SecurityEvent event) {
        if (event != null) {
            log.debug("Publishing SecurityEvent across EventBus: {}", event);
            post(event);
        }
    }
}
