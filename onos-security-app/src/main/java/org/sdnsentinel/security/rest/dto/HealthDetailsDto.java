package org.sdnsentinel.security.rest.dto;

import java.io.Serializable;
import java.util.Objects;

/**
 * Public REST API DTO for detailed health diagnostics (`GET /onos/v1/security/health/details`).
 * Exposes subsystem status (overall, storage, cluster, serializer, registry, policyEngine, eventBus).
 */
public final class HealthDetailsDto implements Serializable {
    private static final long serialVersionUID = 1L;

    private final String overall;
    private final String storage;
    private final String cluster;
    private final String serializer;
    private final String registry;
    private final String policyEngine;
    private final String eventBus;

    public HealthDetailsDto() {
        this.overall = "DOWN";
        this.storage = "DOWN";
        this.cluster = "DOWN";
        this.serializer = "DOWN";
        this.registry = "DOWN";
        this.policyEngine = "DOWN";
        this.eventBus = "DOWN";
    }

    public HealthDetailsDto(String overall, String storage, String cluster, String serializer,
                            String registry, String policyEngine, String eventBus) {
        this.overall = overall != null ? overall : "DOWN";
        this.storage = storage != null ? storage : "DOWN";
        this.cluster = cluster != null ? cluster : "DOWN";
        this.serializer = serializer != null ? serializer : "DOWN";
        this.registry = registry != null ? registry : "DOWN";
        this.policyEngine = policyEngine != null ? policyEngine : "DOWN";
        this.eventBus = eventBus != null ? eventBus : "DOWN";
    }

    public String getOverall() { return overall; }
    public String getStorage() { return storage; }
    public String getCluster() { return cluster; }
    public String getSerializer() { return serializer; }
    public String getRegistry() { return registry; }
    public String getPolicyEngine() { return policyEngine; }
    public String getEventBus() { return eventBus; }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        HealthDetailsDto that = (HealthDetailsDto) o;
        return Objects.equals(overall, that.overall) &&
               Objects.equals(storage, that.storage) &&
               Objects.equals(cluster, that.cluster) &&
               Objects.equals(serializer, that.serializer) &&
               Objects.equals(registry, that.registry) &&
               Objects.equals(policyEngine, that.policyEngine) &&
               Objects.equals(eventBus, that.eventBus);
    }

    @Override
    public int hashCode() {
        return Objects.hash(overall, storage, cluster, serializer, registry, policyEngine, eventBus);
    }
}
