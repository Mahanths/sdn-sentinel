package org.sdnsentinel.security.impl.demo;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.sdnsentinel.security.service.demo.DemoScenario;
import org.sdnsentinel.security.service.demo.DemoScenarioRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * OSGi component implementation of DemoScenarioRegistry.
 * Manages thread-safe dynamic registration and unregistration of
 * demonstration scenario plugins without any static switch statements.
 */
@Component(immediate = true, service = DemoScenarioRegistry.class)
public class DemoScenarioRegistryImpl implements DemoScenarioRegistry {

    private final Logger log = LoggerFactory.getLogger(getClass());
    private final ConcurrentHashMap<String, DemoScenario> scenarios = new ConcurrentHashMap<>();

    @Activate
    public void activate() {
        log.info("DemoScenarioRegistryImpl activated with {} pre-bound scenarios.", scenarios.size());
    }

    @Deactivate
    public void deactivate() {
        scenarios.clear();
        log.info("DemoScenarioRegistryImpl deactivated.");
    }

    @Reference(cardinality = ReferenceCardinality.MULTIPLE,
               policy = ReferencePolicy.DYNAMIC,
               service = DemoScenario.class,
               bind = "bindScenario",
               unbind = "unbindScenario")
    public void bindScenario(DemoScenario scenario) {
        if (scenario != null && scenario.getId() != null) {
            scenarios.put(scenario.getId(), scenario);
            log.info("Bound DemoScenario plugin: [{}] - {}", scenario.getId(),
                    scenario.getMetadata() != null ? scenario.getMetadata().getName() : "Unknown");
        }
    }

    public void unbindScenario(DemoScenario scenario) {
        if (scenario != null && scenario.getId() != null) {
            scenarios.remove(scenario.getId());
            log.info("Unbound DemoScenario plugin: [{}]", scenario.getId());
        }
    }

    @Override
    public void register(DemoScenario scenario) {
        if (scenario != null && scenario.getId() != null) {
            scenarios.put(scenario.getId(), scenario);
            log.debug("Programmatically registered DemoScenario: {}", scenario.getId());
        }
    }

    @Override
    public void unregister(String scenarioId) {
        if (scenarioId != null) {
            scenarios.remove(scenarioId);
            log.debug("Programmatically unregistered DemoScenario: {}", scenarioId);
        }
    }

    @Override
    public Optional<DemoScenario> getScenario(String scenarioId) {
        if (scenarioId == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(scenarios.get(scenarioId));
    }

    @Override
    public List<DemoScenario> getAllScenarios() {
        return Collections.unmodifiableList(new ArrayList<>(scenarios.values()));
    }
}
