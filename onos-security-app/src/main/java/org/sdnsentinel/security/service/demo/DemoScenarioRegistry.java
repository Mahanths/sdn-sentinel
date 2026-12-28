package org.sdnsentinel.security.service.demo;

import java.util.List;
import java.util.Optional;

/**
 * Registry interface for discovering, registering, and querying
 * available self-verifying demonstration scenario plugins.
 */
public interface DemoScenarioRegistry {

    /**
     * Registers a new demonstration scenario plugin.
     *
     * @param scenario the scenario plugin to register
     */
    void register(DemoScenario scenario);

    /**
     * Unregisters an existing demonstration scenario plugin by its ID.
     *
     * @param scenarioId the ID of the scenario to remove
     */
    void unregister(String scenarioId);

    /**
     * Retrieves a registered scenario plugin by its unique identifier.
     *
     * @param scenarioId the unique ID of the scenario
     * @return optional containing the scenario if registered
     */
    Optional<DemoScenario> getScenario(String scenarioId);

    /**
     * Returns a snapshot list of all currently registered demonstration scenarios.
     *
     * @return immutable list of registered scenarios
     */
    List<DemoScenario> getAllScenarios();
}
