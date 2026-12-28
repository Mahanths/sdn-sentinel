package org.sdnsentinel.security.service.demo;

import org.sdnsentinel.security.model.DemoResult;

/**
 * Orchestration engine interface responsible for locating a requested scenario plugin
 * in the registry, building its execution context, and executing its simulation.
 */
public interface DemoExecutionEngine {

    /**
     * Executes the demonstration scenario identified by the given ID.
     *
     * @param scenarioId the unique identifier of the scenario to run
     * @param operator the name of the operator invoking the simulation
     * @param idempotencyKey the unique idempotency key for this request
     * @return immutable execution report including verification evidence
     */
    DemoResult executeScenario(String scenarioId, String operator, String idempotencyKey);
}
