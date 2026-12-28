package org.sdnsentinel.security.service.demo;

import org.sdnsentinel.security.model.DemoEvidence;
import org.sdnsentinel.security.model.DemoResult;

/**
 * Plugin interface for an autonomous, self-verifying demonstration scenario.
 * Each scenario encapsulates a specific attack pattern or recovery simulation.
 */
public interface DemoScenario {

    /**
     * Returns the unique identifier of this scenario (e.g., "PORT_SCAN").
     *
     * @return scenario ID string
     */
    String getId();

    /**
     * Returns the rich metadata advertised by this scenario for UI inspection.
     *
     * @return scenario metadata
     */
    ScenarioMetadata getMetadata();

    /**
     * Returns the deterministic self-verifying evidence expected after execution.
     *
     * @return expected baseline evidence
     */
    DemoEvidence getExpectedEvidence();

    /**
     * Executes the demonstration simulation within the provided execution context.
     *
     * @param context execution context holding required domain services
     * @return execution result including produced evidence and status
     */
    DemoResult execute(DemoExecutionContext context);
}
