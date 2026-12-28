package org.sdnsentinel.security.service.ml;

import org.sdnsentinel.security.model.ml.FlowContext;

/**
 * Owns the lifecycle, concurrency, and tracking of active FlowContexts.
 */
public interface FlowContextService {

    /**
     * Gets or creates a FlowContext for the given FlowKey.
     * Uses the initiator's IP to accurately determine Forward vs Backward direction.
     *
     * @param flowKey the unique string identifier for the flow
     * @param initiatorIp the original source IP string of the first packet
     * @param srcMac the source MAC of the current packet
     * @param dstMac the destination MAC of the current packet
     * @param timestamp the timestamp of the packet
     * @return the tracked FlowContext
     */
    FlowContext getOrCreateContext(String flowKey, String initiatorIp, org.onlab.packet.MacAddress srcMac, org.onlab.packet.MacAddress dstMac, long timestamp);

    /**
     * Retrieves an existing FlowContext.
     */
    FlowContext getContext(String flowKey);

    /**
     * Purges a context from tracking (e.g. via Reaper Thread).
     */
    void removeContext(String flowKey);

    /**
     * Updates activity timestamps for the flow context.
     * @param context the flow context
     * @param timestamp the packet timestamp
     */
    void updateActivity(FlowContext context, long timestamp);

    /**
     * Determines whether ML evaluation is appropriate (min packets, timeouts, FIN).
     * @param context the flow context
     * @param isTerminal true if TCP FIN/RST is observed
     * @return true if evaluation should proceed
     */
    boolean shouldEvaluate(FlowContext context, boolean isTerminal);

    /**
     * Atomically locks the flow for evaluation to prevent concurrent executions.
     * @param context the flow context
     * @return true if lock was acquired
     */
    boolean acquireEvaluation(FlowContext context);

    /**
     * Delegates the evaluation to the FlowStateMachineService.
     * @param context the flow context
     */
    void delegateEvaluation(FlowContext context);

    /**
     * Cleans up flow state (eviction or reset).
     * @param flowKey the flow identifier
     */
    void cleanup(String flowKey);
}
