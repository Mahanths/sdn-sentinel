package org.sdnsentinel.security.model.ml;

import org.onlab.packet.MacAddress;
import org.onosproject.net.DeviceId;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Tracks the full lifecycle and evaluation state of a bidirectional network flow.
 * Wraps the raw statistical FlowAccumulator with connection metadata and concurrency controls.
 */
public class FlowContext {

    public enum EvaluationState {
        NOT_EVALUATED,
        EVALUATING,
        EVALUATED,
        RESET_PENDING
    }

    public enum FlowState {
        NEW,
        INSPECTING,
        NORMAL,
        BYPASS,
        REINSPECT,
        SUSPICIOUS,
        ATTACK,
        BLOCKED,
        EXPIRED
    }

    private final String flowKey;
    private final String initiatorIp;
    private final FlowAccumulator accumulator;
    private final long firstSeenTimestamp;
    private volatile long lastSeenTimestamp;
    private final AtomicReference<EvaluationState> evaluationState;
    private volatile FlowState currentState;
    
    private volatile DeviceId fwdEdgeDevice;
    private volatile DeviceId bwdEdgeDevice;

    public FlowContext(String flowKey, String initiatorIp, MacAddress srcMac, MacAddress dstMac, long timestamp) {
        this.flowKey = flowKey;
        this.initiatorIp = initiatorIp;
        this.accumulator = new FlowAccumulator(flowKey, srcMac, dstMac, timestamp);
        this.firstSeenTimestamp = timestamp;
        this.lastSeenTimestamp = timestamp;
        this.evaluationState = new AtomicReference<>(EvaluationState.NOT_EVALUATED);
        this.currentState = FlowState.NEW;
    }

    public String getFlowKey() {
        return flowKey;
    }

    public String getInitiatorIp() {
        return initiatorIp;
    }

    public FlowAccumulator getAccumulator() {
        return accumulator;
    }

    public long getFirstSeenTimestamp() {
        return firstSeenTimestamp;
    }

    public long getLastSeenTimestamp() {
        return lastSeenTimestamp;
    }

    public void setLastSeenTimestamp(long lastSeenTimestamp) {
        this.lastSeenTimestamp = lastSeenTimestamp;
    }

    public AtomicReference<EvaluationState> getEvaluationState() {
        return evaluationState;
    }

    public FlowState getCurrentState() {
        return currentState;
    }

    public void setCurrentState(FlowState state) {
        this.currentState = state;
    }

    public DeviceId getFwdEdgeDevice() {
        return fwdEdgeDevice;
    }

    public void setFwdEdgeDevice(DeviceId fwdEdgeDevice) {
        this.fwdEdgeDevice = fwdEdgeDevice;
    }

    public DeviceId getBwdEdgeDevice() {
        return bwdEdgeDevice;
    }

    public void setBwdEdgeDevice(DeviceId bwdEdgeDevice) {
        this.bwdEdgeDevice = bwdEdgeDevice;
    }

    /**
     * Atomically attempts to transition the flow to EVALUATING state.
     * Prevents race conditions between Worker Threads and Reaper Thread.
     * 
     * @return true if successfully locked for evaluation, false if already evaluating/evaluated.
     */
    public boolean lockForEvaluation() {
        return evaluationState.compareAndSet(EvaluationState.NOT_EVALUATED, EvaluationState.EVALUATING);
    }

    /**
     * Marks the flow as successfully evaluated.
     */
    public void markEvaluated() {
        evaluationState.set(EvaluationState.EVALUATED);
    }
    
    /**
     * Resets evaluation state for bypass reinspection.
     */
    public void resetEvaluationState() {
        evaluationState.set(EvaluationState.NOT_EVALUATED);
    }

    /**
     * Marks state as pending reset (during bypass expiration).
     */
    public void setResetPending() {
        evaluationState.set(EvaluationState.RESET_PENDING);
    }
}
