package org.sdnsentinel.security.impl.ml;

import org.onlab.packet.MacAddress;
import org.onosproject.cfg.ComponentConfigService;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Modified;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.ComponentContext;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.model.ml.EvaluationResult;
import org.sdnsentinel.security.model.ml.FlowContext;
import org.sdnsentinel.security.service.ml.FlowContextService;
import org.sdnsentinel.security.service.ml.FlowStateMachineService;
import org.sdnsentinel.security.service.MetricsService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

@Component(
    immediate = true,
    property = {
        "minPackets:Integer=20",
        "minSeconds:Integer=3",
        "idleTimeoutSeconds:Integer=120",
        "telemetryDebugEnabled:Boolean=false"
    }
)
public class FlowContextManagerImpl implements FlowContextService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected ComponentConfigService cfgService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected FlowStateMachineService flowStateMachineService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected MetricsService metricsService;

    private final ConcurrentHashMap<String, FlowContext> activeContexts = new ConcurrentHashMap<>();
    private ScheduledExecutorService reaperService;
    
    // Configurable thresholds
    private int minPackets = 20;
    private int minSeconds = 3;
    private int idleTimeoutSeconds = 120;
    private boolean telemetryDebugEnabled = false;

    @Activate
    protected void activate() {
        cfgService.registerProperties(getClass());
        reaperService = Executors.newSingleThreadScheduledExecutor();
        // Run reaper every 15 seconds
        reaperService.scheduleAtFixedRate(this::reapIdleFlows, 15, 15, TimeUnit.SECONDS);
        log.info("FlowContextManagerImpl activated.");
    }

    @Deactivate
    protected void deactivate() {
        cfgService.unregisterProperties(getClass(), false);
        if (reaperService != null) {
            reaperService.shutdownNow();
        }
        activeContexts.clear();
        log.info("FlowContextManagerImpl deactivated.");
    }

    @Modified
    public void modified(ComponentContext context) {
        if (context != null && context.getProperties() != null) {
            Object debugEnabled = context.getProperties().get("telemetryDebugEnabled");
            if (debugEnabled != null) {
                telemetryDebugEnabled = Boolean.parseBoolean(debugEnabled.toString());
            }
        }
        log.info("FlowContextManagerImpl configuration modified. telemetryDebugEnabled={}", telemetryDebugEnabled);
    }

    @Override
    public FlowContext getOrCreateContext(String flowKey, String initiatorIp, MacAddress srcMac, MacAddress dstMac, long timestamp) {
        return activeContexts.compute(flowKey, (k, existing) -> {
            if (existing != null) {
                metricsService.incrementCounter("flow.reused");
                return existing;
            } else {
                metricsService.incrementCounter("flow.created");
                log.info("FlowContext CREATED: {}", flowKey);
                return new FlowContext(flowKey, initiatorIp, srcMac, dstMac, timestamp);
            }
        });
    }

    @Override
    public FlowContext getContext(String flowKey) {
        return activeContexts.get(flowKey);
    }

    @Override
    public void removeContext(String flowKey) {
        if (activeContexts.remove(flowKey) != null) {
            metricsService.incrementCounter("flow.removed");
            log.info("FlowContext REMOVED: {}", flowKey);
        }
    }

    @Override
    public void updateActivity(FlowContext context, long timestamp) {
        if (context != null) {
            context.setLastSeenTimestamp(timestamp);
        }
    }

    @Override
    public boolean shouldEvaluate(FlowContext context, boolean isTerminal) {
        // Force evaluation if flow is terminating (FIN/RST)
        if (isTerminal) {
            return true;
        }

        // Check if we have enough packets and time to make a confident prediction
        long fwdPkts = context.getAccumulator().getFwdPacketCount();
        long bwdPkts = context.getAccumulator().getBwdPacketCount();
        long totalPkts = fwdPkts + bwdPkts;
        
        long durationMs = context.getLastSeenTimestamp() - context.getFirstSeenTimestamp();
        
        return totalPkts >= minPackets && durationMs >= (minSeconds * 1000L);
    }

    @Override
    public boolean acquireEvaluation(FlowContext context) {
        // Atomically lock the state to prevent duplicate concurrent evaluations
        return context.lockForEvaluation();
    }

    @Override
    public void delegateEvaluation(FlowContext context) {
        try {
            // [INSTRUMENTATION] Log the flow state right before feature extraction
            if (telemetryDebugEnabled) {
                log.info("\n========== FLOW READY ==========\n" +
                         "Flow ID: {}\n" +
                         "Packets Recorded: {}\n" +
                         "Forward Packets: {}\n" +
                         "Backward Packets: {}\n" +
                         "Duration (ms): {}\n" +
                         "================================",
                         context.getFlowKey(),
                         context.getAccumulator().getFwdPacketCount() + context.getAccumulator().getBwdPacketCount(),
                         context.getAccumulator().getFwdPacketCount(),
                         context.getAccumulator().getBwdPacketCount(),
                         context.getLastSeenTimestamp() - context.getFirstSeenTimestamp());
            }

            // Orchestration is fully delegated to Telemetry Pipeline (Phase 8B)
            // EvaluationResult result = flowStateMachineService.processMlEvaluation(context);
            // We consider the flow 'evaluated' to remove it from the active queue,
            // relying on the external Telemetry Service to POST the ML prediction to TrustManager.
            EvaluationResult result = org.sdnsentinel.security.model.ml.EvaluationResult.success(org.sdnsentinel.security.model.ml.FlowContext.FlowState.NORMAL);
            
            if (result.isSuccess()) {
                context.markEvaluated();
            } else {
                log.warn("ML Evaluation failed for {}: {}", context.getFlowKey(), result.getReason());
                context.resetEvaluationState(); // Allow retry
            }
        } catch (Exception e) {
            log.error("Failed to delegate evaluation for flow {}", context.getFlowKey(), e);
            context.resetEvaluationState(); // Allow retry
        }
    }

    @Override
    public void cleanup(String flowKey) {
        removeContext(flowKey);
    }

    /**
     * Reaper thread method to clean up idle flows and trigger final evaluations.
     */
    private void reapIdleFlows() {
        long now = System.currentTimeMillis();
        long idleThresholdMs = idleTimeoutSeconds * 1000L;

        for (FlowContext context : activeContexts.values()) {
            long idleTime = now - context.getLastSeenTimestamp();
            if (idleTime > idleThresholdMs) {
                boolean shouldCleanup = true;
                
                // Flow has timed out. Trigger a final evaluation before purging.
                if (shouldEvaluate(context, true)) {
                    if (acquireEvaluation(context)) {
                        try {
                            EvaluationResult result = flowStateMachineService.processMlEvaluation(context);
                            if (result.isSuccess()) {
                                context.markEvaluated();
                            } else {
                                context.resetEvaluationState();
                                shouldCleanup = false; // Give it one more reaper cycle to recover
                            }
                        } catch (Exception e) {
                            context.resetEvaluationState();
                            shouldCleanup = false;
                        }
                    }
                }
                
                // Remove from tracking only if evaluation didn't fail
                if (shouldCleanup) {
                    cleanup(context.getFlowKey());
                    metricsService.incrementCounter("flow.reaper.cleaned");
                    log.info("FlowContext EXPIRED and Reaper REMOVED: {}", context.getFlowKey());
                }
            }
        }
    }
}
