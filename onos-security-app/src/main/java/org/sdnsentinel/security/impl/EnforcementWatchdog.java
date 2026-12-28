package org.sdnsentinel.security.impl;

import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.service.EnforcementService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Stage 5 SLA watchdog monitoring active enforcement transactions.
 * Enforces strict {@code 5000ms} execution boundaries (`Rule 4` & `ADR-004`).
 * If an operation does not reach {@link EnforcementState#VERIFIED} within the SLA timer,
 * the watchdog triggers an automated, closed-loop rollback to guarantee zero state drift.
 */
public class EnforcementWatchdog {

    private final Logger log = LoggerFactory.getLogger(getClass());

    private static final long SLA_TIMEOUT_MS = 5000L;
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor();
    private final Map<String, ScheduledFuture<?>> activeTimers = new ConcurrentHashMap<>();
    private EnforcementService enforcementService;

    public EnforcementWatchdog() {
        // Default constructor
    }

    public EnforcementWatchdog(EnforcementService enforcementService) {
        this.enforcementService = enforcementService;
    }

    public void setEnforcementService(EnforcementService enforcementService) {
        this.enforcementService = enforcementService;
    }

    /**
     * Starts the 5000ms SLA countdown timer when an execution context enters EXECUTING state.
     *
     * @param context active enforcement transaction envelope
     */
    public void startTimer(EnforcementContext context) {
        startTimer(context, SLA_TIMEOUT_MS);
    }

    /**
     * Starts an SLA countdown timer with an explicit bounded timeout (e.g., for meter-backed
     * transactions aligned with ONOS OpenFlowMeterProvider stats polling).
     */
    public void startTimer(EnforcementContext context, long timeoutMs) {
        if (context == null || context.getExecutionId() == null) return;

        long effectiveTimeoutMs = timeoutMs > 0L ? timeoutMs : SLA_TIMEOUT_MS;
        String execId = context.getExecutionId();
        stopTimer(execId); // Ensure no duplicate timer

        ScheduledFuture<?> future = scheduler.schedule(() -> {
            log.warn("[Stage 5 Watchdog SLA Breach] Execution {} exceeded {}ms SLA limit! Triggering automated FAILED_TIMEOUT rollback.",
                    execId, effectiveTimeoutMs);
            activeTimers.remove(execId);

            if (enforcementService != null) {
                enforcementService.rollbackContext(context, "SLA_TIMEOUT_EXCEEDED_" + effectiveTimeoutMs + "MS");
            }
        }, effectiveTimeoutMs, TimeUnit.MILLISECONDS);

        activeTimers.put(execId, future);
        log.debug("[Stage 5 Watchdog] Started {}ms SLA timer for execution {}", effectiveTimeoutMs, execId);
    }

    /**
     * Stops and cancels the SLA countdown timer once execution enters COMPLETED or VERIFIED state.
     *
     * @param executionId transaction execution identifier
     */
    public void stopTimer(String executionId) {
        if (executionId == null) return;
        ScheduledFuture<?> future = activeTimers.remove(executionId);
        if (future != null && !future.isDone()) {
            future.cancel(false);
            log.debug("[Stage 5 Watchdog] Cancelled SLA timer for execution {} (Operation verified on hardware)", executionId);
        }
    }

    public boolean isShutdown() {
        return scheduler.isShutdown();
    }

    /**
     * Shuts down the internal scheduler.
     */
    public void shutdown() {
        activeTimers.values().forEach(f -> f.cancel(true));
        activeTimers.clear();
        scheduler.shutdownNow();
        log.info("[Stage 5 Watchdog] Watchdog scheduler terminated.");
    }
}
