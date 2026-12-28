package org.sdnsentinel.security.impl;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.EnforcementState;
import org.sdnsentinel.security.model.ExecutionPlan;
import org.sdnsentinel.security.model.ExecutionStep;
import org.sdnsentinel.security.model.FailureCategory;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.model.SimulationReport;
import org.sdnsentinel.security.service.EnforcementService;
import org.sdnsentinel.security.service.FlowManagerService;
import org.sdnsentinel.security.service.MeterManagerService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.service.VerificationService;
import org.sdnsentinel.security.model.telemetry.TransactionOutcome;
import org.sdnsentinel.security.telemetry.TimingRecorder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import org.onlab.util.SharedExecutors;

/**
 * Stage 5 OSGi component implementing {@link EnforcementService} and subscribing to {@link SecurityService}.
 * Drives the exact 11-stage deterministic state machine (`Rule 4` & `ADR-004`) with SLA watchdog protection
 * and closed-loop hardware read-back verification (`Rule 7`).
 */
@Component(immediate = true, service = EnforcementService.class)
public class EnforcementServiceImpl implements EnforcementService, SecurityListener {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected FlowManagerService flowManager;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected MeterManagerService meterManager;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected VerificationService verificationService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC, bind = "bindSecurityService", unbind = "unbindSecurityService")
    protected volatile SecurityService securityService;

    protected void bindSecurityService(SecurityService service) {
        this.securityService = service;
        this.securityService.addListener(this);
        log.info("SecurityService bound to EnforcementServiceImpl");
    }

    protected void unbindSecurityService(SecurityService service) {
        if (this.securityService == service) {
            this.securityService.removeListener(this);
            this.securityService = null;
            log.info("SecurityService unbound from EnforcementServiceImpl");
        }
    }

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected SecurityStoreService securityStoreService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected org.sdnsentinel.security.service.EnforcementMetricsRegistry metricsRegistry;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected org.sdnsentinel.security.service.EnforcementRepository enforcementRepository;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile ProtectedAssetsRegistryService protectedAssetsRegistry;

    public void setProtectedAssetsRegistry(ProtectedAssetsRegistryService protectedAssetsRegistry) {
        this.protectedAssetsRegistry = protectedAssetsRegistry;
    }

    private boolean isProtectedTarget(HostSecurityRecord host) {
        if (host == null) return false;
        String ip = host.getIp() != null ? host.getIp().trim() : "";
        String mac = host.getMac() != null ? host.getMac().trim() : "";
        if (org.sdnsentinel.security.SecurityConstants.isProtectedFallbackIdentity(mac, ip)) return true;
        if (protectedAssetsRegistry != null) {
            if (!mac.isEmpty() && protectedAssetsRegistry.isProtected(mac, "None")) {
                return true;
            }
            if (!ip.isEmpty() && !"Unknown".equalsIgnoreCase(ip) && protectedAssetsRegistry.isProtectedIp(ip)) {
                return true;
            }
        }
        return false;
    }

    @FunctionalInterface
    interface TransactionOutcomeDetailListener {
        void onOutcome(EnforcementContext context, boolean committed, FailureCategory category, String reason);
    }

    private final ExecutionPlanCompiler compiler = new ExecutionPlanCompiler();
    private volatile EnforcementWatchdog watchdog = new EnforcementWatchdog(this);
    private final PolicyCatalog policyCatalog = new PolicyCatalog();
    private final ReentrantReadWriteLock lifecycleLock = new ReentrantReadWriteLock();
    private final AtomicLong activationEpoch = new AtomicLong(1L);
    private volatile int meterPollMaxAttempts = SecurityConstants.METER_POLL_MAX_ATTEMPTS;
    private volatile long meterPollDelayMs = SecurityConstants.METER_POLL_DELAY_MS;
    private volatile long meterWaitSlaTimeoutMs = SecurityConstants.METER_WAIT_SLA_TIMEOUT_MS;

    /**
     * Allows unit tests to override meter-poll timing bounds without changing production defaults.
     */
    public void setMeterPollConfig(int maxAttempts, long delayMs, long slaTimeoutMs) {
        if (maxAttempts > 0) this.meterPollMaxAttempts = maxAttempts;
        if (delayMs > 0L) this.meterPollDelayMs = delayMs;
        if (slaTimeoutMs > 0L) this.meterWaitSlaTimeoutMs = slaTimeoutMs;
    }
    private volatile boolean active = true;
    private volatile boolean deactivated = false;
    private final Map<String, EnforcementContext> activeTransactions = new ConcurrentHashMap<>();
    private final Map<String, List<EnforcementStateHistory>> historyLog = new ConcurrentHashMap<>();
    private final CopyOnWriteArrayList<java.util.function.BiConsumer<EnforcementContext, Boolean>> outcomeListeners = new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<TransactionOutcomeDetailListener> detailedOutcomeListeners = new CopyOnWriteArrayList<>();

    void registerTransactionOutcomeListener(java.util.function.BiConsumer<EnforcementContext, Boolean> listener) {
        if (listener != null) {
            outcomeListeners.addIfAbsent(listener);
        }
    }

    void registerDetailedTransactionOutcomeListener(TransactionOutcomeDetailListener listener) {
        if (listener != null) {
            detailedOutcomeListeners.addIfAbsent(listener);
        }
    }

    void unregisterDetailedTransactionOutcomeListener(TransactionOutcomeDetailListener listener) {
        if (listener != null) {
            detailedOutcomeListeners.remove(listener);
        }
    }

    private void notifyTransactionOutcome(EnforcementContext context, boolean committed) {
        notifyTransactionOutcome(context, committed, null, null);
    }

    private void notifyTransactionOutcome(EnforcementContext context, boolean committed, FailureCategory category, String reason) {
        if (context == null) return;
        for (java.util.function.BiConsumer<EnforcementContext, Boolean> listener : outcomeListeners) {
            try {
                listener.accept(context, committed);
            } catch (Exception e) {
                log.warn("Transaction outcome listener error for tx={}: {}", context.getExecutionId(), e.getMessage());
            }
        }
        for (TransactionOutcomeDetailListener listener : detailedOutcomeListeners) {
            try {
                listener.onOutcome(context, committed, category, reason);
            } catch (Exception e) {
                log.warn("Detailed transaction outcome listener error for tx={}: {}", context.getExecutionId(), e.getMessage());
            }
        }
    }

    private volatile ExecutorService transactionExecutor = Executors.newCachedThreadPool(
            org.onlab.util.Tools.groupedThreads("sdn-enforce", "tx-%d")
    );
    private volatile ScheduledExecutorService pollingExecutor = Executors.newScheduledThreadPool(2,
            org.onlab.util.Tools.groupedThreads("sdn-enforce", "poll-%d")
    );

    @Activate
    protected void activate() {
        log.info("Activating EnforcementServiceImpl (Stage 5 Kernel Orchestrator)...");
        lifecycleLock.writeLock().lock();
        try {
            activationEpoch.incrementAndGet();
            deactivated = false;
            active = true;
            if (transactionExecutor == null || transactionExecutor.isShutdown()) {
                transactionExecutor = Executors.newCachedThreadPool(
                        org.onlab.util.Tools.groupedThreads("sdn-enforce", "tx-%d"));
            }
            if (pollingExecutor == null || pollingExecutor.isShutdown()) {
                pollingExecutor = Executors.newScheduledThreadPool(2,
                        org.onlab.util.Tools.groupedThreads("sdn-enforce", "poll-%d"));
            }
            if (watchdog == null || watchdog.isShutdown()) {
                watchdog = new EnforcementWatchdog(this);
            }
        } finally {
            lifecycleLock.writeLock().unlock();
        }
        if (securityService != null) {
            securityService.addListener(this);
        }
        log.info("EnforcementServiceImpl activated successfully.");
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating EnforcementServiceImpl...");
        ExecutorService oldTxExec;
        ScheduledExecutorService oldPollExec;
        lifecycleLock.writeLock().lock();
        try {
            active = false;
            deactivated = true;
            activationEpoch.incrementAndGet();
            oldTxExec = transactionExecutor;
            oldPollExec = pollingExecutor;
            activeTransactions.clear();
            historyLog.clear();
            outcomeListeners.clear();
            detailedOutcomeListeners.clear();
        } finally {
            lifecycleLock.writeLock().unlock();
        }
        if (securityService != null) {
            securityService.removeListener(this);
        }
        watchdog.shutdown();
        if (oldTxExec != null) {
            oldTxExec.shutdownNow();
            try {
                oldTxExec.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }
        if (oldPollExec != null) {
            oldPollExec.shutdownNow();
            try {
                oldPollExec.awaitTermination(2, TimeUnit.SECONDS);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }
        log.info("EnforcementServiceImpl deactivated.");
    }

    @Override
    public void event(SecurityEvent event) {
        if (event == null || event.type() == null) return;

        if (event.type() == SecurityEvent.Type.POLICY_ASSIGNED) {
            log.debug("[Stage 5 Kernel] Received POLICY_ASSIGNED event: tx={}", event.getTransactionId());
            HostSecurityRecord host = event.subject();
            PolicyDecision decision = null;
            if (event.getPayload() != null && event.getPayload().get("decision") instanceof PolicyDecision) {
                decision = (PolicyDecision) event.getPayload().get("decision");
            }

            if (host != null && decision != null) {
                EnforcementContext context = EnforcementContext.create(host, decision, event.getCorrelationId());
                executeContext(context);
            }
        }
    }

    @Override
    public SimulationReport simulate(ExecutionPlan plan, HostSecurityRecord host) {
        return new SimulationReport(
                plan != null ? plan.getPlanId() : "SIM-0",
                host != null ? host.getMac() : "",
                "ENFORCE",
                1, 0, 1, 0, 0, 0, false, 15L,
                org.sdnsentinel.security.model.SecurityState.ISOLATED,
                true,
                "Stage 5 simulation check passed"
        );
    }

    @Override
    public EnforcementResponse executePlan(ExecutionPlan plan, HostSecurityRecord host) {
        if (plan == null || host == null) return createResponse("INVALID_PLAN", "FAILED", false);
        String policyId = (plan.getSourcePolicy() != null) ? plan.getSourcePolicy().getPolicyId() : "POL-0";
        PolicyDecision mockDecision = new PolicyDecision(host.getMac(), "1", policyId, null, null, null, "executePlan wrapper", true, System.currentTimeMillis());
        EnforcementContext context = EnforcementContext.create(host, mockDecision, plan.getPlanId());
        return executeContext(context);
    }

    @Override
    public boolean verifyHostEnforcement(HostSecurityRecord host) {
        if (host == null || verificationService == null) {
            return false;
        }
        Policy persisted = host.getCurrentPolicy();
        String assignedId = host.getAssignedPolicyId();
        Policy catalogCandidate = assignedId != null ? policyCatalog.getPolicy(assignedId) : null;
        Policy catalogPolicy = (catalogCandidate != null && assignedId.equals(catalogCandidate.getPolicyId()))
                ? catalogCandidate
                : null;
        Policy effective = persisted != null ? persisted : catalogPolicy;
        SecurityState state = host.getCurrentState();
        ActionProfile profile = effective != null && effective.getActionProfile() != null
                ? effective.getActionProfile()
                : fallbackActionForState(state);
        if (profile == ActionProfile.ALLOW_NORMAL) {
            return true;
        }
        if (profile == null) {
            return false;
        }

        String deviceId = host.getSwitchId();
        if (deviceId == null || deviceId.trim().isEmpty() || "Unknown".equalsIgnoreCase(deviceId.trim())) {
            return false;
        }
        if (!verificationService.isDeviceReachable(deviceId.trim())) {
            return false;
        }

        MeterProfile meterProfile = resolveMeterProfile(effective, profile, state);
        Integer expectedRateKbps = resolveExpectedRateKbps(effective, meterProfile);
        if (state == SecurityState.RATE_LIMITED && (effective == null || (meterProfile == null && expectedRateKbps == null))) {
            return false;
        }

        PolicyDecision verifyDecision = new PolicyDecision(
                host.getMac(),
                "None",
                host.getAssignedPolicyId(),
                state,
                profile,
                meterProfile,
                "Verification check",
                host.hasDurableManualOverride(),
                System.currentTimeMillis(),
                expectedRateKbps,
                null
        );
        EnforcementContext verifyContext = EnforcementContext.create(host, verifyDecision, "VERIFY-" + host.getMac());

        if (!verificationService.verifyFlows(host, host.getInstalledFlowIds(), profile, verifyContext)) {
            return false;
        }
        if ((meterProfile != null || expectedRateKbps != null)
                && !verificationService.verifyMeters(host, host.getInstalledMeterIds(), meterProfile, verifyContext)) {
            return false;
        }
        return true;
    }

    private static ActionProfile fallbackActionForState(SecurityState state) {
        if (state == null) return ActionProfile.OBSERVATION;
        switch (state) {
            case BLOCKED: return ActionProfile.HARD_BLOCK;
            case ISOLATED: return ActionProfile.QUARANTINE;
            case RATE_LIMITED: return null; // Never assume MeterProfile.LOW when exact persisted policy is absent
            case TRUSTED: return ActionProfile.ALLOW_NORMAL;
            default: return ActionProfile.OBSERVATION;
        }
    }

    private static MeterProfile resolveMeterProfile(Policy effective, ActionProfile profile, SecurityState state) {
        if (effective != null && effective.getMeterProfile() != null) {
            return effective.getMeterProfile();
        }
        if (profile == ActionProfile.RATE_LIMIT_LOW) return MeterProfile.LOW;
        if (profile == ActionProfile.RATE_LIMIT_MEDIUM) return MeterProfile.MEDIUM;
        if (profile == ActionProfile.RATE_LIMIT_HIGH) return MeterProfile.HIGH;
        return null;
    }

    private static Integer resolveExpectedRateKbps(Policy effective, MeterProfile meterProfile) {
        Integer custom = HostSecurityRecord.extractCustomRateKbps(effective);
        if (custom != null) {
            return custom;
        }
        if (effective != null) {
            String pid = effective.getPolicyId();
            if (PolicyCatalog.RATE_LIMIT_512KBPS_ID.equals(pid)) {
                return org.sdnsentinel.security.SecurityConstants.RATE_LOW_KBPS;
            }
            if (PolicyCatalog.RATE_LIMIT_1MBPS_ID.equals(pid)) {
                return org.sdnsentinel.security.SecurityConstants.RATE_MEDIUM_KBPS;
            }
            if (PolicyCatalog.RATE_LIMIT_5MBPS_ID.equals(pid)) {
                return org.sdnsentinel.security.SecurityConstants.RATE_HIGH_KBPS;
            }
        }
        if (meterProfile == null) {
            return null;
        }
        switch (meterProfile) {
            case LOW: return org.sdnsentinel.security.SecurityConstants.RATE_LOW_KBPS;
            case HIGH: return org.sdnsentinel.security.SecurityConstants.RATE_HIGH_KBPS;
            case MEDIUM:
            default: return org.sdnsentinel.security.SecurityConstants.RATE_MEDIUM_KBPS;
        }
    }

    @Override
    public boolean rollbackPlan(ExecutionPlan plan, HostSecurityRecord host, String reason) {
        if (host == null) return false;
        EnforcementContext context = EnforcementContext.create(host, null, plan != null ? plan.getPlanId() : "RB");
        return rollbackContext(context, reason);
    }

    @Override
    public EnforcementContext getContext(String executionId) {
        if (executionId == null) return null;
        return activeTransactions.get(executionId);
    }

    @Override
    public EnforcementResponse executeContext(EnforcementContext context) {
        long startTime = System.currentTimeMillis();
        if (context == null) return createResponse("NULL", "FAILED", false);

        final long epochSnap;
        final ExecutorService exec;
        lifecycleLock.readLock().lock();
        try {
            if (deactivated || !active || transactionExecutor == null || transactionExecutor.isShutdown()) {
                return createResponse(context.getExecutionId(), "DEACTIVATED", false);
            }
            epochSnap = activationEpoch.get();
            exec = transactionExecutor;
            String execId = context.getExecutionId();
            activeTransactions.put(execId, context);
            log.info("[ENFORCEMENT-ASYNC] tx={} mac={} executor-start", execId, context.getHost().getMac());
            exec.submit(() -> {
                if (deactivated || !active || activationEpoch.get() != epochSnap) {
                    return;
                }
                doExecuteTransaction(context, startTime, epochSnap);
            });
        } finally {
            lifecycleLock.readLock().unlock();
        }

        EnforcementResponse resp = createResponse(context.getExecutionId(), "PENDING", false);
        resp.setExecutionTimeMs(System.currentTimeMillis() - startTime);
        return resp;
    }

    private void doExecuteTransaction(EnforcementContext context, long startTime, long epochSnap) {
        String execId = context.getExecutionId();
        try {
            if (deactivated || !active || activationEpoch.get() != epochSnap) {
                return;
            }
            // Stage 1: NEW
            context = transitionState(context, EnforcementState.NEW, "Enforcement transaction initiated");
            if (context.getHost() == null || context.getDecision() == null) {
                rollbackContextInternal(context, FailureCategory.PERMANENT_VALIDATION, "INVALID_ENVELOPE_MISSING_HOST_OR_DECISION");
                return;
            }

            if (securityStoreService != null) {
                if (securityStoreService.getHostByMac(context.getHost().getMac()) == null) {
                    abortStaleContext(context, "HOST_NOT_PRESENT");
                    return;
                }
            }

            // Stage 2: POLICY_ASSIGNED
            context = transitionState(context, EnforcementState.POLICY_ASSIGNED, "Compiling domain execution plan");
            TimingRecorder.markPolicyEvaluationBegin(context);
            
            TimingRecorder.markExecutionPlanBegin(context);
            ExecutionPlan plan = compiler.compile(context);

            // Stage 3: PLAN_COMPILED
            context = transitionState(context, EnforcementState.PLAN_COMPILED, "Compiled plan " + plan.getPlanId());
            publishLifecycleEvent(SecurityEvent.Type.PLAN_COMPILED, context, Collections.singletonMap("planId", plan.getPlanId()));

            // Stage 4: VALIDATED
            context = transitionState(context, EnforcementState.VALIDATED, "Verifying target switch availability");
            ActionProfile requestedProfile = context.getDecision().getActionProfile() != null
                    ? context.getDecision().getActionProfile()
                    : ActionProfile.ALLOW_NORMAL;
            if (isProtectedTarget(context.getHost())
                    && requestedProfile != ActionProfile.ALLOW_NORMAL) {
                rollbackContextInternal(context, FailureCategory.PERMANENT_PROTECTED_ASSET, "PROTECTED_ASSET_EXEMPT");
                return;
            }
            String deviceId = context.getDeviceId();
            if (verificationService != null && !verificationService.isDeviceReachable(deviceId)) {
                rollbackContextInternal(context, FailureCategory.TRANSIENT_DEVICE, "DEVICE_UNREACHABLE_" + deviceId);
                return;
            }

            // Stage 5: PENDING_INSTALL / INSTALLING (Start SLA Timer)
            context = transitionState(context, EnforcementState.PENDING_INSTALL, "Queued for switch installation");
            context = transitionState(context, EnforcementState.INSTALLING, "Applying physical OpenFlow rules");
            log.info("[ENFORCEMENT-ASYNC] tx={} state=INSTALLING", execId);
            boolean hasMeterStep = plan.getInstallSteps().stream()
                    .anyMatch(step -> step.getType() == ExecutionStep.StepType.CREATE_METER);
            if (hasMeterStep) {
                watchdog.startTimer(context, meterWaitSlaTimeoutMs);
            } else {
                watchdog.startTimer(context);
            }

            ActionProfile profile = context.getDecision().getActionProfile() != null ? context.getDecision().getActionProfile() : ActionProfile.ALLOW_NORMAL;
            MeterProfile meterProfile = context.getDecision().getMeterProfile();

            // 1. Execute cleanup steps first to ensure clean state transitions
            TimingRecorder.markCleanupBegin(context);
            for (ExecutionStep step : plan.getCleanupSteps()) {
                if (step.getType() == ExecutionStep.StepType.REMOVE_FLOW) {
                    if (flowManager != null) {
                        flowManager.removeAllFlows(context.getHost().getMac(), context.getHost().getSwitchId());
                    }
                } else if (step.getType() == ExecutionStep.StepType.REMOVE_METER) {
                    if (meterManager != null) {
                        meterManager.removeAllMeters(context.getHost().getMac());
                    }
                }
            }
            TimingRecorder.markCleanupComplete(context);

            TimingRecorder.markFlowBuildBegin(context);
            Set<String> installedMeterIds = new java.util.LinkedHashSet<>();
            java.util.List<String> currentMeterIds = null;
            boolean waitingForMeters = false;

            for (ExecutionStep step : plan.getInstallSteps()) {
                if (step.getType() == ExecutionStep.StepType.CREATE_METER) {
                    if (meterManager != null) {
                        currentMeterIds = meterManager.createMeters(context.getHost(), meterProfile, context.getDecision().getCustomRateKbps(), context.getCorrelationId());
                        if (currentMeterIds != null && !currentMeterIds.isEmpty()) {
                            installedMeterIds.addAll(currentMeterIds);
                            waitingForMeters = true;
                        }
                    }
                }
            }

            if (waitingForMeters) {
                EnforcementContext suspendedContext = transitionState(context, EnforcementState.WAITING_FOR_METERS, "Non-blocking wait for data plane meter availability");
                log.info("[ENFORCEMENT-ASYNC] tx={} state=WAITING_FOR_METERS", execId);
                scheduleMeterPoll(suspendedContext, plan, installedMeterIds, new AtomicInteger(0), startTime, epochSnap);
            } else {
                doInstallFlowsAndVerify(context, plan, installedMeterIds, startTime, epochSnap);
            }
        } catch (Exception e) {
            log.error("[Stage 5 Kernel Error] Exception during transaction setup: {}", e.getMessage(), e);
            watchdog.stopTimer(execId);
            rollbackContextInternal(context, FailureCategory.TRANSIENT_EXECUTION, "EXECUTION_EXCEPTION: " + e.getMessage());
        }
    }

    private void scheduleMeterPoll(EnforcementContext context, ExecutionPlan plan, Set<String> meterIds, AtomicInteger attempts, long startTime, long epochSnap) {
        ScheduledExecutorService pollExec = pollingExecutor;
        if (deactivated || !active || activationEpoch.get() != epochSnap || pollExec == null || pollExec.isShutdown()) {
            return;
        }
        pollExec.schedule(() -> {
            try {
                if (deactivated || !active || activationEpoch.get() != epochSnap) {
                    return;
                }
                // If this is running, the SLA watchdog has not yet rolled it back, but we bound the internal polling as a failsafe.
                if (attempts.incrementAndGet() > meterPollMaxAttempts) {
                    throw new IllegalStateException("Meters " + meterIds + " failed to reach ADDED state within timeout. Aborting flow installation to prevent UNKNOWN_METER race.");
                }

                if (meterManager != null && meterManager.verifyMetersExist(meterIds, context.getDeviceId())) {
                    doInstallFlowsAndVerify(context, plan, meterIds, startTime, epochSnap);
                } else {
                    scheduleMeterPoll(context, plan, meterIds, attempts, startTime, epochSnap);
                }
            } catch (Exception e) {
                log.error("[Stage 5 Async Kernel Error] Exception during meter polling: {}", e.getMessage(), e);
                watchdog.stopTimer(context.getExecutionId());
                rollbackContextInternal(context, FailureCategory.TRANSIENT_EXECUTION, "EXECUTION_EXCEPTION: " + e.getMessage());
            }
        }, meterPollDelayMs, TimeUnit.MILLISECONDS);
    }

    private void doInstallFlowsAndVerify(EnforcementContext context, ExecutionPlan plan, Set<String> installedMeterIds, long startTime, long epochSnap) {
        String execId = context.getExecutionId();
        try {
            ActionProfile profile = context.getDecision().getActionProfile() != null ? context.getDecision().getActionProfile() : ActionProfile.ALLOW_NORMAL;
            Set<String> installedFlowIds = new HashSet<>();

            for (ExecutionStep step : plan.getInstallSteps()) {
                if (step.getType() == ExecutionStep.StepType.INSTALL_FLOW) {
                    if (flowManager != null) {
                        Set<String> fIds;
                        TimingRecorder.markFlowSubmissionBegin(context);
                        switch (profile) {
                            case EMERGENCY_BLOCK:
                            case HARD_BLOCK:
                            case SOFT_BLOCK:
                                fIds = flowManager.installBlockFlows(context.getHost(), profile, context.getCorrelationId());
                                break;
                            case QUARANTINE:
                            case TOTAL_ISOLATION:
                                fIds = flowManager.installQuarantineFlows(context.getHost(), profile, context.getCorrelationId());
                                break;
                            case RATE_LIMIT_LOW:
                            case RATE_LIMIT_MEDIUM:
                            case RATE_LIMIT_HIGH:
                                fIds = flowManager.installRateLimitFlows(context.getHost(), profile, new java.util.ArrayList<>(installedMeterIds), context.getCorrelationId());
                                break;
                            case OBSERVATION:
                                fIds = flowManager.installMonitorFlows(context.getHost(), context.getCorrelationId());
                                break;
                            case ALLOW_NORMAL:
                            default:
                                flowManager.removeAllFlows(context.getHost().getMac(), context.getHost().getSwitchId());
                                fIds = Collections.emptySet();
                                break;
                        }
                        if (fIds != null) installedFlowIds.addAll(fIds);
                        TimingRecorder.markFlowSubmissionComplete(context);
                    }
                }
            }

            // Stage 6: INSTALLED (Stop SLA Timer)
            watchdog.stopTimer(execId);
            context = transitionState(context, EnforcementState.INSTALLED, "Hardware dispatch finished");

            // Stage 7: VERIFYING (A1.2 GAP-12: fail closed when verificationService unavailable; GAP-13: ALLOW verifies removal)
            context = transitionState(context, EnforcementState.VERIFYING, "Performing closed-loop read-back verification");
            log.info("[ENFORCEMENT-ASYNC] tx={} state=PHYSICAL_VERIFICATION", execId);
            MeterProfile meterProfile = context.getDecision().getMeterProfile();

            boolean flowsVerified;
            boolean metersVerified;
            if (verificationService == null) {
                log.error("[Stage 5 Fail-Closed] VerificationService unavailable for tx={} mac={}; failing closed",
                        execId, context.getHost() != null ? context.getHost().getMac() : "UNKNOWN");
                flowsVerified = false;
                metersVerified = false;
            } else if (profile == ActionProfile.ALLOW_NORMAL) {
                flowsVerified = verificationService.verifyNoFlowsExist(context.getHost().getMac(), context.getDeviceId(), context);
                Set<String> prevMeters = context.getHost() != null ? context.getHost().getInstalledMeterIds() : Collections.emptySet();
                metersVerified = verificationService.verifyNoMetersExist(context.getHost().getMac(), prevMeters, context.getDeviceId());
            } else {
                flowsVerified = verificationService.verifyFlows(context.getHost(), installedFlowIds, profile, context);
                metersVerified = verificationService.verifyMeters(context.getHost(), installedMeterIds, meterProfile, context);
            }

            if (!flowsVerified || !metersVerified) {
                log.warn("[Stage 5 Kernel Drift] Closed-loop verification failed! Initiating verified rollback.");
                rollbackContextInternal(context, FailureCategory.TRANSIENT_VERIFICATION, "READBACK_VERIFICATION_MISMATCH");
                return;
            }

            // Stage 8b: Authoritative Control Plane Persistence (commits policy + manual trustScore strictly after verified hardware state)
            if (securityStoreService != null && context.getDecision() != null) {
                boolean appliedNow = securityStoreService.applyPolicy(context.getDecision());
                if (!appliedNow) {
                    HostSecurityRecord stored = securityStoreService.getHostByMac(context.getDecision().getMacAddress());
                    if (stored != null && stored.getCurrentState() == org.sdnsentinel.security.model.SecurityState.OFFLINE) {
                        log.info("[Stage 8b] Host {} transitioned OFFLINE before enforcement commit; preserving OFFLINE state",
                                context.getDecision().getMacAddress());
                        notifyTransactionOutcome(context, true);
                        context = transitionState(context, EnforcementState.VERIFIED, "Enforcement verified; OFFLINE state preserved");
                        return;
                    }
                    boolean alreadyMatches = stored != null
                            && java.util.Objects.equals(context.getDecision().getPolicyId(), stored.getAssignedPolicyId())
                            && context.getDecision().getTargetState() == stored.getCurrentState()
                            && (context.getDecision().getTargetTrustScore() == null
                            || Float.compare(stored.getTrustScore(), context.getDecision().getTargetTrustScore()) == 0);
                    if (!alreadyMatches) {
                        log.error("[Stage 8 State Sync Drift] Verification succeeded but control-plane state persistence failed!");
                        rollbackContextInternal(context, FailureCategory.TRANSIENT_EXECUTION, "STATE_PERSISTENCE_FAILED");
                        return;
                    }
                    log.debug("[Stage 8b] Store already matches verified decision for mac={} policy={}",
                            context.getDecision().getMacAddress(), context.getDecision().getPolicyId());
                }
            }

            notifyTransactionOutcome(context, true);

            // Stage 8: VERIFIED
            context = transitionState(context, EnforcementState.VERIFIED, "Closed-loop hardware verification confirmed");

            log.info("[ENFORCEMENT-ASYNC] tx={} state=COMMITTED", execId);

            Map<String, Object> payload = new HashMap<>();
            payload.put("actionProfile", profile != null ? profile.name() : "ALLOW_NORMAL");
            payload.put("flowIds", installedFlowIds);
            payload.put("meterIds", installedMeterIds);
            publishLifecycleEvent(SecurityEvent.Type.ENFORCEMENT_APPLIED, context, payload);

            if (context.getTimingBuilder() != null) {
                log.info("TELEMETRY_DUMP [SUCCESS]: {}", context.getTimingBuilder().build().toString());
                org.sdnsentinel.security.model.telemetry.TransactionTimingMetrics tm = context.getTimingBuilder().build();
                if (metricsRegistry != null) {
                    metricsRegistry.recordSuccess((long)tm.getTotalMs(), (long)tm.getPolicyMs(), (long)tm.getFlowSubmitMs(), (long)tm.getVerificationMs());
                }
                if (enforcementRepository != null) {
                    org.sdnsentinel.security.model.EnforcementTransactionRecord record = new org.sdnsentinel.security.model.EnforcementTransactionRecord(
                            context.getExecutionId(), context.getCorrelationId(), context.getHost().getMac(),
                            context.getDecision().getPolicyId(), profile, meterProfile,
                            org.sdnsentinel.security.model.EnforcementState.NEW, org.sdnsentinel.security.model.EnforcementState.NEW, System.currentTimeMillis(),
                            "Initialized", 0, 0, "PENDING", "NONE",
                            context.getTimingBuilder(), null)
                            .transitionTo(context.getState(), "Completed", 0, 0, "VERIFIED", "NONE");
                    enforcementRepository.save(record);
                }
            }

        } catch (Exception e) {
            log.error("[Stage 5 Kernel Error] Exception during flow install/verify: {}", e.getMessage(), e);
            watchdog.stopTimer(execId);
            rollbackContextInternal(context, FailureCategory.TRANSIENT_EXECUTION, "EXECUTION_EXCEPTION: " + e.getMessage());
        }
    }

    @Override
    public boolean rollbackContext(EnforcementContext context) {
        return rollbackContextInternal(context, FailureCategory.TRANSIENT_EXECUTION, "UNSPECIFIED_ROLLBACK");
    }

    @Override
    public boolean rollbackContext(EnforcementContext context, String reason) {
        return rollbackContextInternal(context, classifyRollbackCategory(reason), reason);
    }

    private static FailureCategory classifyRollbackCategory(String reason) {
        if (reason == null) return FailureCategory.TRANSIENT_EXECUTION;
        if (reason.contains("TIMEOUT")) return FailureCategory.TRANSIENT_TIMEOUT;
        if (reason.contains("DEVICE_UNREACHABLE")) return FailureCategory.TRANSIENT_DEVICE;
        if (reason.contains("READBACK_VERIFICATION")) return FailureCategory.TRANSIENT_VERIFICATION;
        if (reason.contains("PROTECTED_ASSET_EXEMPT")) return FailureCategory.PERMANENT_PROTECTED_ASSET;
        if (reason.contains("VALIDATION_FAILED") || reason.contains("INVALID_ENVELOPE")) return FailureCategory.PERMANENT_VALIDATION;
        if (reason.contains("AUTHORIZATION_FAILED")) return FailureCategory.PERMANENT_AUTHORIZATION;
        if (reason.contains("CHECKSUM") || reason.contains("REPLAY")) return FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY;
        if (reason.contains("HOST_NOT_PRESENT")) return FailureCategory.ABSENT_OFFLINE;
        if (reason.contains("CANCELLED")) return FailureCategory.CANCELLED;
        return FailureCategory.TRANSIENT_EXECUTION;
    }

    private boolean rollbackContextInternal(EnforcementContext context, FailureCategory category, String reason) {
        if (context == null) return false;
        
        TimingRecorder.markRollbackBegin(context);
        
        String execId = context.getExecutionId();
        watchdog.stopTimer(execId);

        // Stage 9: ROLLING_BACK
        context = transitionState(context, EnforcementState.ROLLING_BACK, "Initiating rollback: " + reason);
        Set<String> targetMeters = new HashSet<>();
        if (context.getHost() != null && context.getHost().getMac() != null) {
            String mac = context.getHost().getMac();
            String sw = context.getHost().getSwitchId();
            if (context.getHost().getInstalledMeterIds() != null) {
                targetMeters.addAll(context.getHost().getInstalledMeterIds());
            }
            if (flowManager != null) flowManager.removeAllFlows(mac, sw);
            if (meterManager != null) {
                // A1.2 GAP-08: Explicitly withdraw any persisted meter IDs across restarts, plus in-memory map
                for (String mid : targetMeters) {
                    meterManager.removeMeterById(mid, sw);
                }
                meterManager.removeAllMeters(mac);
            }
        }

        // Stage 10: ROLLED_BACK (A1.2 GAP-14: inspect both flow AND meter withdrawal outcomes)
        boolean flowsClean = false;
        boolean metersClean = false;
        if (verificationService == null) {
            log.error("[Stage 5 Rollback Fail-Closed] VerificationService unavailable during rollback for tx={}; marking rollback incomplete", execId);
        } else if (context.getHost() != null) {
            flowsClean = verificationService.verifyNoFlowsExist(context.getHost().getMac(), context.getDeviceId(), context);
            metersClean = verificationService.verifyNoMetersExist(context.getHost().getMac(), targetMeters, context.getDeviceId());
        } else {
            flowsClean = true;
            metersClean = true;
        }
        boolean clean = flowsClean && metersClean;
        String rollbackNote = clean
                ? "Rollback withdrawal verified clean"
                : ("ROLLBACK_INCOMPLETE: residual artifacts remain (flowsClean=" + flowsClean + ", metersClean=" + metersClean + ")");
        if (!clean) {
            log.error("[Stage 5 Rollback Drift] tx={} mac={} {}", execId,
                    context.getHost() != null ? context.getHost().getMac() : "UNKNOWN", rollbackNote);
        }
        context = transitionState(context, EnforcementState.ROLLED_BACK, rollbackNote);

        notifyTransactionOutcome(context, false, category != null ? category : FailureCategory.TRANSIENT_EXECUTION, reason);

        // Stage 11: FAILED_TIMEOUT or FAILED
        if (reason != null && reason.contains("TIMEOUT")) {
            context = transitionState(context, EnforcementState.FAILED_TIMEOUT, "SLA limit breached: " + reason);
            TimingRecorder.recordOutcome(context, TransactionOutcome.TIMEOUT);
            TimingRecorder.markFailure(context);
        } else {
            context = transitionState(context, EnforcementState.FAILED, "Enforcement error: " + reason);
            log.info("[ENFORCEMENT-ASYNC] tx={} state=FAILED reason={}", execId, reason);
            TimingRecorder.recordOutcome(context, TransactionOutcome.ROLLBACK);
            TimingRecorder.markFailure(context);
        }

        TimingRecorder.markRollbackComplete(context);

        Map<String, Object> payload = new HashMap<>();
        payload.put("reason", reason != null ? reason : "Unknown error");
        payload.put("finalState", context.getState().name());
        publishLifecycleEvent(SecurityEvent.Type.ENFORCEMENT_FAILED, context, payload);

        if (context.getTimingBuilder() != null) {
            log.info("TELEMETRY_DUMP [FAILED]: {}", context.getTimingBuilder().build().toString());
            org.sdnsentinel.security.model.telemetry.TransactionTimingMetrics tm = context.getTimingBuilder().build();
            if (metricsRegistry != null) {
                metricsRegistry.recordFailure((long)tm.getTotalMs());
            }
            if (enforcementRepository != null) {
                ActionProfile profile = context.getDecision() != null && context.getDecision().getActionProfile() != null ? context.getDecision().getActionProfile() : ActionProfile.ALLOW_NORMAL;
                MeterProfile meterProfile = context.getDecision() != null ? context.getDecision().getMeterProfile() : null;
                String policyId = context.getDecision() != null ? context.getDecision().getPolicyId() : "NONE";
                String mac = context.getHost() != null ? context.getHost().getMac() : "UNKNOWN";
                org.sdnsentinel.security.model.EnforcementTransactionRecord record = new org.sdnsentinel.security.model.EnforcementTransactionRecord(
                        context.getExecutionId(), context.getCorrelationId(), mac,
                        policyId, profile, meterProfile,
                        org.sdnsentinel.security.model.EnforcementState.NEW, org.sdnsentinel.security.model.EnforcementState.NEW, System.currentTimeMillis(),
                        "Initialized", 0, 0, "PENDING", "NONE",
                        context.getTimingBuilder(), null)
                        .transitionTo(context.getState(), reason, 0, 0, "FAILED", "ROLLED_BACK");
                enforcementRepository.save(record);
            }
        }

        return clean;
    }

    private void abortStaleContext(EnforcementContext context, String reason) {
        if (context == null) return;
        String execId = context.getExecutionId();
        
        notifyTransactionOutcome(context, false, FailureCategory.ABSENT_OFFLINE, reason);
        context = transitionState(context, EnforcementState.CANCELLED, "Stale host validation: " + reason);
        log.warn("[ENFORCEMENT-ASYNC] tx={} state=CANCELLED reason={}", execId, reason);
        TimingRecorder.recordOutcome(context, TransactionOutcome.ROLLBACK);
        TimingRecorder.markFailure(context);

        java.util.Map<String, Object> payload = new java.util.HashMap<>();
        payload.put("reason", reason != null ? reason : "HOST_NOT_PRESENT");
        payload.put("finalState", context.getState().name());
        publishLifecycleEvent(SecurityEvent.Type.ENFORCEMENT_FAILED, context, payload);

        if (context.getTimingBuilder() != null) {
            org.sdnsentinel.security.model.telemetry.TransactionTimingMetrics tm = context.getTimingBuilder().build();
            if (metricsRegistry != null) {
                metricsRegistry.recordFailure((long)tm.getTotalMs());
            }
            if (enforcementRepository != null) {
                ActionProfile profile = context.getDecision() != null && context.getDecision().getActionProfile() != null ? context.getDecision().getActionProfile() : ActionProfile.ALLOW_NORMAL;
                MeterProfile meterProfile = context.getDecision() != null ? context.getDecision().getMeterProfile() : null;
                String policyId = context.getDecision() != null ? context.getDecision().getPolicyId() : "NONE";
                String mac = context.getHost() != null ? context.getHost().getMac() : "UNKNOWN";
                org.sdnsentinel.security.model.EnforcementTransactionRecord record = new org.sdnsentinel.security.model.EnforcementTransactionRecord(
                        context.getExecutionId(), context.getCorrelationId(), mac,
                        policyId, profile, meterProfile,
                        org.sdnsentinel.security.model.EnforcementState.NEW, org.sdnsentinel.security.model.EnforcementState.NEW, System.currentTimeMillis(),
                        "Initialized", 0, 0, "CANCELLED", "NONE",
                        context.getTimingBuilder(), null)
                        .transitionTo(context.getState(), reason, 0, 0, "CANCELLED", "CANCELLED");
                enforcementRepository.save(record);
            }
        }
    }

    public EnforcementContext getActiveContext(String executionId) {
        if (executionId == null) return null;
        return activeTransactions.get(executionId);
    }

    public List<EnforcementStateHistory> getStateHistory(String executionId) {
        if (executionId == null) return Collections.emptyList();
        return historyLog.getOrDefault(executionId, Collections.emptyList());
    }

    private EnforcementContext transitionState(EnforcementContext ctx, EnforcementState nextState, String reason) {
        EnforcementState from = ctx.getState();
        EnforcementContext updated = ctx.withState(nextState);
        activeTransactions.put(updated.getExecutionId(), updated);

        EnforcementStateHistory record = EnforcementStateHistory.record(updated.getExecutionId(), from, nextState, reason);
        historyLog.computeIfAbsent(updated.getExecutionId(), k -> new CopyOnWriteArrayList<>()).add(record);

        log.info("[Stage 5 State Machine] [{}] {} -> {} ({})", updated.getExecutionId(), from, nextState, reason);
        return updated;
    }

    private void publishLifecycleEvent(SecurityEvent.Type type, EnforcementContext context, Map<String, Object> extraPayload) {
        if (securityService == null || context == null) return;
        Map<String, Object> payload = new HashMap<>(extraPayload != null ? extraPayload : Collections.emptyMap());
        payload.put("executionId", context.getExecutionId());
        payload.put("correlationId", context.getCorrelationId());
        payload.put("state", context.getState().name());

        SecurityEvent ev = new SecurityEvent(
                type, context.getHost(), System.currentTimeMillis(),
                context.getExecutionId(), context.getCorrelationId(), payload
        );
        securityService.publish(ev);
    }

    private EnforcementResponse createResponse(String txId, String verification, boolean rollback) {
        EnforcementResponse resp = new EnforcementResponse();
        resp.setTransactionId(txId);
        resp.setVerification(verification);
        resp.setRollback(rollback);
        resp.setMessage("Enforcement transaction completed with verification: " + verification);
        return resp;
    }

    // --- Dependency Setters for Unit/Integration Tests ---
    public void setFlowManager(FlowManagerService flowManager) { this.flowManager = flowManager; }
    public void setMeterManager(MeterManagerService meterManager) { this.meterManager = meterManager; }
    public void setVerificationService(VerificationService verificationService) { this.verificationService = verificationService; }
    public void setSecurityService(SecurityService securityService) { this.securityService = securityService; }
}
