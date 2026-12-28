package org.sdnsentinel.security.impl;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.impl.coordinator.EnforcementTransactionCoordinator;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandAuditRecord;
import org.sdnsentinel.security.model.CommandContext;
import org.sdnsentinel.security.model.CommandStatus;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.FailureCategory;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.EnforcementCommandBus;
import org.sdnsentinel.security.service.EnforcementService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.service.command.CancelTransactionCommand;
import org.sdnsentinel.security.service.command.CommandDispatchResult;
import org.sdnsentinel.security.service.command.CommandTimestamps;
import org.sdnsentinel.security.service.command.EnforcementCommand;
import org.sdnsentinel.security.service.command.ManualEnforcementCommand;
import org.sdnsentinel.security.service.command.RunDemoScenarioCommand;
import org.sdnsentinel.security.telemetry.TimingRecorder;
import org.sdnsentinel.security.validation.AuthorizationResult;
import org.sdnsentinel.security.validation.AuthorizationValidator;
import org.sdnsentinel.security.validation.CommandValidationResult;
import org.sdnsentinel.security.validation.CommandValidator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.DoubleSupplier;
import java.util.function.LongSupplier;

/**
 * Stage 5 OSGi component implementing {@link EnforcementCommandBus}.
 * Decouples PolicyEngine evaluation from physical data plane execution by enqueueing and dispatching
 * immutable {@link EnforcementContext} envelopes (`Rule 5.1`).
 */
@Component(immediate = true, service = EnforcementCommandBus.class)
public class EnforcementCommandBusImpl implements EnforcementCommandBus {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected EnforcementService enforcementService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected AuditService auditService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected EnforcementTransactionCoordinator coordinator;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile SecurityStoreService securityStore;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile ProtectedAssetsRegistryService protectedAssetsRegistry;

    public static final long DEFAULT_INITIAL_RETRY_DELAY_MS = 1_000L;
    public static final long DEFAULT_MAX_RETRY_DELAY_MS = 30_000L;
    public static final int DEFAULT_MAX_RETRY_ATTEMPTS = 5;
    public static final int DEFAULT_MAX_RETRY_ENTRIES = 1024;
    public static final int MAX_REJECTION_CATEGORIES = 1024;
    public static final long DEFAULT_RETRY_TICK_INTERVAL_MS = 250L;
    public static final double DEFAULT_RETRY_JITTER_FRACTION = 0.15;

    private final PolicyCatalog policyCatalog = new PolicyCatalog();

    /**
     * Lifecycle-scoped state container owning all per-activation maps, locks, and retry capacity slots.
     * Swapped atomically under {@code lifecycleLock.writeLock()} on deactivation/reactivation so
     * deactivation never acquires per-MAC locks or clears shared in-use maps.
     */
    private static final class BusEpochState {
        final long epoch;
        final AtomicInteger reservedRetrySlots = new AtomicInteger(0);
        final Map<String, EnforcementContext> activeContexts = new ConcurrentHashMap<>();
        final ConcurrentHashMap<String, RetryEntry> retryEntries = new ConcurrentHashMap<>();
        final ConcurrentHashMap<String, AtomicLong> txGenerationByMac = new ConcurrentHashMap<>();
        final ConcurrentHashMap<String, Long> execIdToGeneration = new ConcurrentHashMap<>();
        final Map<String, String> activePoliciesByMac = new ConcurrentHashMap<>();
        final Map<String, String> inFlightPoliciesByMac = new ConcurrentHashMap<>();
        final Map<String, CommandDispatchResult> idempotencyCache = new ConcurrentHashMap<>();
        final Map<String, Boolean> manualOverrideActive = new ConcurrentHashMap<>();
        final Map<String, PendingBusMutation> pendingMutations = new ConcurrentHashMap<>();
        final Map<String, Boolean> enforcementVerificationPending = new ConcurrentHashMap<>();
        final Map<String, Long> hydratedVersionByMac = new ConcurrentHashMap<>();
        final Set<String> startupPendingSeeded = ConcurrentHashMap.newKeySet();
        final Map<String, PendingIntentRef> pendingIntentRefByMac = new ConcurrentHashMap<>();
        // Dedicated leaf lock guarding bounded FIFO LinkedHashMap (never nests macLock/lifecycleLock/I/O).
        private final Object rejectionCategoriesLock = new Object();
        private final Map<String, FailureCategory> rejectionCategories = new java.util.LinkedHashMap<>(16, 0.75f, false);
        private volatile int maxRejectionCategories = MAX_REJECTION_CATEGORIES;
        final ConcurrentHashMap<String, Lock> macLocks = new ConcurrentHashMap<>();
        volatile EnforcementServiceImpl.TransactionOutcomeDetailListener outcomeListener;

        BusEpochState(long epoch) {
            this.epoch = epoch;
        }

        void recordRejectionCategory(String key, FailureCategory category) {
            if (key == null || category == null) {
                return;
            }
            String trimmed = key.trim();
            if (trimmed.isEmpty()) {
                return;
            }
            synchronized (rejectionCategoriesLock) {
                if (rejectionCategories.containsKey(trimmed)) {
                    // Update category in-place without increasing entry count or altering FIFO eviction order.
                    rejectionCategories.put(trimmed, category);
                    return;
                }
                int cap = Math.max(1, maxRejectionCategories);
                while (rejectionCategories.size() >= cap) {
                    java.util.Iterator<String> it = rejectionCategories.keySet().iterator();
                    if (!it.hasNext()) {
                        break;
                    }
                    it.next();
                    it.remove();
                }
                rejectionCategories.put(trimmed, category);
            }
        }

        FailureCategory getRejectionCategory(String key) {
            if (key == null) {
                return null;
            }
            String trimmed = key.trim();
            synchronized (rejectionCategoriesLock) {
                return rejectionCategories.get(trimmed);
            }
        }

        int getRejectionCategoryCount() {
            synchronized (rejectionCategoriesLock) {
                return rejectionCategories.size();
            }
        }

        Map<FailureCategory, Integer> getRetainedRejectionCategoryCounts() {
            java.util.EnumMap<FailureCategory, Integer> counts = new java.util.EnumMap<>(FailureCategory.class);
            synchronized (rejectionCategoriesLock) {
                for (FailureCategory fc : rejectionCategories.values()) {
                    counts.merge(fc, 1, Integer::sum);
                }
            }
            return java.util.Collections.unmodifiableMap(counts);
        }

        void setMaxRejectionCategories(int cap) {
            if (cap < 1) {
                throw new IllegalArgumentException("maxRejectionCategories must be >= 1");
            }
            synchronized (rejectionCategoriesLock) {
                this.maxRejectionCategories = cap;
                while (rejectionCategories.size() > cap) {
                    java.util.Iterator<String> it = rejectionCategories.keySet().iterator();
                    if (!it.hasNext()) {
                        break;
                    }
                    it.next();
                    it.remove();
                }
            }
        }

        Lock macLock(String macKey) {
            return macLocks.computeIfAbsent(macKey, k -> new ReentrantLock(true));
        }

        long nextGeneration(String macKey) {
            if (macKey == null) {
                return 0L;
            }
            return txGenerationByMac.computeIfAbsent(macKey, k -> new AtomicLong(0L)).incrementAndGet();
        }

        long latestGeneration(String macKey) {
            if (macKey == null) {
                return 0L;
            }
            AtomicLong seq = txGenerationByMac.get(macKey);
            return seq != null ? seq.get() : 0L;
        }
    }

    // Strict global lock hierarchy: lifecycleLock (outermost) -> state.macLock (innermost, at most one).
    private final ReentrantReadWriteLock lifecycleLock = new ReentrantReadWriteLock();
    private final AtomicLong epochSeq = new AtomicLong(1L);
    private volatile BusEpochState currentState = new BusEpochState(1L);
    private final AtomicBoolean hydrated = new AtomicBoolean(false);
    private volatile boolean active = false;
    private volatile boolean deactivated = false;

    private volatile long initialRetryDelayMs = DEFAULT_INITIAL_RETRY_DELAY_MS;
    private volatile long maxRetryDelayMs = DEFAULT_MAX_RETRY_DELAY_MS;
    private volatile int maxRetryAttempts = DEFAULT_MAX_RETRY_ATTEMPTS;
    private volatile int maxRetryEntries = DEFAULT_MAX_RETRY_ENTRIES;
    private volatile int maxPendingManualIntents = SecurityStoreService.MAX_PENDING_MANUAL_INTENTS;
    private static final ObjectMapper INTENT_MAPPER = new ObjectMapper();
    private volatile long retryTickIntervalMs = DEFAULT_RETRY_TICK_INTERVAL_MS;
    private volatile double retryJitterFraction = DEFAULT_RETRY_JITTER_FRACTION;
    private volatile LongSupplier clock = System::currentTimeMillis;
    private volatile DoubleSupplier jitterSource = () -> ThreadLocalRandom.current().nextDouble();
    private volatile ScheduledExecutorService retryScheduler;
    private volatile ScheduledFuture<?> retrySchedulerFuture;

    private static final class PendingIntentRef {
        final String commandId;
        final long intentGeneration;
        final String intentType; // "ENFORCE" or "RELEASE"
        final String policyId;
        final int basePolicyVersion;
        final long baseStoreVersion;
        final String baseStorePolicyId;

        PendingIntentRef(String commandId, long intentGeneration, String intentType, String policyId,
                         int basePolicyVersion, long baseStoreVersion, String baseStorePolicyId) {
            this.commandId = commandId;
            this.intentGeneration = intentGeneration;
            this.intentType = intentType;
            this.policyId = policyId;
            this.basePolicyVersion = basePolicyVersion;
            this.baseStoreVersion = baseStoreVersion;
            this.baseStorePolicyId = baseStorePolicyId;
        }
    }

    private static final class ParsedPendingIntent {
        final int schemaVersion;
        final String intentType;
        final String mac;
        final String commandId;
        final String idempotencyKey;
        final long intentGeneration;
        final String policyId;
        final String targetState;
        final String actionProfile;
        final String meterProfile;
        final Integer customRateKbps;
        final String operator;
        final String ticket;
        final String reason;
        final int basePolicyVersion;
        final long baseStoreVersion;
        final String baseStorePolicyId;
        final long createdAtMs;
        final String status;

        ParsedPendingIntent(int schemaVersion, String intentType, String mac, String commandId,
                            String idempotencyKey, long intentGeneration, String policyId,
                            String targetState, String actionProfile, String meterProfile,
                            Integer customRateKbps, String operator, String ticket, String reason,
                            int basePolicyVersion, long baseStoreVersion, String baseStorePolicyId,
                            long createdAtMs, String status) {
            this.schemaVersion = schemaVersion;
            this.intentType = intentType;
            this.mac = mac;
            this.commandId = commandId;
            this.idempotencyKey = idempotencyKey;
            this.intentGeneration = intentGeneration;
            this.policyId = policyId;
            this.targetState = targetState;
            this.actionProfile = actionProfile;
            this.meterProfile = meterProfile;
            this.customRateKbps = customRateKbps;
            this.operator = operator;
            this.ticket = ticket;
            this.reason = reason;
            this.basePolicyVersion = basePolicyVersion;
            this.baseStoreVersion = baseStoreVersion;
            this.baseStorePolicyId = baseStorePolicyId;
            this.createdAtMs = createdAtMs;
            this.status = status;
        }

        PendingIntentRef toRef() {
            return new PendingIntentRef(commandId, intentGeneration, intentType, policyId,
                    basePolicyVersion, baseStoreVersion, baseStorePolicyId);
        }

        boolean isRelease() {
            return "RELEASE".equalsIgnoreCase(intentType);
        }
    }

    private static final class RetryEntry {
        final String macKey;
        volatile HostSecurityRecord host;
        volatile EnforcementContext context;
        volatile String policyId;
        // Option A scope: matches HostSecurityRecord.getPolicyVersion() (32-bit int);
        // 64-bit txGeneration provides monotonic transaction fencing.
        volatile int policyVersion;
        volatile long baseStoreVersion;
        volatile String baseStorePolicyId;
        volatile String commandId;
        volatile String intentType;
        volatile long intentGeneration;
        volatile boolean manualOverride;
        volatile long txGeneration;
        volatile int retryCount;
        volatile long nextRetryAtMs;
        volatile long lastAttemptAtMs;
        volatile boolean inFlight;
        volatile boolean exhausted;
        volatile String lastFailureReason;

        RetryEntry(String macKey, HostSecurityRecord host, EnforcementContext context, String policyId,
                   int policyVersion, boolean manualOverride, long txGeneration, long nextRetryAtMs,
                   String lastFailureReason) {
            this(macKey, host, context, policyId, policyVersion,
                    host != null ? host.getVersion() : 0L,
                    host != null ? host.getAssignedPolicyId() : PolicyCatalog.DEFAULT_MONITORED_ID,
                    null, "ENFORCE", 0L,
                    manualOverride, txGeneration, nextRetryAtMs, lastFailureReason);
        }

        RetryEntry(String macKey, HostSecurityRecord host, EnforcementContext context, String policyId,
                   int policyVersion, long baseStoreVersion, String baseStorePolicyId,
                   String commandId, String intentType, long intentGeneration,
                   boolean manualOverride, long txGeneration, long nextRetryAtMs,
                   String lastFailureReason) {
            this.macKey = macKey;
            this.host = host;
            this.context = context;
            this.policyId = policyId;
            this.policyVersion = policyVersion;
            this.baseStoreVersion = baseStoreVersion;
            this.baseStorePolicyId = baseStorePolicyId;
            this.commandId = commandId;
            this.intentType = intentType != null ? intentType : "ENFORCE";
            this.intentGeneration = intentGeneration;
            this.manualOverride = manualOverride;
            this.txGeneration = txGeneration;
            this.nextRetryAtMs = nextRetryAtMs;
            this.lastFailureReason = lastFailureReason;
        }
    }

    private static final class PendingBusMutation {
        final String macKey;
        final Boolean prevOverride;
        final String prevPolicyId;
        final boolean updateOverride;
        final boolean targetOverrideValue;
        final String targetActivePolicyId;
        final String pendingIntentCommandId;
        final long pendingIntentGeneration;
        final String pendingIntentType;
        final int basePolicyVersion;
        final long baseStoreVersion;
        final String baseStorePolicyId;

        PendingBusMutation(String macKey, Boolean prevOverride, String prevPolicyId,
                           boolean updateOverride, boolean targetOverrideValue, String targetActivePolicyId) {
            this(macKey, prevOverride, prevPolicyId, updateOverride, targetOverrideValue, targetActivePolicyId,
                    null, 0L, "ENFORCE", 0, 0L, null);
        }

        PendingBusMutation(String macKey, Boolean prevOverride, String prevPolicyId,
                           boolean updateOverride, boolean targetOverrideValue, String targetActivePolicyId,
                           String pendingIntentCommandId, long pendingIntentGeneration, String pendingIntentType,
                           int basePolicyVersion, long baseStoreVersion, String baseStorePolicyId) {
            this.macKey = macKey;
            this.prevOverride = prevOverride;
            this.prevPolicyId = prevPolicyId;
            this.updateOverride = updateOverride;
            this.targetOverrideValue = targetOverrideValue;
            this.targetActivePolicyId = targetActivePolicyId;
            this.pendingIntentCommandId = pendingIntentCommandId;
            this.pendingIntentGeneration = pendingIntentGeneration;
            this.pendingIntentType = pendingIntentType != null ? pendingIntentType : "ENFORCE";
            this.basePolicyVersion = basePolicyVersion;
            this.baseStoreVersion = baseStoreVersion;
            this.baseStorePolicyId = baseStorePolicyId;
        }
    }

    private void attachOutcomeHookForState(BusEpochState state, BusEpochState previousState) {
        if (!(this.enforcementService instanceof EnforcementServiceImpl)) {
            return;
        }
        EnforcementServiceImpl impl = (EnforcementServiceImpl) this.enforcementService;
        if (previousState != null && previousState.outcomeListener != null) {
            impl.unregisterDetailedTransactionOutcomeListener(previousState.outcomeListener);
        }
        if (state == null) {
            return;
        }
        EnforcementServiceImpl.TransactionOutcomeDetailListener bound = state.outcomeListener;
        if (bound == null) {
            bound = (ctx, committed, category, reason) -> onTransactionOutcomeForState(state, ctx, committed, category, reason);
            state.outcomeListener = bound;
        }
        impl.registerDetailedTransactionOutcomeListener(bound);
    }

    private void detachOutcomeHookForState(BusEpochState state) {
        if (state != null && state.outcomeListener != null && this.enforcementService instanceof EnforcementServiceImpl) {
            ((EnforcementServiceImpl) this.enforcementService).unregisterDetailedTransactionOutcomeListener(state.outcomeListener);
        }
    }

    private static boolean isExecutionResponseAccepted(EnforcementService svc, EnforcementResponse resp) {
        if (resp == null) {
            // Real EnforcementServiceImpl always returns a populated EnforcementResponse ("PENDING", "DEACTIVATED", "FAILED").
            // Legacy in-memory EnforcementService test stubs return null to signal synchronous mock acceptance.
            return !(svc instanceof EnforcementServiceImpl);
        }
        if (resp.isRollback()) {
            return false;
        }
        String ver = resp.getVerification();
        if (ver == null) {
            return !(svc instanceof EnforcementServiceImpl);
        }
        String norm = ver.trim().toUpperCase(java.util.Locale.ROOT);
        if ("DEACTIVATED".equals(norm) || "FAILED".equals(norm) || "REJECTED".equals(norm)
                || "ROLLED_BACK".equals(norm) || "ERROR".equals(norm) || "CANCELLED".equals(norm)) {
            return false;
        }
        return "PENDING".equals(norm) || "PASSED".equals(norm) || "ACCEPTED".equals(norm) || "VERIFIED".equals(norm);
    }

    private static FailureCategory classifyUnacceptedResponseCategory(EnforcementResponse resp) {
        String ver = (resp != null && resp.getVerification() != null) ? resp.getVerification().trim().toUpperCase(java.util.Locale.ROOT) : "";
        return "DEACTIVATED".equals(ver) ? FailureCategory.TRANSIENT_SERVICE_UNAVAILABLE : FailureCategory.TRANSIENT_EXECUTION;
    }

    private static String classifyUnacceptedResponseReason(EnforcementResponse resp) {
        if (resp == null) {
            return "EXECUTION_SUBMISSION_NULL_RESPONSE";
        }
        String ver = resp.getVerification() != null ? resp.getVerification().trim().toUpperCase(java.util.Locale.ROOT) : "UNKNOWN";
        if ("DEACTIVATED".equals(ver)) {
            return "ENFORCEMENT_SERVICE_DEACTIVATED";
        }
        return "EXECUTION_SUBMISSION_" + ver;
    }

    private long requirePositiveClockMs() {
        long nowMs = clock.getAsLong();
        if (nowMs <= 0L) {
            throw new IllegalStateException("Retry clock must return strictly positive millisecond timestamps");
        }
        return nowMs;
    }

    private static boolean isActiveRetryEntry(RetryEntry entry) {
        return entry != null
                && !entry.exhausted
                && (entry.inFlight || (entry.nextRetryAtMs > 0L && entry.nextRetryAtMs < Long.MAX_VALUE));
    }

    private static boolean tryReserveRetrySlot(BusEpochState state, int maxCap) {
        int cap = Math.max(1, maxCap);
        while (true) {
            int cur = state.reservedRetrySlots.get();
            if (cur >= cap) {
                return false;
            }
            if (state.reservedRetrySlots.compareAndSet(cur, cur + 1)) {
                return true;
            }
        }
    }

    private static boolean removeRetryEntryLocked(BusEpochState state, String macKey, RetryEntry expected) {
        if (state == null || macKey == null) {
            return false;
        }
        if (expected == null) {
            RetryEntry removed = state.retryEntries.remove(macKey);
            if (removed != null) {
                state.reservedRetrySlots.decrementAndGet();
                return true;
            }
            return false;
        }
        if (state.retryEntries.remove(macKey, expected)) {
            state.reservedRetrySlots.decrementAndGet();
            return true;
        }
        return false;
    }

    private void onTransactionOutcomeForState(BusEpochState expectedState, EnforcementContext context,
                                              boolean committed, FailureCategory category, String reason) {
        if (context == null || context.getExecutionId() == null) {
            return;
        }
        final String execId = context.getExecutionId();
        final String macFromCtx = context.getHost() != null && context.getHost().getMac() != null
                ? context.getHost().getMac().trim().toUpperCase()
                : null;
        HostSecurityRecord preloadedHost = null;
        if (!committed && macFromCtx != null && securityStore != null) {
            preloadedHost = securityStore.getHostByMac(macFromCtx);
        }

        CommandAuditRecord deferredAudit = null;
        PendingBusMutation committedIntentToClean = null;
        String committedMacForCleanup = null;
        lifecycleLock.readLock().lock();
        try {
            if (deactivated) {
                if (expectedState != null) {
                    expectedState.recordRejectionCategory(execId, FailureCategory.CANCELLED);
                }
                return;
            }
            BusEpochState state = this.currentState;
            if (state == null || (expectedState != null && state != expectedState)) {
                if (expectedState != null) {
                    expectedState.recordRejectionCategory(execId, FailureCategory.CANCELLED);
                }
                return;
            }
            if (!state.execIdToGeneration.containsKey(execId) && !state.activeContexts.containsKey(execId)) {
                log.debug("[Epoch Fence] Ignoring callback for detached/unknown exec={}", execId);
                return;
            }
            PendingBusMutation snapProbe = state.pendingMutations.get(execId);
            String macKey = (snapProbe != null && snapProbe.macKey != null) ? snapProbe.macKey : macFromCtx;
            if (macKey == null) {
                return;
            }

            Lock macLock = state.macLock(macKey);
            macLock.lock();
            try {
                if (deactivated || state != this.currentState) {
                    return;
                }
                Long txGen = state.execIdToGeneration.get(execId);
                long latestGen = state.latestGeneration(macKey);
                if (latestGen > 0L && (txGen == null || txGen < latestGen)) {
                    log.debug("[Retry Fence] Ignoring stale/duplicate transaction outcome exec={} txGen={} latestGen={} for mac={}",
                            execId, txGen, latestGen, macKey);
                    return;
                }
                PendingBusMutation snap = state.pendingMutations.remove(execId);
                state.execIdToGeneration.remove(execId);

                state.inFlightPoliciesByMac.remove(macKey);
                if (committed) {
                    RetryEntry currentEntry = state.retryEntries.get(macKey);
                    if (currentEntry == null || txGen == null || currentEntry.txGeneration <= txGen) {
                        removeRetryEntryLocked(state, macKey, currentEntry);
                    }
                    state.enforcementVerificationPending.remove(macKey);
                    if (snap != null && snap.pendingIntentCommandId != null) {
                        PendingIntentRef ref = state.pendingIntentRefByMac.get(macKey);
                        if (ref != null && ref.intentGeneration == snap.pendingIntentGeneration
                                && snap.pendingIntentCommandId.equals(ref.commandId)) {
                            state.pendingIntentRefByMac.remove(macKey, ref);
                        }
                        committedIntentToClean = snap;
                        committedMacForCleanup = macKey;
                    }
                    if (snap != null && snap.updateOverride) {
                        if (snap.targetOverrideValue) {
                            state.manualOverrideActive.put(macKey, Boolean.TRUE);
                            log.info("[Patch-1 Arbitration] Committed manualOverride ACTIVE for mac={}", macKey);
                        } else {
                            state.manualOverrideActive.remove(macKey);
                            log.info("[Patch-1 Arbitration] Committed manualOverride CLEARED for mac={}", macKey);
                        }
                    }
                    if (snap != null) {
                        if (snap.targetActivePolicyId != null) {
                            state.activePoliciesByMac.put(macKey, snap.targetActivePolicyId);
                        } else {
                            state.activePoliciesByMac.remove(macKey);
                        }
                    } else if (context.getDecision() != null && context.getDecision().getPolicyId() != null) {
                        state.activePoliciesByMac.put(macKey, context.getDecision().getPolicyId());
                    }
                } else {
                    SecurityState targetSt = context.getDecision() != null ? context.getDecision().getTargetState() : null;
                    boolean isReleaseTx = snap != null && "RELEASE".equalsIgnoreCase(snap.pendingIntentType);
                    boolean restrictiveOrManual = isReleaseTx
                            || targetSt == SecurityState.BLOCKED
                            || targetSt == SecurityState.ISOLATED
                            || targetSt == SecurityState.RATE_LIMITED
                            || Boolean.TRUE.equals(state.manualOverrideActive.get(macKey))
                            || (context.getHost() != null && context.getHost().hasDurableManualOverride());
                    if (restrictiveOrManual) {
                        state.enforcementVerificationPending.put(macKey, Boolean.TRUE);
                    }
                    if (snap != null) {
                        if (Boolean.TRUE.equals(snap.prevOverride)) {
                            state.manualOverrideActive.put(macKey, Boolean.TRUE);
                        } else {
                            state.manualOverrideActive.remove(macKey);
                        }
                        if (snap.prevPolicyId != null) {
                            state.activePoliciesByMac.put(macKey, snap.prevPolicyId);
                        } else {
                            state.activePoliciesByMac.remove(macKey);
                        }
                    }
                    long effectiveGen = txGen != null ? txGen : latestGen;
                    deferredAudit = handleFailedTransactionRetryLocked(
                            state, macKey, context, effectiveGen, category, reason, preloadedHost, snap);
                    log.info("[Phase 1.1 Rollback] Restored bus state for mac={} execId={} (override={}, activePolicy={}, verificationPending={}, category={}, failureReason={})",
                            macKey, execId,
                            snap != null && Boolean.TRUE.equals(snap.prevOverride),
                            snap != null ? snap.prevPolicyId : null,
                            state.enforcementVerificationPending.getOrDefault(macKey, false),
                            category,
                            reason);
                }
            } finally {
                macLock.unlock();
            }
        } finally {
            lifecycleLock.readLock().unlock();
        }
        if (committedIntentToClean != null && committedMacForCleanup != null) {
            removeCommittedPendingIntentIfVerified(committedMacForCleanup, committedIntentToClean);
        }
        if (deferredAudit != null && auditService != null) {
            auditService.recordAudit(deferredAudit);
        }
    }

    @Activate
    protected void activate() {
        log.info("Activating EnforcementCommandBusImpl (Stage 5 Transactional Command Bus)...");
        BusEpochState prevState;
        BusEpochState nextState;
        lifecycleLock.writeLock().lock();
        try {
            prevState = this.currentState;
            nextState = new BusEpochState(epochSeq.incrementAndGet());
            this.currentState = nextState;
            deactivated = false;
            active = true;
            hydrated.set(false);
        } finally {
            lifecycleLock.writeLock().unlock();
        }
        attachOutcomeHookForState(nextState, prevState);
        reconcileOverridesFromStore();
        startRetryScheduler();
        log.info("EnforcementCommandBusImpl activated (epoch={}, hydrated={}, retryTickMs={}).",
                nextState.epoch, hydrated.get(), retryTickIntervalMs);
    }

    private void startRetryScheduler() {
        long tickMs = Math.max(25L, retryTickIntervalMs);
        ScheduledExecutorService exec = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "sdn-enforce-retry");
            t.setDaemon(true);
            return t;
        });
        ScheduledExecutorService prevExec;
        ScheduledFuture<?> prevFuture;
        lifecycleLock.writeLock().lock();
        try {
            if (deactivated || !active) {
                exec.shutdownNow();
                return;
            }
            prevExec = this.retryScheduler;
            prevFuture = this.retrySchedulerFuture;
            this.retryScheduler = exec;
            this.retrySchedulerFuture = exec.scheduleWithFixedDelay(
                    this::runRetryTickSafely, tickMs, tickMs, TimeUnit.MILLISECONDS);
        } finally {
            lifecycleLock.writeLock().unlock();
        }
        if (prevFuture != null) {
            prevFuture.cancel(false);
        }
        if (prevExec != null && !prevExec.isShutdown()) {
            prevExec.shutdownNow();
        }
    }

    private void runRetryTickSafely() {
        if (!active || deactivated || Thread.currentThread().isInterrupted()) {
            return;
        }
        try {
            retryPendingCommands();
        } catch (RuntimeException t) {
            log.warn("[Retry Scheduler] Unhandled runtime exception in retry cycle: {}", t.getMessage());
        }
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating EnforcementCommandBusImpl...");
        ScheduledFuture<?> oldFuture;
        ScheduledExecutorService oldExec;
        BusEpochState oldState;
        lifecycleLock.writeLock().lock();
        try {
            active = false;
            deactivated = true;
            hydrated.set(false);
            oldFuture = this.retrySchedulerFuture;
            this.retrySchedulerFuture = null;
            oldExec = this.retryScheduler;
            this.retryScheduler = null;
            oldState = this.currentState;
            if (oldFuture != null) {
                oldFuture.cancel(false);
            }
            // Install a clean empty BusEpochState for any future activation; never clear old maps or touch macLocks here.
            this.currentState = new BusEpochState(epochSeq.incrementAndGet());
        } finally {
            lifecycleLock.writeLock().unlock();
        }
        detachOutcomeHookForState(oldState);
        if (oldExec != null) {
            oldExec.shutdownNow();
            try {
                if (!oldExec.awaitTermination(2, TimeUnit.SECONDS)) {
                    log.warn("Retry scheduler did not terminate within 2s during deactivation");
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            }
        }
        log.info("EnforcementCommandBusImpl deactivated.");
    }

    public String submitCommand(HostSecurityRecord host, PolicyDecision decision, String correlationId) {
        return submitCommandWithContext(host, decision, correlationId, null, null);
    }

    private String submitCommandWithContext(HostSecurityRecord host, PolicyDecision decision, String correlationId, CommandContext ctx) {
        return submitCommandWithContext(host, decision, correlationId, ctx, null);
    }

    private String submitCommandWithContext(HostSecurityRecord host, PolicyDecision decision, String correlationId,
                                            CommandContext ctx, PendingBusMutation pendingSnap) {
        if (host == null || decision == null) {
            throw new IllegalArgumentException("Host record and PolicyDecision cannot be null");
        }

        String mac = host.getMac();
        String macUpper = mac != null ? mac.trim().toUpperCase() : null;
        boolean bypassDedup = pendingSnap != null
                && ((pendingSnap.updateOverride && !pendingSnap.targetOverrideValue)
                        || pendingSnap.pendingIntentCommandId != null
                        || (decision.getTargetTrustScore() != null
                                && Math.abs(host.getTrustScore() - decision.getTargetTrustScore()) > 0.01f));
        EnforcementContext context = EnforcementContext.create(host, decision, correlationId);
        if (ctx != null && ctx.getTimingBuilder() != null) {
            context = context.withTelemetry(ctx.getTimingBuilder());
        }

        BusEpochState admittedState = null;
        boolean doAsyncDispatch = false;
        lifecycleLock.readLock().lock();
        try {
            if (deactivated) {
                return "DEACTIVATED";
            }
            BusEpochState state = this.currentState;
            admittedState = state;
            if (!bypassDedup && isDuplicateInState(state, mac, decision.getPolicyId())) {
                log.info("[Stage 5 Command Bus] Skipping duplicate command for MAC {} and Policy {}", mac, decision.getPolicyId());
                return "DUPLICATE";
            }
            boolean deferredAsyncCommit = (this.enforcementService instanceof EnforcementServiceImpl);
            if (macUpper != null) {
                Lock macLock = state.macLock(macUpper);
                macLock.lock();
                try {
                    if (deactivated || state != this.currentState) {
                        return "DEACTIVATED";
                    }
                    state.activeContexts.put(context.getExecutionId(), context);
                    long txGen = state.nextGeneration(macUpper);
                    state.execIdToGeneration.put(context.getExecutionId(), txGen);
                    RetryEntry oldEntry = state.retryEntries.get(macUpper);
                    if (oldEntry != null && oldEntry.txGeneration < txGen) {
                        removeRetryEntryLocked(state, macUpper, oldEntry);
                    }
                    if (deferredAsyncCommit) {
                        if (decision.getPolicyId() != null) {
                            state.inFlightPoliciesByMac.put(macUpper, decision.getPolicyId());
                        }
                        if (pendingSnap != null) {
                            state.pendingMutations.put(context.getExecutionId(), pendingSnap);
                            if (pendingSnap.updateOverride && pendingSnap.targetOverrideValue) {
                                state.manualOverrideActive.put(macUpper, Boolean.TRUE);
                            }
                        }
                    } else {
                        if (pendingSnap != null && pendingSnap.updateOverride) {
                            if (pendingSnap.targetOverrideValue) {
                                state.manualOverrideActive.put(macUpper, Boolean.TRUE);
                            } else {
                                state.manualOverrideActive.remove(macUpper);
                            }
                        }
                        if (pendingSnap != null) {
                            if (pendingSnap.targetActivePolicyId != null) {
                                state.activePoliciesByMac.put(macUpper, pendingSnap.targetActivePolicyId);
                            } else {
                                state.activePoliciesByMac.remove(macUpper);
                            }
                        } else {
                            state.activePoliciesByMac.put(macUpper, decision.getPolicyId());
                        }
                    }
                } finally {
                    macLock.unlock();
                }
            } else {
                state.activeContexts.put(context.getExecutionId(), context);
            }

            if (enforcementService != null && !deactivated && state == this.currentState) {
                doAsyncDispatch = true;
            }
        } finally {
            lifecycleLock.readLock().unlock();
        }

        log.info("[Stage 5 Command Bus] Enqueued command [exec={}] for MAC {} -> Policy {}",
                context.getExecutionId(), mac, decision.getPolicyId());

        if (doAsyncDispatch || enforcementService == null) {
            boolean accepted = dispatchContextInState(admittedState, context);
            if (doAsyncDispatch && !accepted) {
                return "REJECTED_DISPATCH:" + context.getExecutionId();
            }
        }
        return context.getExecutionId();
    }

    @Override
    public boolean dispatchContext(EnforcementContext context) {
        return dispatchContextInState(this.currentState, context);
    }

    private boolean dispatchContextInState(BusEpochState targetState, EnforcementContext context) {
        if (context == null || context.getHost() == null || context.getHost().getMac() == null) {
            return false;
        }
        String mac = context.getHost().getMac().trim().toUpperCase();
        EnforcementService svc;
        BusEpochState state;

        lifecycleLock.readLock().lock();
        try {
            if (deactivated) {
                return false;
            }
            state = this.currentState;
            if (targetState != null && state != targetState) {
                return false;
            }
            Lock lock = state.macLock(mac);
            TimingRecorder.recordThreadName(context, Thread.currentThread().getName());
            int queueLength = (lock instanceof ReentrantLock) ? ((ReentrantLock) lock).getQueueLength() : 0;
            TimingRecorder.markLockWaitBegin(context);

            lock.lock();
            try {
                if (deactivated || state != this.currentState) {
                    return false;
                }
                TimingRecorder.markLockAcquired(context, queueLength);
                state.activeContexts.put(context.getExecutionId(), context);
                state.execIdToGeneration.computeIfAbsent(context.getExecutionId(), id -> state.nextGeneration(mac));
                svc = this.enforcementService;
                if (svc != null) {
                    TimingRecorder.markTransactionCreated(context);
                }
            } finally {
                lock.unlock();
            }

            if (deactivated || state != this.currentState) {
                return false;
            }
            if (svc != null) {
                try {
                    EnforcementResponse resp = svc.executeContext(context);
                    if (!isExecutionResponseAccepted(svc, resp)) {
                        FailureCategory cat = classifyUnacceptedResponseCategory(resp);
                        String failReason = classifyUnacceptedResponseReason(resp);
                        log.warn("[Stage 5 Command Bus] EnforcementService did not accept execution tx={} status={}: routing failure",
                                context.getExecutionId(), failReason);
                        onTransactionOutcomeForState(state, context, false, cat, failReason);
                        return false;
                    }
                    return true;
                } catch (RuntimeException ex) {
                    log.warn("[Stage 5 Command Bus] Enforcement execution threw synchronously for tx={}: {}",
                            context.getExecutionId(), ex.getMessage());
                    onTransactionOutcomeForState(state, context, false, FailureCategory.TRANSIENT_EXECUTION,
                            "EXECUTION_EXCEPTION: " + ex.getMessage());
                    return false;
                }
            }
        } finally {
            lifecycleLock.readLock().unlock();
        }

        log.warn("[Stage 5 Command Bus] EnforcementService reference null during dispatch of {}; scheduling bounded retry",
                context.getExecutionId());
        onTransactionOutcomeForState(state, context, false, FailureCategory.TRANSIENT_SERVICE_UNAVAILABLE,
                "ENFORCEMENT_SERVICE_UNAVAILABLE");
        return false;
    }

    @Override
    public boolean isDuplicateCommand(String mac, String policyId) {
        BusEpochState state = this.currentState;
        return isDuplicateInState(state, mac, policyId);
    }

    private static boolean isDuplicateInState(BusEpochState state, String mac, String policyId) {
        if (state == null || mac == null || policyId == null) return false;
        String macUpper = mac.trim().toUpperCase();
        String existing = state.activePoliciesByMac.get(macUpper);
        String inFlight = state.inFlightPoliciesByMac.get(macUpper);
        return policyId.equals(existing) || policyId.equals(inFlight);
    }

    @Override
    public boolean isHydrated() {
        return hydrated.get();
    }

    @Override
    public boolean isEnforcementVerificationPending(String mac) {
        if (mac == null) {
            return false;
        }
        BusEpochState state = this.currentState;
        return state != null && Boolean.TRUE.equals(state.enforcementVerificationPending.get(mac.trim().toUpperCase()));
    }

    @Override
    public void markEnforcementVerificationPending(String mac, boolean pending) {
        if (mac == null) {
            return;
        }
        String macUpper = mac.trim().toUpperCase();
        lifecycleLock.readLock().lock();
        try {
            if (deactivated) {
                return;
            }
            BusEpochState state = this.currentState;
            Lock lock = state.macLock(macUpper);
            lock.lock();
            try {
                if (deactivated || state != this.currentState) {
                    return;
                }
                if (pending) {
                    state.enforcementVerificationPending.put(macUpper, Boolean.TRUE);
                } else {
                    state.enforcementVerificationPending.remove(macUpper);
                }
            } finally {
                lock.unlock();
            }
        } finally {
            lifecycleLock.readLock().unlock();
        }
    }

    private final java.util.concurrent.atomic.AtomicInteger consecutiveHydrationFailures = new java.util.concurrent.atomic.AtomicInteger(0);
    private final java.util.concurrent.atomic.AtomicBoolean hasHydrationBackoff = new java.util.concurrent.atomic.AtomicBoolean(false);
    private volatile long nextHydrationAttemptMonoNs = 0L;
    private volatile String lastHydrationError = null;
    private final java.util.concurrent.atomic.AtomicInteger lastHydrationDecodeFailureCount = new java.util.concurrent.atomic.AtomicInteger(0);
    private final java.util.concurrent.atomic.AtomicLong meterDirtyBreakerUntilMs = new java.util.concurrent.atomic.AtomicLong(0L);
    private final java.util.concurrent.atomic.AtomicLong rollbackIncompleteCooldownUntilMs = new java.util.concurrent.atomic.AtomicLong(0L);
    private static final long HYDRATION_BACKOFF_INITIAL_MS = 1_000L;
    private static final long HYDRATION_BACKOFF_MAX_MS = 60_000L;
    private static final long METER_DIRTY_RETRY_COOLDOWN_MS = 60_000L;

    @Override
    public String getHydrationError() {
        return lastHydrationError;
    }

    @Override
    public int getHydrationDecodeFailureCount() {
        return lastHydrationDecodeFailureCount.get();
    }

    @Override
    public boolean isMeterDirtyBreakerOpen() {
        return System.currentTimeMillis() < meterDirtyBreakerUntilMs.get();
    }

    @Override
    public boolean isRollbackIncompleteCooldownOpen() {
        return System.currentTimeMillis() < rollbackIncompleteCooldownUntilMs.get();
    }

    @Override
    public void reconcileOverridesFromStore() {
        SecurityStoreService store = this.securityStore;
        if (store == null) {
            hydrated.set(true);
            lastHydrationError = null;
            lastHydrationDecodeFailureCount.set(0);
            consecutiveHydrationFailures.set(0);
            hasHydrationBackoff.set(false);
            nextHydrationAttemptMonoNs = 0L;
            return;
        }
        try {
            // Prefetch both pending manual intents and fault-isolated host scan strictly outside all locks
            Map<String, String> allIntentJsons = store.isPendingManualIntentStoreReady()
                    ? store.getAllPendingManualIntents()
                    : java.util.Collections.emptyMap();
            Map<String, HostSecurityRecord> latestPerMac = new java.util.HashMap<>();
            SecurityStoreService.HostHydrationSnapshot hydrationSnap = store.getAllHostsForHydration();
            List<HostSecurityRecord> snapshot = hydrationSnap != null ? hydrationSnap.getHosts() : java.util.Collections.emptyList();
            if (snapshot != null) {
                for (HostSecurityRecord rec : snapshot) {
                    if (rec == null || rec.getMac() == null) {
                        continue;
                    }
                    String macUpper = rec.getMac().trim().toUpperCase();
                    HostSecurityRecord prev = latestPerMac.get(macUpper);
                    if (prev == null || rec.getVersion() >= prev.getVersion()) {
                        latestPerMac.put(macUpper, rec);
                    }
                }
            }
            java.util.List<ParsedPendingIntent> intentsToRemove = new java.util.ArrayList<>();
            java.util.Set<String> handledIntentMacs = new java.util.HashSet<>();
            for (Map.Entry<String, HostSecurityRecord> entry : latestPerMac.entrySet()) {
                String macUpper = entry.getKey();
                ParsedPendingIntent intent = parsePendingIntent(allIntentJsons.get(macUpper));
                if (intent != null) {
                    handledIntentMacs.add(macUpper);
                }
                ParsedPendingIntent staleToRemove = reconcileSingleMacOverride(store, macUpper, entry.getValue(), intent);
                if (staleToRemove != null) {
                    intentsToRemove.add(staleToRemove);
                }
            }
            // Also reconcile any pending intent whose host record is not currently in latestPerMac
            for (Map.Entry<String, String> entry : allIntentJsons.entrySet()) {
                String macUpper = entry.getKey() != null ? entry.getKey().trim().toUpperCase() : null;
                if (macUpper == null || handledIntentMacs.contains(macUpper)) {
                    continue;
                }
                ParsedPendingIntent intent = parsePendingIntent(entry.getValue());
                if (intent == null) {
                    continue;
                }
                ParsedPendingIntent staleToRemove = reconcileOrphanPendingIntent(macUpper, intent);
                if (staleToRemove != null) {
                    intentsToRemove.add(staleToRemove);
                }
            }
            BusEpochState state = this.currentState;
            if (state != null) {
                for (String trackedMac : new java.util.ArrayList<>(state.manualOverrideActive.keySet())) {
                    HostSecurityRecord auth = store.getHostByMac(trackedMac);
                    ParsedPendingIntent intent = parsePendingIntent(allIntentJsons.get(trackedMac));
                    ParsedPendingIntent staleToRemove = reconcileSingleMacOverride(store, trackedMac, auth, intent);
                    if (staleToRemove != null) {
                        intentsToRemove.add(staleToRemove);
                    }
                }
            }
            // R09-01 / R10-M2: Never delete pending manual intents OR mark hydrated=true on a partial/incomplete scan!
            if (hydrationSnap != null && !hydrationSnap.isComplete()) {
                int failCount = hydrationSnap.getDecodeFailures().size();
                lastHydrationDecodeFailureCount.set(failCount);
                String diag = "Partial hydration (" + failCount + " failure(s), decoded=" + latestPerMac.size() + "): "
                        + hydrationSnap.getDecodeFailures();
                lastHydrationError = diag;
                hydrated.set(false);
                int n = consecutiveHydrationFailures.incrementAndGet();
                long delayMs = Math.min(HYDRATION_BACKOFF_MAX_MS, HYDRATION_BACKOFF_INITIAL_MS * (1L << Math.min(n - 1, 6)));
                nextHydrationAttemptMonoNs = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(delayMs);
                hasHydrationBackoff.set(true);
                log.warn("[Override Hydration] {} — staying unhydrated/degraded; skipping stale-intent deletion (backoff={}ms, attempt={})", diag, delayMs, n);
                return;
            }
            // Conditional cleanup strictly outside locks, only after complete snapshot, and before hydrated.set(true)
            if (store.isPendingManualIntentStoreReady()) {
                for (ParsedPendingIntent stale : intentsToRemove) {
                    store.removePendingManualIntentIfMatches(stale.mac, stale.commandId, stale.intentGeneration);
                }
            }
            hydrated.set(true);
            lastHydrationError = null;
            lastHydrationDecodeFailureCount.set(0);
            consecutiveHydrationFailures.set(0);
            hasHydrationBackoff.set(false);
            nextHydrationAttemptMonoNs = 0L;
        } catch (RuntimeException ex) {
            int n = consecutiveHydrationFailures.incrementAndGet();
            long delayMs = Math.min(HYDRATION_BACKOFF_MAX_MS, HYDRATION_BACKOFF_INITIAL_MS * (1L << Math.min(n - 1, 6)));
            nextHydrationAttemptMonoNs = System.nanoTime() + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(delayMs);
            hasHydrationBackoff.set(true);
            lastHydrationError = ex.getClass().getSimpleName() + ": " + ex.getMessage();
            log.warn("[Override Hydration] Failed to reconcile durable overrides from SecurityStore (staying unhydrated/fail-closed, backoff={}ms, attempt={}): {}",
                    delayMs, n, ex.getMessage());
            hydrated.set(false);
        }
    }

    private enum PendingIntentOutcome {
        PROTECTED_ASSET_REJECT,
        COMMITTED_CLEANUP_ONLY,
        SUPERSEDED_BY_MANUAL,
        SUPERSEDED_BY_AUTO,
        STILL_VALID_PENDING,
        AMBIGUOUS_STORE_POLICY_DRIFT
    }

    private PendingIntentOutcome classifyPendingIntent(HostSecurityRecord live, ParsedPendingIntent intent) {
        if (isProtectedTarget(intent.mac, live)) {
            return PendingIntentOutcome.PROTECTED_ASSET_REJECT;
        }
        if (live == null) {
            return PendingIntentOutcome.STILL_VALID_PENDING;
        }
        if (live.getPolicyVersion() > intent.basePolicyVersion) {
            if (intent.isRelease()) {
                if (!live.hasDurableManualOverride()) {
                    return PendingIntentOutcome.COMMITTED_CLEANUP_ONLY;
                }
                return PendingIntentOutcome.SUPERSEDED_BY_MANUAL;
            }
            if (live.hasDurableManualOverride() && Objects.equals(live.getAssignedPolicyId(), intent.policyId)) {
                return PendingIntentOutcome.COMMITTED_CLEANUP_ONLY;
            }
            if (live.hasDurableManualOverride()) {
                return PendingIntentOutcome.SUPERSEDED_BY_MANUAL;
            }
            return PendingIntentOutcome.SUPERSEDED_BY_AUTO;
        }
        // Unrelated HostSecurityRecord.version bumps (scores, attacks, location, prediction markers) MUST NOT discard intent!
        if (Objects.equals(live.getAssignedPolicyId(), intent.baseStorePolicyId)) {
            return PendingIntentOutcome.STILL_VALID_PENDING;
        }
        return PendingIntentOutcome.AMBIGUOUS_STORE_POLICY_DRIFT;
    }

    private ParsedPendingIntent reconcileOrphanPendingIntent(String macUpper, ParsedPendingIntent intent) {
        if (isProtectedTarget(macUpper, null)) {
            log.warn("[PendingIntent Hydration] Rejecting/removing pending intent for protected mac={}", macUpper);
            return intent;
        }
        lifecycleLock.readLock().lock();
        try {
            if (deactivated) {
                return null;
            }
            BusEpochState state = this.currentState;
            Lock lock = state.macLock(macUpper);
            lock.lock();
            try {
                if (deactivated || state != this.currentState || state.inFlightPoliciesByMac.containsKey(macUpper)) {
                    return null;
                }
                state.pendingIntentRefByMac.put(macUpper, intent.toRef());
                state.enforcementVerificationPending.put(macUpper, Boolean.TRUE);
                if (!intent.isRelease()) {
                    state.manualOverrideActive.put(macUpper, Boolean.TRUE);
                    if (intent.policyId != null) {
                        state.activePoliciesByMac.put(macUpper, intent.policyId);
                    }
                }
            } finally {
                lock.unlock();
            }
        } finally {
            lifecycleLock.readLock().unlock();
        }
        return null;
    }

    private ParsedPendingIntent reconcileSingleMacOverride(SecurityStoreService store, String macUpper,
                                                             HostSecurityRecord prefetched, ParsedPendingIntent intent) {
        HostSecurityRecord authoritative = (prefetched != null) ? prefetched : store.getHostByMac(macUpper);
        if (authoritative == null) {
            return intent != null ? reconcileOrphanPendingIntent(macUpper, intent) : null;
        }
        ParsedPendingIntent intentToRemove = null;
        lifecycleLock.readLock().lock();
        try {
            if (deactivated) {
                return null;
            }
            BusEpochState state = this.currentState;
            Lock lock = state.macLock(macUpper);
            lock.lock();
            try {
                if (deactivated || state != this.currentState || state.inFlightPoliciesByMac.containsKey(macUpper)) {
                    return null;
                }
                Long prevHydratedVer = state.hydratedVersionByMac.get(macUpper);
                boolean newerOrEqualHost = prevHydratedVer == null || authoritative.getVersion() >= prevHydratedVer;
                if (newerOrEqualHost) {
                    state.hydratedVersionByMac.put(macUpper, authoritative.getVersion());
                }

                // OB-2 Part B: Reconcile durable pending manual intent using 6-outcome classification
                boolean unresolvedReleaseActive = false;
                boolean unresolvedEnforceActive = false;
                if (intent != null) {
                    PendingIntentOutcome outcome = classifyPendingIntent(authoritative, intent);
                    switch (outcome) {
                        case PROTECTED_ASSET_REJECT:
                            log.warn("[PendingIntent Hydration] Removing pending intent for protected asset mac={}", macUpper);
                            state.pendingIntentRefByMac.remove(macUpper);
                            intentToRemove = intent;
                            break;
                        case COMMITTED_CLEANUP_ONLY:
                            log.info("[PendingIntent Hydration] Intent already committed (cleanup only) mac={} cmd={} gen={} type={}",
                                    macUpper, intent.commandId, intent.intentGeneration, intent.intentType);
                            state.pendingIntentRefByMac.remove(macUpper);
                            intentToRemove = intent;
                            break;
                        case SUPERSEDED_BY_MANUAL:
                            log.info("[PendingIntent Hydration] Intent superseded by newer manual policy mac={} cmd={} gen={} livePolicy={}",
                                    macUpper, intent.commandId, intent.intentGeneration, authoritative.getAssignedPolicyId());
                            state.pendingIntentRefByMac.remove(macUpper);
                            intentToRemove = intent;
                            break;
                        case SUPERSEDED_BY_AUTO:
                            log.info("[PendingIntent Hydration] Intent superseded by newer automatic policy mac={} cmd={} gen={} livePolicy={}",
                                    macUpper, intent.commandId, intent.intentGeneration, authoritative.getAssignedPolicyId());
                            state.pendingIntentRefByMac.remove(macUpper);
                            intentToRemove = intent;
                            break;
                        case AMBIGUOUS_STORE_POLICY_DRIFT:
                            log.warn("[PendingIntent Hydration] AMBIGUOUS_STORE_POLICY_DRIFT for mac={} cmd={} gen={} basePolicy={} livePolicy={} (policyVersion unchanged={}); retaining intent fail-closed",
                                    macUpper, intent.commandId, intent.intentGeneration,
                                    intent.baseStorePolicyId, authoritative.getAssignedPolicyId(), authoritative.getPolicyVersion());
                            // Fall through to retain unresolved intent fail-closed
                        case STILL_VALID_PENDING:
                            state.pendingIntentRefByMac.put(macUpper, intent.toRef());
                            state.enforcementVerificationPending.put(macUpper, Boolean.TRUE);
                            if (intent.isRelease()) {
                                unresolvedReleaseActive = true;
                                state.manualOverrideActive.remove(macUpper);
                                seedHydratedRetryEntryLocked(state, macUpper, authoritative, intent);
                            } else {
                                unresolvedEnforceActive = true;
                                state.manualOverrideActive.put(macUpper, Boolean.TRUE);
                                if (intent.policyId != null) {
                                    state.activePoliciesByMac.put(macUpper, intent.policyId);
                                }
                                seedHydratedRetryEntryLocked(state, macUpper, authoritative, intent);
                            }
                            break;
                    }
                }

                if (!unresolvedReleaseActive && !unresolvedEnforceActive && newerOrEqualHost) {
                    if (authoritative.hasDurableManualOverride()) {
                        state.manualOverrideActive.put(macUpper, Boolean.TRUE);
                        if (authoritative.getAssignedPolicyId() != null) {
                            state.activePoliciesByMac.put(macUpper, authoritative.getAssignedPolicyId());
                        }
                    } else {
                        state.manualOverrideActive.remove(macUpper);
                    }
                }

                // OB-1 Option B: Seed fail-closed enforcementVerificationPending once per epoch per restricted host
                if (state.startupPendingSeeded.add(macUpper)
                        && authoritative.getCurrentState() != SecurityState.OFFLINE
                        && !isProtectedTarget(macUpper, authoritative)
                        && (isRestrictiveOrManualRecord(authoritative) || unresolvedReleaseActive || unresolvedEnforceActive)) {
                    state.enforcementVerificationPending.put(macUpper, Boolean.TRUE);
                }
            } finally {
                lock.unlock();
            }
        } finally {
            lifecycleLock.readLock().unlock();
        }
        return intentToRemove;
    }

    private void seedHydratedRetryEntryLocked(BusEpochState state, String macUpper,
                                              HostSecurityRecord authoritative, ParsedPendingIntent intent) {
        RetryEntry existing = state.retryEntries.get(macUpper);
        if (existing != null && existing.intentGeneration > intent.intentGeneration) {
            return;
        }
        if (existing != null && intent.commandId != null && intent.commandId.equals(existing.commandId)
                && existing.intentGeneration == intent.intentGeneration) {
            return;
        }
        if (existing == null && !tryReserveRetrySlot(state, maxRetryEntries)) {
            log.warn("[PendingIntent Hydration] Retry capacity full ({}); keeping mac={} pending fail-closed without retry slot",
                    maxRetryEntries, macUpper);
            return;
        }
        PolicyDecision decision = buildDecisionFromIntent(intent, authoritative);
        long txGen = state.nextGeneration(macUpper);
        EnforcementContext hydratedCtx = EnforcementContext.create(authoritative, decision,
                intent.commandId != null ? intent.commandId : ("HYDRATED-" + macUpper + "-G" + intent.intentGeneration));
        long nowMs = requirePositiveClockMs();
        RetryEntry entry = new RetryEntry(
                macUpper,
                authoritative,
                hydratedCtx,
                decision.getPolicyId(),
                intent.basePolicyVersion,
                intent.baseStoreVersion,
                intent.baseStorePolicyId,
                intent.commandId,
                intent.intentType,
                intent.intentGeneration,
                !intent.isRelease(),
                txGen,
                nowMs,
                "HYDRATED_PENDING_" + intent.intentType
        );
        RetryEntry prev = state.retryEntries.put(macUpper, entry);
        if (prev != null && existing == null) {
            state.reservedRetrySlots.decrementAndGet();
        }
        if (prev != null && existing != null && prev.txGeneration < txGen) {
            // Replaced older in-memory entry; slot count unchanged
        }
    }

    private PolicyDecision buildDecisionFromIntent(ParsedPendingIntent intent, HostSecurityRecord live) {
        ActionProfile profile = ActionProfile.HARD_BLOCK;
        if (intent.actionProfile != null) {
            try {
                profile = ActionProfile.valueOf(intent.actionProfile);
            } catch (IllegalArgumentException ignored) {
            }
        }
        SecurityState targetState = mapActionProfileToState(profile);
        if (intent.targetState != null) {
            try {
                targetState = SecurityState.valueOf(intent.targetState);
            } catch (IllegalArgumentException ignored) {
            }
        }
        MeterProfile meterProfile = null;
        if (intent.meterProfile != null && !intent.meterProfile.trim().isEmpty()) {
            try {
                meterProfile = MeterProfile.valueOf(intent.meterProfile);
            } catch (IllegalArgumentException ignored) {
            }
        }
        String policyId = intent.policyId;
        if (intent.isRelease() && (policyId == null || policyId.trim().isEmpty())) {
            Policy resolved = policyCatalog.getPolicyForTrustScore(live != null ? live.getTrustScore() : 50.0f, false);
            policyId = resolved.getPolicyId();
            targetState = resolved.getTargetState();
            profile = resolved.getActionProfile();
            meterProfile = resolved.getMeterProfile();
        }
        return new PolicyDecision(
                intent.mac,
                "None",
                policyId,
                targetState,
                profile,
                meterProfile,
                (intent.isRelease() ? "Explicit override release (hydrated): " : "Hydrated manual intent: ") + intent.reason,
                true,
                System.currentTimeMillis(),
                intent.customRateKbps,
                null
        );
    }

    @Override
    public boolean reEnforcePersistedPolicy(HostSecurityRecord host) {
        return reEnforcePersistedPolicy(host, false);
    }

    @Override
    public boolean reEnforcePersistedPolicy(HostSecurityRecord host, boolean forceRecoveryReset) {
        if (!active || deactivated || host == null || host.getMac() == null || host.getCurrentState() == SecurityState.OFFLINE) {
            return false;
        }
        if (!hydrated.get()) {
            reconcileOverridesFromStore();
        }
        if (!hydrated.get()) {
            log.warn("Fail-closed: skipping reEnforcePersistedPolicy for mac={} while CommandBus hydration is incomplete",
                    host.getMac());
            return false;
        }

        String macUpper = host.getMac().trim().toUpperCase();
        HostSecurityRecord latest = (securityStore != null) ? securityStore.getHostByMac(macUpper) : host;
        if (securityStore != null && latest == null) {
            lifecycleLock.readLock().lock();
            try {
                if (!deactivated && active) {
                    BusEpochState state = this.currentState;
                    Lock l = state.macLock(macUpper);
                    l.lock();
                    try {
                        removeRetryEntryLocked(state, macUpper, null);
                    } finally {
                        l.unlock();
                    }
                }
            } finally {
                lifecycleLock.readLock().unlock();
            }
            return false;
        }
        if (latest == null) {
            latest = host;
        }
        if (latest.getCurrentState() == SecurityState.OFFLINE || isProtectedTarget(macUpper, latest)) {
            lifecycleLock.readLock().lock();
            try {
                if (!deactivated && active) {
                    BusEpochState state = this.currentState;
                    Lock l = state.macLock(macUpper);
                    l.lock();
                    try {
                        removeRetryEntryLocked(state, macUpper, null);
                    } finally {
                        l.unlock();
                    }
                }
            } finally {
                lifecycleLock.readLock().unlock();
            }
            return false;
        }

        // Verification I/O runs strictly outside both lifecycleLock and macLock (P0-3).
        EnforcementService svcProbe = this.enforcementService;
        boolean preVerified = (svcProbe != null) && svcProbe.verifyHostEnforcement(latest);

        EnforcementContext dispatchCtx = null;
        BusEpochState admittedState = null;
        boolean unavailableSvc = false;
        long nowMs = requirePositiveClockMs();

        lifecycleLock.readLock().lock();
        try {
            if (!active || deactivated) {
                return false;
            }
            BusEpochState state = this.currentState;
            admittedState = state;
            Lock lock = state.macLock(macUpper);
            lock.lock();
            try {
                if (!active || deactivated || state != this.currentState || !hydrated.get()) {
                    return false;
                }
                boolean isManual = latest.hasDurableManualOverride() || Boolean.TRUE.equals(state.manualOverrideActive.get(macUpper));
                SecurityState st = latest.getCurrentState();
                boolean isRestrictive = st == SecurityState.BLOCKED || st == SecurityState.ISOLATED || st == SecurityState.RATE_LIMITED;
                if (!isManual && !isRestrictive) {
                    removeRetryEntryLocked(state, macUpper, null);
                    state.enforcementVerificationPending.remove(macUpper);
                    return true;
                }

                PolicyDecision decision = buildPersistedDecision(latest, macUpper, isManual);
                String policyId = decision.getPolicyId();
                state.enforcementVerificationPending.put(macUpper, Boolean.TRUE);

                if (svcProbe == null || this.enforcementService == null) {
                    long txGen = state.nextGeneration(macUpper);
                    dispatchCtx = EnforcementContext.create(latest, decision,
                            "REENFORCE-" + macUpper + "-" + latest.getVersion() + "-G" + txGen);
                    state.activeContexts.put(dispatchCtx.getExecutionId(), dispatchCtx);
                    state.execIdToGeneration.put(dispatchCtx.getExecutionId(), txGen);
                    unavailableSvc = true;
                } else if (preVerified && !Boolean.TRUE.equals(state.inFlightPoliciesByMac.containsKey(macUpper))) {
                    // Only trust preVerified if no unresolved durable manual ENFORCE/RELEASE intent overrides the store policy
                    PendingIntentRef pendingRef = state.pendingIntentRefByMac.get(macUpper);
                    RetryEntry existingBeforeClear = state.retryEntries.get(macUpper);
                    boolean blockedByPendingIntent = pendingRef != null
                            && ("RELEASE".equalsIgnoreCase(pendingRef.intentType)
                                    || !Objects.equals(pendingRef.policyId, policyId));
                    boolean blockedByRetry = existingBeforeClear != null
                            && ("RELEASE".equalsIgnoreCase(existingBeforeClear.intentType)
                                    || !Objects.equals(existingBeforeClear.policyId, policyId));
                    if (!blockedByPendingIntent && !blockedByRetry
                            && (existingBeforeClear == null
                                    || (existingBeforeClear.policyVersion <= latest.getPolicyVersion()
                                            && Objects.equals(existingBeforeClear.policyId, policyId)))) {
                        removeRetryEntryLocked(state, macUpper, null);
                        state.enforcementVerificationPending.remove(macUpper);
                        return true;
                    }
                }

                if (!unavailableSvc) {
                    PendingIntentRef activePendingRef = state.pendingIntentRefByMac.get(macUpper);
                    if (activePendingRef != null
                            && ("RELEASE".equalsIgnoreCase(activePendingRef.intentType)
                                    || !Objects.equals(activePendingRef.policyId, policyId))) {
                        // Do not re-enforce old store policy over an unresolved durable RELEASE or manual ENFORCE intent
                        log.debug("[PendingIntent Guard] Skipping reEnforcePersistedPolicy({}) for mac={} due to active {} intent cmd={}",
                                policyId, macUpper, activePendingRef.intentType, activePendingRef.commandId);
                        return false;
                    }
                    if (policyId != null && policyId.equals(state.inFlightPoliciesByMac.get(macUpper))) {
                        log.debug("[Retry Dedup] Re-enforcement already in-flight for mac={} policy={}", macUpper, policyId);
                        return false;
                    }
                    RetryEntry existingRetry = state.retryEntries.get(macUpper);
                    if (existingRetry != null) {
                        if (existingRetry.exhausted) {
                            boolean policyChanged = latest.getPolicyVersion() > existingRetry.policyVersion
                                    || !Objects.equals(latest.getAssignedPolicyId(), existingRetry.policyId);
                            if (!forceRecoveryReset && !policyChanged) {
                                log.debug("[Retry Exhausted Guard] Skipping non-recovery periodic sweep for exhausted mac={}", macUpper);
                                return false;
                            }
                            removeRetryEntryLocked(state, macUpper, existingRetry);
                        } else if (isActiveRetryEntry(existingRetry)
                                && existingRetry.policyVersion >= latest.getPolicyVersion()
                                && Objects.equals(existingRetry.policyId, policyId)
                                && nowMs < existingRetry.nextRetryAtMs) {
                            log.debug("[Retry Dedup] Active backoff retry already scheduled for mac={} policy={}", macUpper, policyId);
                            return false;
                        }
                    }

                    long txGen = state.nextGeneration(macUpper);
                    dispatchCtx = EnforcementContext.create(latest, decision,
                            "REENFORCE-" + macUpper + "-" + latest.getVersion() + "-G" + txGen);
                    state.activeContexts.put(dispatchCtx.getExecutionId(), dispatchCtx);
                    state.execIdToGeneration.put(dispatchCtx.getExecutionId(), txGen);
                    state.inFlightPoliciesByMac.put(macUpper, policyId);
                    PendingBusMutation snap = new PendingBusMutation(
                            macUpper,
                            state.manualOverrideActive.get(macUpper),
                            state.activePoliciesByMac.get(macUpper),
                            isManual,
                            isManual,
                            policyId
                    );
                    state.pendingMutations.put(dispatchCtx.getExecutionId(), snap);
                }
            } finally {
                lock.unlock();
            }

            if (!unavailableSvc && !deactivated && active && state == this.currentState && this.enforcementService != null) {
                try {
                    EnforcementService svc = this.enforcementService;
                    EnforcementResponse resp = svc.executeContext(dispatchCtx);
                    if (!isExecutionResponseAccepted(svc, resp)) {
                        FailureCategory cat = classifyUnacceptedResponseCategory(resp);
                        String failReason = classifyUnacceptedResponseReason(resp);
                        log.warn("Fail-closed: executeContext did not accept persisted policy {} mac={} ({})",
                                dispatchCtx.getDecision().getPolicyId(), macUpper, failReason);
                        onTransactionOutcomeForState(state, dispatchCtx, false, cat, failReason);
                        return false;
                    }
                    return true;
                } catch (RuntimeException ex) {
                    log.warn("Fail-closed: executeContext threw for persisted policy {} mac={}: {}",
                            dispatchCtx.getDecision().getPolicyId(), macUpper, ex.getMessage());
                    onTransactionOutcomeForState(state, dispatchCtx, false, FailureCategory.TRANSIENT_EXECUTION,
                            "EXECUTION_EXCEPTION: " + ex.getMessage());
                    return false;
                }
            }
        } finally {
            lifecycleLock.readLock().unlock();
        }

        if (unavailableSvc && dispatchCtx != null) {
            onTransactionOutcomeForState(admittedState, dispatchCtx, false,
                    FailureCategory.TRANSIENT_SERVICE_UNAVAILABLE, "ENFORCEMENT_SERVICE_UNAVAILABLE");
        }
        return false;
    }

    private PolicyDecision buildPersistedDecision(HostSecurityRecord latest, String macUpper, boolean isManual) {
        Policy persisted = latest.getCurrentPolicy();
        String assignedId = latest.getAssignedPolicyId();
        Policy catalogCandidate = assignedId != null ? policyCatalog.getPolicy(assignedId) : null;
        Policy catalogPolicy = (catalogCandidate != null && assignedId.equals(catalogCandidate.getPolicyId()))
                ? catalogCandidate
                : null;
        Policy effective = persisted != null ? persisted : catalogPolicy;
        SecurityState st = latest.getCurrentState();
        ActionProfile profile = effective != null && effective.getActionProfile() != null
                ? effective.getActionProfile()
                : fallbackActionForState(st);
        MeterProfile meterProfile = effective != null ? effective.getMeterProfile() : null;
        Integer customRate = HostSecurityRecord.extractCustomRateKbps(effective);
        if (customRate == null && effective != null) {
            customRate = resolvePresetRateKbps(effective);
        }
        String policyId = latest.getAssignedPolicyId() != null
                ? latest.getAssignedPolicyId()
                : (effective != null ? effective.getPolicyId() : PolicyCatalog.RATE_LIMIT_512KBPS_ID);
        return new PolicyDecision(
                macUpper,
                "None",
                policyId,
                st,
                profile,
                meterProfile,
                "Re-enforce persisted policy after lifecycle recovery",
                isManual,
                System.currentTimeMillis(),
                customRate,
                null
        );
    }

    private static ActionProfile fallbackActionForState(SecurityState st) {
        if (st == null) {
            return ActionProfile.OBSERVATION;
        }
        switch (st) {
            case BLOCKED:
                return ActionProfile.HARD_BLOCK;
            case ISOLATED:
                return ActionProfile.QUARANTINE;
            case RATE_LIMITED:
                return ActionProfile.RATE_LIMIT_LOW;
            case TRUSTED:
                return ActionProfile.ALLOW_NORMAL;
            default:
                return ActionProfile.OBSERVATION;
        }
    }

    @Override
    public boolean hasActiveManualOverride(String mac) {
        if (mac == null) return false;
        String macUpper = mac.trim().toUpperCase();
        BusEpochState state = this.currentState;
        if (state != null) {
            PendingIntentRef ref = state.pendingIntentRefByMac.get(macUpper);
            if (ref != null) {
                if ("RELEASE".equalsIgnoreCase(ref.intentType)) {
                    // Unresolved durable RELEASE overrides old persisted BLOCK lock (verificationPending still blocks recovery!)
                    return false;
                }
                return true;
            }
            if (Boolean.TRUE.equals(state.manualOverrideActive.get(macUpper))) {
                return true;
            }
        }
        SecurityStoreService store = this.securityStore;
        if (store != null) {
            if (!hydrated.get()) {
                reconcileOverridesFromStore();
            }
            state = this.currentState;
            if (state != null) {
                PendingIntentRef ref = state.pendingIntentRefByMac.get(macUpper);
                if (ref != null) {
                    return !"RELEASE".equalsIgnoreCase(ref.intentType);
                }
                if (Boolean.TRUE.equals(state.manualOverrideActive.get(macUpper))) {
                    return true;
                }
            }
            HostSecurityRecord rec = store.getHostByMac(macUpper);
            if (rec != null && rec.hasDurableManualOverride()) {
                if (state != null) {
                    state.manualOverrideActive.putIfAbsent(macUpper, Boolean.TRUE);
                }
                return true;
            }
        }
        return false;
    }

    @Override
    public EnforcementContext getContext(String executionId) {
        if (executionId == null) return null;
        if (enforcementService != null) {
            EnforcementContext updatedCtx = enforcementService.getContext(executionId);
            if (updatedCtx != null) {
                return updatedCtx;
            }
        }
        BusEpochState state = this.currentState;
        return state != null ? state.activeContexts.get(executionId) : null;
    }

    @Override
    public int retryPendingCommands() {
        if (!active || deactivated) {
            return 0;
        }
        if (!hydrated.get()) {
            // R10-H2: Signed delta comparison is immune to negative System.nanoTime() and wraparound.
            long monoNow = System.nanoTime();
            if (!hasHydrationBackoff.get() || (monoNow - nextHydrationAttemptMonoNs) >= 0L) {
                reconcileOverridesFromStore();
            }
        }
        if (!hydrated.get()) {
            log.debug("[Retry Scheduler] Skipping retry cycle while startup override hydration is incomplete");
            return 0;
        }
        BusEpochState state = this.currentState;
        if (state == null || deactivated || !active) {
            return 0;
        }
        long nowMs = requirePositiveClockMs();
        int count = 0;
        for (String macKey : new java.util.ArrayList<>(state.retryEntries.keySet())) {
            if (!active || deactivated || state != this.currentState || Thread.currentThread().isInterrupted()) {
                break;
            }
            RetryEntry entry = state.retryEntries.get(macKey);
            if (!isActiveRetryEntry(entry) || entry.inFlight || nowMs < entry.nextRetryAtMs) {
                continue;
            }
            if (executeScheduledRetryEntry(state, macKey, entry, nowMs)) {
                count++;
            }
        }
        return count;
    }

    private boolean executeScheduledRetryEntry(BusEpochState expectedState, String macKey, RetryEntry entry, long nowMs) {
        if (!active || deactivated || expectedState == null || entry == null || entry.exhausted) {
            return false;
        }
        // Fetch authoritative record before acquiring lifecycleLock or macLock (zero store I/O under locks).
        HostSecurityRecord prefetchedStoreRecord = (securityStore != null) ? securityStore.getHostByMac(macKey) : entry.host;

        EnforcementContext retryCtx = null;
        CommandAuditRecord unavailableAudit = null;
        String supersededIntentCmdId = null;
        long supersededIntentGen = 0L;
        lifecycleLock.readLock().lock();
        try {
            if (!active || deactivated || expectedState != this.currentState || !hydrated.get()) {
                return false;
            }
            Lock lock = expectedState.macLock(macKey);
            lock.lock();
            try {
                if (!active || deactivated || expectedState != this.currentState || !hydrated.get()
                        || entry.exhausted || entry.inFlight) {
                    return false;
                }
                RetryEntry current = expectedState.retryEntries.get(macKey);
                long latestGen = expectedState.latestGeneration(macKey);
                if (current != entry || (latestGen > 0L && entry.txGeneration < latestGen)) {
                    if (current == entry && latestGen > 0L && entry.txGeneration < latestGen) {
                        removeRetryEntryLocked(expectedState, macKey, entry);
                    }
                    return false;
                }
                if (securityStore != null && prefetchedStoreRecord == null) {
                    log.info("[Retry Scheduler] Host {} no longer present in SecurityStore; cancelling scheduled retry", macKey);
                    removeRetryEntryLocked(expectedState, macKey, entry);
                    return false;
                }
                if (prefetchedStoreRecord != null && prefetchedStoreRecord.getCurrentState() == SecurityState.OFFLINE) {
                    log.info("[Retry Scheduler] Host {} is OFFLINE; cancelling scheduled retry until reconnection", macKey);
                    removeRetryEntryLocked(expectedState, macKey, entry);
                    return false;
                }
                if (isProtectedTarget(macKey, prefetchedStoreRecord)) {
                    removeRetryEntryLocked(expectedState, macKey, entry);
                    return false;
                }

                HostSecurityRecord effectiveHost = prefetchedStoreRecord != null ? prefetchedStoreRecord : entry.host;
                PolicyDecision effectiveDecision = entry.context != null ? entry.context.getDecision() : null;
                boolean isReleaseRetry = "RELEASE".equalsIgnoreCase(entry.intentType);
                boolean manualLock = !isReleaseRetry && entry.manualOverride;

                // A1.1.4 OB-2 Part A + Correction 3:
                // Only policyVersion advance is authoritative proof that SecurityStore applied a newer policy!
                // Unrelated HostSecurityRecord.version bumps and unchanged store assignedPolicyId vs uncommitted
                // manual target MUST NEVER downgrade or drop an unresolved manual intent.
                if (effectiveHost != null && effectiveHost.getPolicyVersion() > entry.policyVersion) {
                    if (isReleaseRetry && !effectiveHost.hasDurableManualOverride()) {
                        // RELEASE already committed in SecurityStore; clean up retry & intent cleanly
                        if (entry.commandId != null) {
                            supersededIntentCmdId = entry.commandId;
                            supersededIntentGen = entry.intentGeneration;
                        }
                        expectedState.pendingIntentRefByMac.remove(macKey);
                        removeRetryEntryLocked(expectedState, macKey, entry);
                        expectedState.enforcementVerificationPending.remove(macKey);
                        return false;
                    }
                    boolean supersededManual = effectiveHost.hasDurableManualOverride();
                    if (entry.commandId != null) {
                        supersededIntentCmdId = entry.commandId;
                        supersededIntentGen = entry.intentGeneration;
                        expectedState.pendingIntentRefByMac.remove(macKey);
                    }
                    effectiveDecision = buildPersistedDecision(effectiveHost, macKey, supersededManual);
                    entry.policyId = effectiveDecision.getPolicyId();
                    entry.policyVersion = effectiveHost.getPolicyVersion();
                    entry.baseStoreVersion = effectiveHost.getVersion();
                    entry.baseStorePolicyId = effectiveHost.getAssignedPolicyId();
                    entry.manualOverride = supersededManual;
                    entry.intentType = "ENFORCE";
                    entry.commandId = null;
                    entry.intentGeneration = 0L;
                    entry.host = effectiveHost;
                    manualLock = supersededManual;
                    isReleaseRetry = false;
                } else if (effectiveHost != null
                        && !Objects.equals(effectiveHost.getAssignedPolicyId(), entry.baseStorePolicyId)) {
                    log.warn("[Retry Guard] AMBIGUOUS_STORE_POLICY_DRIFT for mac={} baseStorePolicy={} livePolicy={} (policyVersion unchanged={}); keeping intent target={} fail-closed",
                            macKey, entry.baseStorePolicyId, effectiveHost.getAssignedPolicyId(),
                            effectiveHost.getPolicyVersion(), entry.policyId);
                    expectedState.enforcementVerificationPending.put(macKey, Boolean.TRUE);
                }

                if (effectiveDecision == null || effectiveHost == null) {
                    removeRetryEntryLocked(expectedState, macKey, entry);
                    return false;
                }
                if (enforcementService == null) {
                    unavailableAudit = scheduleNextBackoffOrExhaustLocked(
                            expectedState, macKey, entry, "ENFORCEMENT_SERVICE_UNAVAILABLE", nowMs);
                    // Defer audit log until after locks release
                } else {
                    if (entry.policyId != null && entry.policyId.equals(expectedState.inFlightPoliciesByMac.get(macKey))) {
                        return false;
                    }
                    entry.inFlight = true;
                    entry.lastAttemptAtMs = nowMs;
                    String retryCorrelation = "RETRY-" + macKey + "-G" + entry.txGeneration + "-A" + entry.retryCount;
                    retryCtx = EnforcementContext.create(effectiveHost, effectiveDecision, retryCorrelation);
                    entry.context = retryCtx;
                    expectedState.activeContexts.put(retryCtx.getExecutionId(), retryCtx);
                    expectedState.execIdToGeneration.put(retryCtx.getExecutionId(), entry.txGeneration);
                    expectedState.inFlightPoliciesByMac.put(macKey,
                            entry.policyId != null ? entry.policyId : effectiveDecision.getPolicyId());
                    PendingBusMutation snap = new PendingBusMutation(
                            macKey,
                            expectedState.manualOverrideActive.get(macKey),
                            expectedState.activePoliciesByMac.get(macKey),
                            isReleaseRetry || manualLock,
                            !isReleaseRetry && manualLock,
                            isReleaseRetry ? null : effectiveDecision.getPolicyId(),
                            entry.commandId,
                            entry.intentGeneration,
                            entry.intentType,
                            entry.policyVersion,
                            entry.baseStoreVersion,
                            entry.baseStorePolicyId
                    );
                    expectedState.pendingMutations.put(retryCtx.getExecutionId(), snap);
                }
            } finally {
                lock.unlock();
            }

            if (retryCtx != null && !deactivated && active && expectedState == this.currentState && enforcementService != null) {
                try {
                    EnforcementService svc = this.enforcementService;
                    EnforcementResponse resp = svc.executeContext(retryCtx);
                    if (!isExecutionResponseAccepted(svc, resp)) {
                        FailureCategory cat = classifyUnacceptedResponseCategory(resp);
                        String failReason = classifyUnacceptedResponseReason(resp);
                        log.warn("[Retry Scheduler] Retry submission not accepted for mac={} ({})", macKey, failReason);
                        onTransactionOutcomeForState(expectedState, retryCtx, false, cat, failReason);
                        return false;
                    }
                    return true;
                } catch (RuntimeException ex) {
                    log.warn("[Retry Scheduler] Retry dispatch threw exception for mac={}: {}", macKey, ex.getMessage());
                    onTransactionOutcomeForState(expectedState, retryCtx, false, FailureCategory.TRANSIENT_EXECUTION,
                            "EXECUTION_EXCEPTION: " + ex.getMessage());
                    return false;
                }
            }
        } finally {
            lifecycleLock.readLock().unlock();
            if (supersededIntentCmdId != null && securityStore != null && securityStore.isPendingManualIntentStoreReady()) {
                securityStore.removePendingManualIntentIfMatches(macKey, supersededIntentCmdId, supersededIntentGen);
            }
        }
        if (unavailableAudit != null && auditService != null) {
            auditService.recordAudit(unavailableAudit);
        }
        return false;
    }

    private CommandAuditRecord handleFailedTransactionRetryLocked(BusEpochState state, String macKey,
                                                                   EnforcementContext failedContext, long txGen,
                                                                   FailureCategory category, String reason,
                                                                   HostSecurityRecord prefetchedHost,
                                                                   PendingBusMutation snap) {
        if (!active || deactivated || macKey == null || failedContext == null) {
            return null;
        }
        String normalizedReason = (reason != null && !reason.trim().isEmpty()) ? reason.trim() : "ENFORCEMENT_EXECUTION_FAILED";
        FailureCategory effectiveCategory = category != null ? category : inferFailureCategoryFallback(normalizedReason);
        if (!effectiveCategory.isRetryable()) {
            RetryEntry existingToRemove = state.retryEntries.get(macKey);
            boolean removed = existingToRemove != null && removeRetryEntryLocked(state, macKey, existingToRemove);
            if (removed || (effectiveCategory != FailureCategory.ABSENT_OFFLINE && effectiveCategory != FailureCategory.CANCELLED)) {
                log.warn("[Retry Guard] Non-retryable failure category={} for mac={} reason={}; skipping retry scheduling",
                        effectiveCategory, macKey, normalizedReason);
            }
            return null;
        }

        HostSecurityRecord latestHost = (securityStore != null) ? prefetchedHost : failedContext.getHost();
        if (securityStore != null && latestHost == null) {
            removeRetryEntryLocked(state, macKey, null);
            return null;
        }
        if (latestHost != null && latestHost.getCurrentState() == SecurityState.OFFLINE) {
            removeRetryEntryLocked(state, macKey, null);
            return null;
        }
        if (isProtectedTarget(macKey, latestHost)) {
            removeRetryEntryLocked(state, macKey, null);
            return null;
        }

        long nowMs = requirePositiveClockMs();
        RetryEntry existing = state.retryEntries.get(macKey);
        if (existing != null && existing.txGeneration == txGen) {
            existing.inFlight = false;
            existing.host = latestHost != null ? latestHost : existing.host;
            return scheduleNextBackoffOrExhaustLocked(state, macKey, existing, normalizedReason, nowMs);
        }

        if (existing == null && !tryReserveRetrySlot(state, maxRetryEntries)) {
            log.warn("[Retry Bounded Capacity] Retry registry at capacity ({}); rejecting auto-retry for mac={} keeping fail-closed pending state",
                    maxRetryEntries, macKey);
            return CommandAuditRecord.of(
                    "RETRY-CAP-" + macKey + "-" + txGen,
                    "RETRY-CAP-" + macKey + "-" + txGen,
                    failedContext.getExecutionId() != null ? failedContext.getExecutionId() : "NONE",
                    (failedContext.getDecision() != null && failedContext.getDecision().isOverrideCurrent())
                            ? AuditType.MANUAL_REQUEST : AuditType.AUTONOMOUS_ENFORCEMENT,
                    "system-retry-scheduler",
                    "AUTO-RETRY",
                    "RETRY_CAPACITY_EXHAUSTED",
                    CommandStatus.REJECTED,
                    "mac=" + macKey + "; reason=" + normalizedReason + "; capacity=" + maxRetryEntries
            );
        }

        PolicyDecision dec = failedContext.getDecision();
        String intentType = snap != null ? snap.pendingIntentType : "ENFORCE";
        boolean isRelease = "RELEASE".equalsIgnoreCase(intentType);
        boolean manual = !isRelease && (Boolean.TRUE.equals(state.manualOverrideActive.get(macKey))
                || (latestHost != null && latestHost.hasDurableManualOverride())
                || (dec != null && dec.isOverrideCurrent()));
        String polId = dec != null ? dec.getPolicyId() : (latestHost != null ? latestHost.getAssignedPolicyId() : null);
        int basePolVer = (snap != null && snap.pendingIntentCommandId != null)
                ? snap.basePolicyVersion
                : (latestHost != null ? latestHost.getPolicyVersion() : 0);
        long baseStoreVer = (snap != null && snap.pendingIntentCommandId != null)
                ? snap.baseStoreVersion
                : (latestHost != null ? latestHost.getVersion() : 0L);
        String baseStorePolId = (snap != null && snap.baseStorePolicyId != null)
                ? snap.baseStorePolicyId
                : (latestHost != null ? latestHost.getAssignedPolicyId() : PolicyCatalog.DEFAULT_MONITORED_ID);

        RetryEntry fresh = new RetryEntry(
                macKey,
                latestHost != null ? latestHost : failedContext.getHost(),
                failedContext,
                polId,
                basePolVer,
                baseStoreVer,
                baseStorePolId,
                snap != null ? snap.pendingIntentCommandId : null,
                intentType,
                snap != null ? snap.pendingIntentGeneration : 0L,
                manual,
                txGen,
                nowMs,
                normalizedReason
        );
        RetryEntry prev = state.retryEntries.put(macKey, fresh);
        if (prev != null && existing == null) {
            // Unexpected overwrite under macLock safeguard: keep slot accounting exact
            state.reservedRetrySlots.decrementAndGet();
        }
        return scheduleNextBackoffOrExhaustLocked(state, macKey, fresh, normalizedReason, nowMs);
    }

    private CommandAuditRecord scheduleNextBackoffOrExhaustLocked(BusEpochState state, String macKey,
                                                                    RetryEntry entry, String reason, long nowMs) {
        entry.lastFailureReason = reason;
        entry.inFlight = false;
        int nextAttempt = entry.retryCount + 1;
        if (nextAttempt > Math.max(0, maxRetryAttempts)) {
            entry.exhausted = true;
            entry.nextRetryAtMs = Long.MAX_VALUE;
            state.enforcementVerificationPending.put(macKey, Boolean.TRUE);
            log.error("[Retry Exhausted] Reached maxRetryAttempts={} for mac={} policy={} lastReason={}; retaining restrictive policy & pending verification",
                    maxRetryAttempts, macKey, entry.policyId, reason);
            return CommandAuditRecord.of(
                    "RETRY-EXHAUSTED-" + macKey + "-G" + entry.txGeneration,
                    "RETRY-EXHAUSTED-" + macKey + "-G" + entry.txGeneration,
                    entry.context != null ? entry.context.getExecutionId() : "NONE",
                    entry.manualOverride ? AuditType.MANUAL_REQUEST : AuditType.AUTONOMOUS_ENFORCEMENT,
                    "system-retry-scheduler",
                    "AUTO-RETRY",
                    "ENFORCEMENT_RETRY_EXHAUSTED",
                    CommandStatus.REJECTED,
                    "mac=" + macKey + "; policy=" + entry.policyId + "; attempts=" + entry.retryCount
                            + "; lastFailure=" + reason + "; verificationPending=true"
            );
        }
        entry.retryCount = nextAttempt;
        long delayMs = computeBackoffDelayMs(nextAttempt);
        // R09-05 / R10-M2: Atomic deadline updates; keep METER_TABLE_DIRTY and ROLLBACK_INCOMPLETE separate.
        if (reason != null && reason.contains("METER_TABLE_DIRTY")) {
            delayMs = Math.max(delayMs, METER_DIRTY_RETRY_COOLDOWN_MS);
            meterDirtyBreakerUntilMs.accumulateAndGet(nowMs + delayMs, Math::max);
            log.error("[R09-05 METER_TABLE_DIRTY] Tripping retry cooldown={}ms for mac={} policy={}",
                    delayMs, macKey, entry.policyId);
        } else if (reason != null && reason.contains("ROLLBACK_INCOMPLETE")) {
            delayMs = Math.max(delayMs, METER_DIRTY_RETRY_COOLDOWN_MS);
            rollbackIncompleteCooldownUntilMs.accumulateAndGet(nowMs + delayMs, Math::max);
            log.error("[R10-M2 ROLLBACK_INCOMPLETE] Tripping rollback cooldown={}ms for mac={} policy={}",
                    delayMs, macKey, entry.policyId);
        }
        entry.nextRetryAtMs = nowMs + delayMs;
        log.info("[Retry Scheduled] mac={} policy={} txGen={} attempt={}/{} delayMs={} reason={}",
                macKey, entry.policyId, entry.txGeneration, entry.retryCount, maxRetryAttempts, delayMs, reason);
        return null;
    }

    private long computeBackoffDelayMs(int attemptNumber) {
        long init = Math.max(1L, initialRetryDelayMs);
        long max = Math.max(init, maxRetryDelayMs);
        int shift = Math.max(0, Math.min(attemptNumber - 1, 20));
        long exp = init * (1L << shift);
        if (exp <= 0L) {
            exp = max;
        }
        long base = Math.min(max, exp);
        double jf = Math.max(0.0, retryJitterFraction);
        long jitter = jf > 0.0 ? Math.round(base * jf * Math.max(0.0, Math.min(1.0, jitterSource.getAsDouble()))) : 0L;
        long sum = base + jitter;
        if (sum < 0L) {
            return max;
        }
        return Math.min(max, sum);
    }

    static FailureCategory inferFailureCategoryFallback(String reason) {
        if (reason == null) {
            return FailureCategory.TRANSIENT_EXECUTION;
        }
        String up = reason.toUpperCase();
        if (up.contains("VALIDATION_FAILED") || up.contains("INVALID_ENVELOPE") || "ERR_INVALID_RATE".equals(up) || up.startsWith("ERR_INVALID_RATE:")) {
            return FailureCategory.PERMANENT_VALIDATION;
        }
        if (up.contains("AUTHORIZATION_FAILED") || up.startsWith("ERR_AUTH_")) {
            return FailureCategory.PERMANENT_AUTHORIZATION;
        }
        if (up.contains("PROTECTED_ASSET_EXEMPT") || up.startsWith("ERR_PROTECTED_ASSET")) {
            return FailureCategory.PERMANENT_PROTECTED_ASSET;
        }
        if (up.contains("CHECKSUM") || up.contains("REPLAY")) {
            return FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY;
        }
        if (up.contains("CANCELLED")) {
            return FailureCategory.CANCELLED;
        }
        if (up.contains("HOST_NOT_PRESENT") || up.contains("OFFLINE")) {
            return FailureCategory.ABSENT_OFFLINE;
        }
        if (up.contains("TIMEOUT")) {
            return FailureCategory.TRANSIENT_TIMEOUT;
        }
        if (up.contains("DEVICE_UNREACHABLE")) {
            return FailureCategory.TRANSIENT_DEVICE;
        }
        if (up.contains("READBACK_VERIFICATION")) {
            return FailureCategory.TRANSIENT_VERIFICATION;
        }
        return FailureCategory.TRANSIENT_EXECUTION;
    }

    @Override
    public boolean hasActiveScheduledRetry(String mac) {
        if (mac == null) {
            return false;
        }
        BusEpochState state = this.currentState;
        if (deactivated || state == null) {
            return false;
        }
        return isActiveRetryEntry(state.retryEntries.get(mac.trim().toUpperCase()));
    }

    @Override
    public boolean isRetryExhausted(String mac) {
        if (mac == null) {
            return false;
        }
        BusEpochState state = this.currentState;
        if (deactivated || state == null) {
            return false;
        }
        RetryEntry entry = state.retryEntries.get(mac.trim().toUpperCase());
        return entry != null && entry.exhausted;
    }

    @Override
    public RetryStateSnapshot getRetryStateSnapshot(String mac) {
        if (mac == null) {
            return null;
        }
        BusEpochState state = this.currentState;
        RetryEntry e = state != null ? state.retryEntries.get(mac.trim().toUpperCase()) : null;
        if (e == null) {
            return null;
        }
        return new RetryStateSnapshot(
                e.macKey, e.policyId, e.context != null ? e.context.getExecutionId() : null,
                e.txGeneration, e.retryCount, e.nextRetryAtMs, e.exhausted, e.inFlight,
                e.manualOverride, e.lastFailureReason
        );
    }

    @Override
    public int getActiveRetryQueueSize() {
        BusEpochState state = this.currentState;
        return state != null ? state.retryEntries.size() : 0;
    }

    int getReservedRetrySlotCount() {
        BusEpochState state = this.currentState;
        return state != null ? state.reservedRetrySlots.get() : 0;
    }

    // --- Test / Configuration Hooks for Bounded Retry Determinism ---
    public void setClock(LongSupplier clock) {
        this.clock = Objects.requireNonNull(clock, "clock cannot be null");
    }

    public void setJitterSource(DoubleSupplier jitterSource) {
        this.jitterSource = Objects.requireNonNull(jitterSource, "jitterSource cannot be null");
    }

    public void setRetryConfig(long initialDelayMs, long maxDelayMs, int maxAttempts, int maxQueueEntries, double jitterFraction) {
        if (initialDelayMs < 1L) {
            throw new IllegalArgumentException("initialDelayMs must be >= 1");
        }
        if (maxDelayMs < initialDelayMs) {
            throw new IllegalArgumentException("maxDelayMs must be >= initialDelayMs");
        }
        if (maxAttempts < 0) {
            throw new IllegalArgumentException("maxAttempts must be >= 0");
        }
        if (maxQueueEntries < 1) {
            throw new IllegalArgumentException("maxQueueEntries must be >= 1");
        }
        if (Double.isNaN(jitterFraction) || jitterFraction < 0.0 || jitterFraction > 1.0) {
            throw new IllegalArgumentException("jitterFraction must be within [0.0, 1.0]");
        }
        this.initialRetryDelayMs = initialDelayMs;
        this.maxRetryDelayMs = maxDelayMs;
        this.maxRetryAttempts = maxAttempts;
        this.maxRetryEntries = maxQueueEntries;
        this.retryJitterFraction = jitterFraction;
    }

    public void setRetryTickIntervalMs(long retryTickIntervalMs) {
        if (retryTickIntervalMs < 1L) {
            throw new IllegalArgumentException("retryTickIntervalMs must be >= 1");
        }
        this.retryTickIntervalMs = retryTickIntervalMs;
    }

    public void setHydratedForTest(boolean hydratedState) {
        this.hydrated.set(hydratedState);
    }

    public boolean isRetrySchedulerRunning() {
        ScheduledExecutorService exec = this.retryScheduler;
        ScheduledFuture<?> future = this.retrySchedulerFuture;
        return active && !deactivated && exec != null && !exec.isShutdown() && future != null && !future.isCancelled();
    }

    // --- Dependency Setters for Unit/Integration Tests ---
    public void setEnforcementService(EnforcementService enforcementService) {
        BusEpochState state = this.currentState;
        detachOutcomeHookForState(state);
        this.enforcementService = enforcementService;
        attachOutcomeHookForState(state, null);
    }

    public FailureCategory getLastRejectionCategory(String commandIdOrKey) {
        BusEpochState state = this.currentState;
        return (state != null && commandIdOrKey != null) ? state.getRejectionCategory(commandIdOrKey) : null;
    }

    int getRejectionCategoryCount() {
        BusEpochState state = this.currentState;
        return state != null ? state.getRejectionCategoryCount() : 0;
    }

    Map<FailureCategory, Integer> getRetainedRejectionCategoryCounts() {
        BusEpochState state = this.currentState;
        return state != null ? state.getRetainedRejectionCategoryCounts() : java.util.Collections.emptyMap();
    }

    void setMaxRejectionCategoriesForTest(int cap) {
        BusEpochState state = this.currentState;
        if (state != null) {
            state.setMaxRejectionCategories(cap);
        }
    }

    void setMaxPendingManualIntentsForTest(int cap) {
        if (cap < 1) {
            throw new IllegalArgumentException("maxPendingManualIntents must be >= 1");
        }
        this.maxPendingManualIntents = cap;
    }

    int getMaxPendingManualIntents() {
        return this.maxPendingManualIntents;
    }

    String getRetryEntryPolicyIdForTest(String mac) {
        BusEpochState state = this.currentState;
        if (state == null || mac == null) return null;
        RetryEntry entry = state.retryEntries.get(mac.trim().toUpperCase());
        return entry != null ? entry.policyId : null;
    }

    String getRetryEntryIntentTypeForTest(String mac) {
        BusEpochState state = this.currentState;
        if (state == null || mac == null) return null;
        RetryEntry entry = state.retryEntries.get(mac.trim().toUpperCase());
        return entry != null ? entry.intentType : null;
    }

    boolean getRetryEntryManualFlagForTest(String mac) {
        BusEpochState state = this.currentState;
        if (state == null || mac == null) return false;
        RetryEntry entry = state.retryEntries.get(mac.trim().toUpperCase());
        return entry != null && entry.manualOverride;
    }

    String getPendingIntentRefTypeForTest(String mac) {
        BusEpochState state = this.currentState;
        if (state == null || mac == null) return null;
        PendingIntentRef ref = state.pendingIntentRefByMac.get(mac.trim().toUpperCase());
        return ref != null ? ref.intentType : null;
    }

    private static boolean isRestrictiveOrManualRecord(HostSecurityRecord rec) {
        if (rec == null) {
            return false;
        }
        if (rec.hasDurableManualOverride()) {
            return true;
        }
        SecurityState st = rec.getCurrentState();
        return st == SecurityState.BLOCKED || st == SecurityState.ISOLATED || st == SecurityState.RATE_LIMITED;
    }

    private void removeCommittedPendingIntentIfVerified(String macUpper, PendingBusMutation snap) {
        SecurityStoreService store = this.securityStore;
        if (store == null || !store.isPendingManualIntentStoreReady() || snap == null || snap.pendingIntentCommandId == null) {
            return;
        }
        HostSecurityRecord live = store.getHostByMac(macUpper);
        if (live != null) {
            boolean isRelease = "RELEASE".equalsIgnoreCase(snap.pendingIntentType);
            boolean verified = isRelease
                    ? !live.hasDurableManualOverride()
                    : (live.hasDurableManualOverride() && Objects.equals(live.getAssignedPolicyId(), snap.targetActivePolicyId));
            if (!verified) {
                log.warn("[PendingIntent Cleanup] Deferred removal for mac={} cmd={} gen={} (store state not yet reflecting {})",
                        macUpper, snap.pendingIntentCommandId, snap.pendingIntentGeneration, snap.pendingIntentType);
                return;
            }
        }
        store.removePendingManualIntentIfMatches(macUpper, snap.pendingIntentCommandId, snap.pendingIntentGeneration);
    }

    private String serializePendingIntent(String intentType, String macUpper, ManualEnforcementCommand mec,
                                          String idempKey, long intentGeneration, PolicyDecision decision,
                                          HostSecurityRecord existingHost) {
        ObjectNode node = INTENT_MAPPER.createObjectNode();
        node.put("schemaVersion", 1);
        node.put("intentType", intentType);
        node.put("mac", macUpper);
        node.put("commandId", mec.getCommandId());
        if (idempKey != null) node.put("idempotencyKey", idempKey); else node.putNull("idempotencyKey");
        node.put("intentGeneration", intentGeneration);
        if (decision.getPolicyId() != null) node.put("policyId", decision.getPolicyId()); else node.putNull("policyId");
        node.put("targetState", decision.getTargetState() != null ? decision.getTargetState().name() : SecurityState.MONITORED.name());
        node.put("actionProfile", decision.getActionProfile() != null ? decision.getActionProfile().name() : ActionProfile.OBSERVATION.name());
        if (decision.getMeterProfile() != null) node.put("meterProfile", decision.getMeterProfile().name()); else node.putNull("meterProfile");
        if (decision.getCustomRateKbps() != null) node.put("customRateKbps", decision.getCustomRateKbps()); else node.putNull("customRateKbps");
        if (mec.getOperator() != null) node.put("operator", mec.getOperator()); else node.putNull("operator");
        if (mec.getTicket() != null) node.put("ticket", mec.getTicket()); else node.putNull("ticket");
        if (mec.getReason() != null) node.put("reason", mec.getReason()); else node.putNull("reason");
        node.put("basePolicyVersion", existingHost != null ? existingHost.getPolicyVersion() : 0);
        node.put("baseStoreVersion", existingHost != null ? existingHost.getVersion() : 0L);
        node.put("baseStorePolicyId", existingHost != null ? existingHost.getAssignedPolicyId() : PolicyCatalog.DEFAULT_MONITORED_ID);
        node.put("createdAtMs", requirePositiveClockMs());
        node.put("status", "PENDING");
        return node.toString();
    }

    private CommandDispatchResult handleRejectedDurableDispatch(
            BusEpochState state, String macKey, HostSecurityRecord host, ManualEnforcementCommand mec,
            String idempKey, String execId, boolean isAutonomous,
            String persistedIntentCmdId, long persistedIntentGen, String previousIntentJson, String baseFailReason) {
        AuditType resolvedAuditType = isAutonomous ? AuditType.AUTONOMOUS_ENFORCEMENT : AuditType.MANUAL_REQUEST;
        boolean hasPrior = previousIntentJson != null && !previousIntentJson.trim().isEmpty();
        boolean rolledBack = false;
        // Step A: Conditional durable rollback strictly outside all locks
        if (securityStore != null) {
            try {
                rolledBack = hasPrior
                        ? securityStore.restorePendingManualIntentIfMatches(
                                macKey, persistedIntentCmdId, persistedIntentGen, previousIntentJson)
                        : securityStore.removePendingManualIntentIfMatches(
                                macKey, persistedIntentCmdId, persistedIntentGen);
            } catch (RuntimeException ex) {
                log.warn("[PendingIntent Rollback] Durable rollback threw for mac={} cmd={} gen={}: {}",
                        macKey, persistedIntentCmdId, persistedIntentGen, ex.getMessage());
                rolledBack = false;
            }
        }

        // Case 1: No prior intent and confirmed removal
        if (!hasPrior && rolledBack) {
            lifecycleLock.readLock().lock();
            try {
                if (!deactivated && state == this.currentState) {
                    Lock ml = state.macLock(macKey);
                    ml.lock();
                    try {
                        if (!deactivated && state == this.currentState) {
                            PendingIntentRef curRef = state.pendingIntentRefByMac.get(macKey);
                            boolean refIsOurs = curRef != null
                                    && curRef.intentGeneration == persistedIntentGen
                                    && persistedIntentCmdId.equals(curRef.commandId);
                            if (refIsOurs) {
                                state.pendingIntentRefByMac.remove(macKey, curRef);
                            }
                            RetryEntry curRetry = state.retryEntries.get(macKey);
                            if (curRetry != null && curRetry.intentGeneration == persistedIntentGen
                                    && persistedIntentCmdId.equals(curRetry.commandId)) {
                                removeRetryEntryLocked(state, macKey, curRetry);
                            }
                            if (curRef == null || refIsOurs) {
                                state.nextGeneration(macKey);
                            }
                            if (isRestrictiveOrManualRecord(host)) {
                                state.enforcementVerificationPending.put(macKey, Boolean.TRUE);
                            }
                        }
                    } finally {
                        ml.unlock();
                    }
                }
            } finally {
                lifecycleLock.readLock().unlock();
            }
            CommandDispatchResult rejected = CommandDispatchResult.rejected(mec.getCommandId(), idempKey, baseFailReason);
            if (auditService != null) {
                auditService.recordAudit(CommandAuditRecord.of(
                        mec.getCommandId(), idempKey, execId, resolvedAuditType,
                        mec.getOperator(), mec.getTicket(), baseFailReason,
                        CommandStatus.REJECTED, rejected.getMessage()
                ));
            }
            return rejected;
        }

        // Case 2: Prior intent existed and confirmed in-place restoration
        if (hasPrior && rolledBack) {
            ParsedPendingIntent prev = parsePendingIntent(previousIntentJson);
            if (prev == null) {
                // Corrupt prior JSON: fail closed as CLEANUP_PENDING
                markVerificationPendingLocked(state, macKey);
                String msg = "OUTCOME_INDETERMINATE: ERR_DISPATCH_CLEANUP_PENDING: prior intent restored but unparseable (" + baseFailReason + ")";
                return recordCleanupPendingResult(mec, idempKey, persistedIntentGen, resolvedAuditType, msg);
            }
            boolean needDivergenceProbe = false;
            lifecycleLock.readLock().lock();
            try {
                if (!deactivated && state == this.currentState) {
                    Lock ml = state.macLock(macKey);
                    ml.lock();
                    try {
                        if (!deactivated && state == this.currentState) {
                            PendingIntentRef curRef = state.pendingIntentRefByMac.get(macKey);
                            if (curRef == null || curRef.intentGeneration <= persistedIntentGen) {
                                // Remove rejected command's retry entry first so newer-gen guard does not block restoring prev
                                RetryEntry curRetry = state.retryEntries.get(macKey);
                                if (curRetry != null && curRetry.intentGeneration == persistedIntentGen
                                        && persistedIntentCmdId.equals(curRetry.commandId)) {
                                    removeRetryEntryLocked(state, macKey, curRetry);
                                }
                                state.pendingIntentRefByMac.put(macKey, prev.toRef());
                                state.nextGeneration(macKey); // Fence stale callbacks from rejected command
                                seedHydratedRetryEntryLocked(state, macKey, host, prev);
                                if (prev.isRelease()) {
                                    state.manualOverrideActive.remove(macKey);
                                } else {
                                    state.manualOverrideActive.put(macKey, Boolean.TRUE);
                                }
                                state.enforcementVerificationPending.put(macKey, Boolean.TRUE);
                            } else {
                                needDivergenceProbe = true;
                            }
                        }
                    } finally {
                        ml.unlock();
                    }
                }
            } finally {
                lifecycleLock.readLock().unlock();
            }

            String failReason = baseFailReason + "; prior pending intent restored (cmd=" + prev.commandId + ", gen=" + prev.intentGeneration + ")";
            if (needDivergenceProbe) {
                // Condition 2A: Reconcile unexpected durable-vs-in-memory divergence strictly outside locks
                ParsedPendingIntent probed = probeDurableIntentSafe(macKey);
                if (probed != null && probed.intentGeneration > persistedIntentGen) {
                    lifecycleLock.readLock().lock();
                    try {
                        if (!deactivated && state == this.currentState) {
                            Lock ml = state.macLock(macKey);
                            ml.lock();
                            try {
                                if (!deactivated && state == this.currentState) {
                                    state.pendingIntentRefByMac.put(macKey, probed.toRef());
                                    seedHydratedRetryEntryLocked(state, macKey, host, probed);
                                    if (probed.isRelease()) {
                                        state.manualOverrideActive.remove(macKey);
                                    } else {
                                        state.manualOverrideActive.put(macKey, Boolean.TRUE);
                                    }
                                    state.enforcementVerificationPending.put(macKey, Boolean.TRUE);
                                }
                            } finally {
                                ml.unlock();
                            }
                        }
                    } finally {
                        lifecycleLock.readLock().unlock();
                    }
                    failReason = baseFailReason + "; reconciled newer durable intent gen=" + probed.intentGeneration;
                } else {
                    markVerificationPendingLocked(state, macKey);
                    log.warn("[PendingIntent Rollback] Ambiguous durable-vs-in-memory divergence for mac={} cmd={} gen={}; deferring automatic recovery fail-closed",
                            macKey, persistedIntentCmdId, persistedIntentGen);
                    failReason = baseFailReason + "; prior intent restored with ambiguous in-memory divergence (deferred fail-closed)";
                }
            }

            CommandDispatchResult rejected = CommandDispatchResult.rejected(mec.getCommandId(), idempKey, failReason);
            if (auditService != null) {
                auditService.recordAudit(CommandAuditRecord.of(
                        mec.getCommandId(), idempKey, execId, resolvedAuditType,
                        mec.getOperator(), mec.getTicket(), failReason,
                        CommandStatus.REJECTED, rejected.getMessage()
                ));
            }
            return rejected;
        }

        // Case 3: Unconfirmed / failed rollback — probe durable state strictly outside locks
        ParsedPendingIntent probed = probeDurableIntentSafe(macKey);
        if (probed != null && probed.intentGeneration > persistedIntentGen) {
            // Subcase 3a: Superseded by a newer durable intent — clear only our own entry
            lifecycleLock.readLock().lock();
            try {
                if (!deactivated && state == this.currentState) {
                    Lock ml = state.macLock(macKey);
                    ml.lock();
                    try {
                        if (!deactivated && state == this.currentState) {
                            PendingIntentRef curRef = state.pendingIntentRefByMac.get(macKey);
                            if (curRef != null && curRef.intentGeneration == persistedIntentGen
                                    && persistedIntentCmdId.equals(curRef.commandId)) {
                                state.pendingIntentRefByMac.remove(macKey, curRef);
                            }
                            RetryEntry curRetry = state.retryEntries.get(macKey);
                            if (curRetry != null && curRetry.intentGeneration == persistedIntentGen
                                    && persistedIntentCmdId.equals(curRetry.commandId)) {
                                removeRetryEntryLocked(state, macKey, curRetry);
                            }
                        }
                    } finally {
                        ml.unlock();
                    }
                }
            } finally {
                lifecycleLock.readLock().unlock();
            }
            String supersededMsg = baseFailReason + "; superseded by newer durable intent gen=" + probed.intentGeneration;
            CommandDispatchResult rejected = CommandDispatchResult.rejected(mec.getCommandId(), idempKey, supersededMsg);
            if (auditService != null) {
                auditService.recordAudit(CommandAuditRecord.of(
                        mec.getCommandId(), idempKey, execId, resolvedAuditType,
                        mec.getOperator(), mec.getTicket(), supersededMsg,
                        CommandStatus.REJECTED, rejected.getMessage()
                ));
            }
            return rejected;
        }

        // Subcase 3b: Rollback unconfirmed / indeterminate — keep pendingIntentRefByMac & verificationPending fail-closed
        markVerificationPendingLocked(state, macKey);
        String msg = "OUTCOME_INDETERMINATE: ERR_DISPATCH_CLEANUP_PENDING: durable intent rollback unconfirmed; intent remains pending reconciliation (" + baseFailReason + ")";
        return recordCleanupPendingResult(mec, idempKey, persistedIntentGen, resolvedAuditType, msg);
    }

    private ParsedPendingIntent probeDurableIntentSafe(String macKey) {
        if (securityStore == null || macKey == null) {
            return null;
        }
        try {
            String json = securityStore.getPendingManualIntent(macKey);
            return json != null ? parsePendingIntent(json) : null;
        } catch (RuntimeException ex) {
            log.warn("[PendingIntent Rollback] Durable probe failed for mac={}: {}", macKey, ex.getMessage());
            return null;
        }
    }

    private void markVerificationPendingLocked(BusEpochState state, String macKey) {
        lifecycleLock.readLock().lock();
        try {
            if (!deactivated && state == this.currentState && macKey != null) {
                Lock ml = state.macLock(macKey);
                ml.lock();
                try {
                    if (!deactivated && state == this.currentState) {
                        state.enforcementVerificationPending.put(macKey, Boolean.TRUE);
                    }
                } finally {
                    ml.unlock();
                }
            }
        } finally {
            lifecycleLock.readLock().unlock();
        }
    }

    private CommandDispatchResult recordCleanupPendingResult(
            ManualEnforcementCommand mec, String idempKey, long persistedIntentGen,
            AuditType resolvedAuditType, String msg) {
        String cleanupExecId = "CLEANUP_PENDING:" + mec.getCommandId() + ":G" + persistedIntentGen;
        CommandDispatchResult res = new CommandDispatchResult(
                false, mec.getCommandId(), idempKey, cleanupExecId,
                CommandStatus.CLEANUP_PENDING, msg, CommandTimestamps.initial());
        if (auditService != null) {
            auditService.recordAudit(CommandAuditRecord.of(
                    mec.getCommandId(), idempKey, cleanupExecId, resolvedAuditType,
                    mec.getOperator(), mec.getTicket(), msg,
                    CommandStatus.CLEANUP_PENDING, msg
            ));
        }
        return res;
    }

    private ParsedPendingIntent parsePendingIntent(String json) {
        if (json == null || json.trim().isEmpty()) {
            return null;
        }
        try {
            JsonNode n = INTENT_MAPPER.readTree(json);
            if (n == null || !n.isObject()) {
                return null;
            }
            return new ParsedPendingIntent(
                    n.path("schemaVersion").asInt(1),
                    n.path("intentType").asText("ENFORCE"),
                    n.path("mac").asText(null),
                    n.path("commandId").asText(null),
                    n.hasNonNull("idempotencyKey") ? n.get("idempotencyKey").asText() : null,
                    n.path("intentGeneration").asLong(0L),
                    n.hasNonNull("policyId") ? n.get("policyId").asText() : null,
                    n.hasNonNull("targetState") ? n.get("targetState").asText() : null,
                    n.hasNonNull("actionProfile") ? n.get("actionProfile").asText() : null,
                    n.hasNonNull("meterProfile") ? n.get("meterProfile").asText() : null,
                    n.hasNonNull("customRateKbps") ? n.get("customRateKbps").asInt() : null,
                    n.hasNonNull("operator") ? n.get("operator").asText() : null,
                    n.hasNonNull("ticket") ? n.get("ticket").asText() : null,
                    n.hasNonNull("reason") ? n.get("reason").asText() : null,
                    n.path("basePolicyVersion").asInt(0),
                    n.path("baseStoreVersion").asLong(0L),
                    n.path("baseStorePolicyId").asText(PolicyCatalog.DEFAULT_MONITORED_ID),
                    n.path("createdAtMs").asLong(0L),
                    n.path("status").asText("PENDING")
            );
        } catch (Exception ex) {
            log.warn("[PendingIntent] Failed to parse durable pending intent JSON: {}", ex.getMessage());
            return null;
        }
    }

    void recordRejectionCategoryForTest(String key, FailureCategory category) {
        BusEpochState state = this.currentState;
        if (state != null) {
            state.recordRejectionCategory(key, category);
        }
    }

    Object getCurrentEpochStateForTest() {
        return this.currentState;
    }

    FailureCategory getRejectionCategoryInStateForTest(Object epochState, String key) {
        if (epochState instanceof BusEpochState) {
            return ((BusEpochState) epochState).getRejectionCategory(key);
        }
        return null;
    }

    boolean hasPendingMutation(String execId) {
        BusEpochState state = this.currentState;
        return state != null && execId != null && state.pendingMutations.containsKey(execId);
    }

    boolean hasExecGeneration(String execId) {
        BusEpochState state = this.currentState;
        return state != null && execId != null && state.execIdToGeneration.containsKey(execId);
    }

    int getPendingMutationCount() {
        BusEpochState state = this.currentState;
        return state != null ? state.pendingMutations.size() : 0;
    }

    int getExecGenerationCount() {
        BusEpochState state = this.currentState;
        return state != null ? state.execIdToGeneration.size() : 0;
    }

    String getInFlightPolicy(String mac) {
        BusEpochState state = this.currentState;
        return (state != null && mac != null) ? state.inFlightPoliciesByMac.get(mac.trim().toUpperCase()) : null;
    }

    String getActivePolicy(String mac) {
        BusEpochState state = this.currentState;
        return (state != null && mac != null) ? state.activePoliciesByMac.get(mac.trim().toUpperCase()) : null;
    }

    long getActiveEpoch() {
        BusEpochState state = this.currentState;
        return state != null ? state.epoch : 0L;
    }

    EnforcementServiceImpl.TransactionOutcomeDetailListener getBoundOutcomeListenerForCurrentState() {
        BusEpochState state = this.currentState;
        return state != null ? state.outcomeListener : null;
    }

    public void setAuditService(AuditService auditService) {
        this.auditService = auditService;
    }

    public void setCoordinator(EnforcementTransactionCoordinator coordinator) {
        this.coordinator = coordinator;
    }

    public void setSecurityStore(SecurityStoreService securityStore) {
        this.securityStore = securityStore;
        if (active && !deactivated && securityStore != null) {
            reconcileOverridesFromStore();
        }
    }

    public void setProtectedAssetsRegistry(ProtectedAssetsRegistryService protectedAssetsRegistry) {
        this.protectedAssetsRegistry = protectedAssetsRegistry;
    }

    private boolean isProtectedTarget(String mac, HostSecurityRecord existingHost) {
        String cleanMac = mac != null ? mac.trim() : "";
        String cleanIp = existingHost != null && existingHost.getIp() != null ? existingHost.getIp().trim() : "";
        if (org.sdnsentinel.security.SecurityConstants.isProtectedFallbackIdentity(cleanMac, cleanIp)) {
            return true;
        }
        if (protectedAssetsRegistry != null) {
            if (!cleanMac.isEmpty() && protectedAssetsRegistry.isProtected(cleanMac, "None")) {
                return true;
            }
            if (!cleanIp.isEmpty() && !"Unknown".equalsIgnoreCase(cleanIp)
                    && protectedAssetsRegistry.isProtectedIp(cleanIp)) {
                return true;
            }
        }
        return false;
    }

    private static Integer resolvePresetRateKbps(Policy policy) {
        if (policy == null) {
            return null;
        }
        if (PolicyCatalog.RATE_LIMIT_5MBPS_ID.equals(policy.getPolicyId())) {
            return org.sdnsentinel.security.SecurityConstants.RATE_HIGH_KBPS;
        }
        if (PolicyCatalog.RATE_LIMIT_1MBPS_ID.equals(policy.getPolicyId())) {
            return org.sdnsentinel.security.SecurityConstants.RATE_MEDIUM_KBPS;
        }
        if (PolicyCatalog.RATE_LIMIT_512KBPS_ID.equals(policy.getPolicyId())) {
            return org.sdnsentinel.security.SecurityConstants.RATE_LOW_KBPS;
        }
        return null;
    }

    private static Float expectedManualTrustForAction(ActionProfile profile, Integer rateKbps) {
        if (profile == ActionProfile.ALLOW_NORMAL) {
            return 80.0f;
        }
        if (rateKbps != null) {
            if (rateKbps == 5000) return 75.0f;
            if (rateKbps == 1000) return 65.0f;
            if (rateKbps == 512) return 55.0f;
        }
        if (profile == ActionProfile.RATE_LIMIT_HIGH) return 75.0f;
        if (profile == ActionProfile.RATE_LIMIT_MEDIUM) return 65.0f;
        if (profile == ActionProfile.RATE_LIMIT_LOW) return 55.0f;
        return null;
    }

    @Override
    public CommandDispatchResult dispatch(EnforcementCommand command) {
        return internalDispatch(command, null);
    }

    private SecurityState mapActionProfileToState(org.sdnsentinel.security.model.ActionProfile profile) {
        if (profile == null) return SecurityState.MONITORED;
        switch (profile) {
            case QUARANTINE:
            case TOTAL_ISOLATION:
                return SecurityState.ISOLATED;
            case HARD_BLOCK:
            case SOFT_BLOCK:
            case EMERGENCY_BLOCK:
                return SecurityState.BLOCKED;
            case RATE_LIMIT_LOW:
            case RATE_LIMIT_MEDIUM:
            case RATE_LIMIT_HIGH:
                return SecurityState.RATE_LIMITED;
            case ALLOW_NORMAL:
                return SecurityState.TRUSTED;
            case OBSERVATION:
                return SecurityState.MONITORED;
            default:
                return SecurityState.MONITORED;
        }
    }

    private CommandDispatchResult internalDispatch(EnforcementCommand command, CommandContext ctx) {
        if (command == null) {
            return CommandDispatchResult.rejected("UNKNOWN", "UNKNOWN", "Command cannot be null");
        }
        if (deactivated) {
            return CommandDispatchResult.rejected(command.getCommandId(), command.getIdempotencyKey(),
                    "CommandBus is deactivated");
        }

        BusEpochState state = this.currentState;
        String idempKey = command.getIdempotencyKey();
        if (isDuplicate(idempKey)) {
            CommandDispatchResult cached = state.idempotencyCache.get(idempKey.trim());
            state.recordRejectionCategory(command.getCommandId(), FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY);
            state.recordRejectionCategory(idempKey.trim(), FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY);
            if (auditService != null) {
                auditService.recordAudit(CommandAuditRecord.of(
                        command.getCommandId(), idempKey, cached.getExecutionId(),
                        AuditType.VALIDATION_FAILED,
                        ctx != null ? ctx.getOperator() : command.getOperator(),
                        command.getTicket(),
                        "PERMANENT_CHECKSUM_OR_REPLAY: IDEMPOTENT_REPLAY",
                        CommandStatus.DUPLICATE,
                        "Idempotent replay rejected: key=" + idempKey
                ));
            }
            log.info("[Stage 5+ Command Bus] Idempotent replay detected for key {}. Returning duplicate status.", idempKey);
            return CommandDispatchResult.duplicate(command.getCommandId(), cached.getExecutionId(), idempKey,
                    "Idempotent replay: command already dispatched or active");
        }

        if (!command.validate()) {
            String reason = "Command validation failed: mandatory fields missing or invalid";
            state.recordRejectionCategory(command.getCommandId(), FailureCategory.PERMANENT_VALIDATION);
            CommandDispatchResult rej = CommandDispatchResult.rejected(command.getCommandId(), idempKey, reason);
            if (auditService != null) {
                auditService.recordAudit(CommandAuditRecord.of(
                        command.getCommandId(), idempKey, rej.getExecutionId(),
                        AuditType.VALIDATION_FAILED, "operator", "N/A", reason, CommandStatus.REJECTED, reason
                ));
            }
            return rej;
        }

        if (ctx != null) {
            AuthorizationResult ticketAuth = AuthorizationValidator.authorizeTicket(
                    ctx.getOperator(), ctx.getTicketToken(), ctx.getRole());
            if (!ticketAuth.isAuthorized()) {
                String msg = ticketAuth.getErrorCode() + ": " + ticketAuth.getMessage();
                state.recordRejectionCategory(command.getCommandId(), FailureCategory.PERMANENT_AUTHORIZATION);
                CommandDispatchResult rej = CommandDispatchResult.rejected(command.getCommandId(), idempKey, msg);
                if (auditService != null) {
                    auditService.recordAudit(CommandAuditRecord.of(
                            command.getCommandId(), idempKey, rej.getExecutionId(),
                            AuditType.AUTHORIZATION_FAILED, ctx.getOperator(), command.getTicket(),
                            msg, CommandStatus.REJECTED, msg
                    ));
                }
                return rej;
            }
            AuthorizationResult cmdAuth = AuthorizationValidator.authorizeCommand(command, ctx.getRole());
            if (!cmdAuth.isAuthorized()) {
                String msg = cmdAuth.getErrorCode() + ": " + cmdAuth.getMessage();
                state.recordRejectionCategory(command.getCommandId(), FailureCategory.PERMANENT_AUTHORIZATION);
                CommandDispatchResult rej = CommandDispatchResult.rejected(command.getCommandId(), idempKey, msg);
                if (auditService != null) {
                    auditService.recordAudit(CommandAuditRecord.of(
                            command.getCommandId(), idempKey, rej.getExecutionId(),
                            AuditType.AUTHORIZATION_FAILED, ctx.getOperator(), command.getTicket(),
                            msg, CommandStatus.REJECTED, msg
                    ));
                }
                return rej;
            }
        }

        CommandDispatchResult result;
        if (command instanceof ManualEnforcementCommand) {
            ManualEnforcementCommand mec = (ManualEnforcementCommand) command;
            // A1.2 GAP-16: Only BLOCK/ISOLATE profiles may default to a persistent override lock when manualOverride is null
            boolean isHardOverrideProfile = mec.getActionProfile() == ActionProfile.HARD_BLOCK
                    || mec.getActionProfile() == ActionProfile.SOFT_BLOCK
                    || mec.getActionProfile() == ActionProfile.EMERGENCY_BLOCK
                    || mec.getActionProfile() == ActionProfile.QUARANTINE
                    || mec.getActionProfile() == ActionProfile.TOTAL_ISOLATION;
            boolean locksOverride = mec.getManualOverride() != null ? mec.getManualOverride() : isHardOverrideProfile;
            boolean isAutonomous = mec.getManualOverride() != null
                    && !mec.getManualOverride()
                    && mec.getPolicyId() != null
                    && mec.getPolicyId().startsWith("POLICY-");
            boolean hasReleasePrefix = mec.getPolicyId() != null
                    && (mec.getPolicyId().startsWith("POLICY_MANUAL_RELEASE")
                            || "POLICY_RELEASE".equals(mec.getPolicyId()));
            boolean isExplicitRelease = mec.getManualOverride() != null
                    && !mec.getManualOverride()
                    && !isAutonomous
                    && mec.getActionProfile() == ActionProfile.ALLOW_NORMAL
                    && (hasReleasePrefix || mec.getTrustScore() == null || mec.getTrustScore() <= 0.0);
            boolean isVerifyTrustSync = !isAutonomous
                    && !isExplicitRelease
                    && Boolean.FALSE.equals(mec.getManualOverride())
                    && mec.getActionProfile() == ActionProfile.ALLOW_NORMAL
                    && mec.getTrustScore() != null
                    && mec.getTrustScore() > 0.0;

            String macKey = mec.getHostMac() != null ? mec.getHostMac().trim().toUpperCase() : null;
            HostSecurityRecord existingHost = (securityStore != null && mec.getHostMac() != null)
                    ? securityStore.getHostByMac(mec.getHostMac())
                    : null;

            boolean allowProtectedInfraSync = isAutonomous
                    && mec.getActionProfile() == ActionProfile.ALLOW_NORMAL
                    && PolicyCatalog.INFRA_TRUSTED_ID.equals(mec.getPolicyId());

            if (isProtectedTarget(mec.getHostMac(), existingHost) && !allowProtectedInfraSync) {
                String rejectMsg = "ERR_PROTECTED_ASSET: Gateway and protected infrastructure assets are immutable and exempt";
                log.warn("[Gateway-Immunity] Rejected {} command {} for protected mac={}",
                        isAutonomous ? "autonomous" : "manual", mec.getActionProfile(), mec.getHostMac());
                result = CommandDispatchResult.rejected(mec.getCommandId(), idempKey, rejectMsg);
                if (auditService != null) {
                    auditService.recordAudit(CommandAuditRecord.of(
                            mec.getCommandId(), idempKey, result.getExecutionId(),
                            isAutonomous ? AuditType.AUTONOMOUS_ENFORCEMENT : AuditType.MANUAL_REQUEST,
                            mec.getOperator(), mec.getTicket(), mec.getReason(),
                            CommandStatus.REJECTED, rejectMsg
                    ));
                }
            } else {
                boolean intentStoreReady = securityStore != null && securityStore.isPendingManualIntentStoreReady();
                ParsedPendingIntent existingDurableIntent = (intentStoreReady && macKey != null)
                        ? parsePendingIntent(securityStore.getPendingManualIntent(macKey))
                        : null;
                boolean isDuplicatePendingIntent = existingDurableIntent != null
                        && ((mec.getCommandId() != null && mec.getCommandId().equals(existingDurableIntent.commandId))
                                || (idempKey != null && idempKey.trim().equals(existingDurableIntent.idempotencyKey)));
                boolean hasPendingEnforceIntent = (existingDurableIntent != null && !existingDurableIntent.isRelease())
                        || (macKey != null && state.pendingIntentRefByMac.get(macKey) != null
                                && !"RELEASE".equalsIgnoreCase(state.pendingIntentRefByMac.get(macKey).intentType));

                boolean hasHardLockInMap = macKey != null && Boolean.TRUE.equals(state.manualOverrideActive.get(macKey));
                boolean hasHardLockInStore = existingHost != null
                        && (existingHost.hasDurableManualOverride()
                                && (existingHost.getCurrentState() == SecurityState.BLOCKED
                                        || existingHost.getCurrentState() == SecurityState.ISOLATED
                                        || existingHost.getCurrentState() == SecurityState.RATE_LIMITED
                                        || existingHost.getCurrentState() == SecurityState.OFFLINE
                                        || isAutonomous));
                boolean hasActiveHardLock = hasHardLockInMap || hasHardLockInStore || hasPendingEnforceIntent;

                boolean invalidPresetRate = false;
                String rateValidationError = null;
                if (!isAutonomous && (mec.getActionProfile() == ActionProfile.RATE_LIMIT_LOW
                        || mec.getActionProfile() == ActionProfile.RATE_LIMIT_MEDIUM
                        || mec.getActionProfile() == ActionProfile.RATE_LIMIT_HIGH)) {
                    Integer reqRate = mec.getCustomRateKbps();
                    if (reqRate != null && reqRate != 512 && reqRate != 1000 && reqRate != 5000) {
                        invalidPresetRate = true;
                        rateValidationError = "ERR_INVALID_RATE: Allowed manual throttle presets are 512, 1000, or 5000 kbps";
                    }
                }

                if (isDuplicatePendingIntent) {
                    result = CommandDispatchResult.duplicate(mec.getCommandId(),
                            "DUPLICATE-INTENT-" + existingDurableIntent.commandId, idempKey,
                            "Idempotent duplicate of pending manual intent " + existingDurableIntent.commandId);
                } else if (invalidPresetRate) {
                    result = CommandDispatchResult.rejected(mec.getCommandId(), idempKey, rateValidationError);
                    if (auditService != null) {
                        auditService.recordAudit(CommandAuditRecord.of(
                                mec.getCommandId(), idempKey, result.getExecutionId(),
                                AuditType.VALIDATION_FAILED, mec.getOperator(), mec.getTicket(), mec.getReason(),
                                CommandStatus.REJECTED, rateValidationError
                        ));
                    }
                } else if (hasActiveHardLock && (isAutonomous || (!locksOverride && !isExplicitRelease && !isVerifyTrustSync))) {
                    String rejectMsg = isAutonomous
                            ? "Hard manual BLOCK/ISOLATE override is active; autonomous update rejected"
                            : "Hard manual BLOCK/ISOLATE override is active; explicit release required";
                    log.warn("[Hard-Override Guard] Rejected {} for mac={} policyId={}: {}",
                            isAutonomous ? "autonomous command" : "non-release command",
                            mec.getHostMac(), mec.getPolicyId(), rejectMsg);
                    result = CommandDispatchResult.rejected(mec.getCommandId(), idempKey, rejectMsg);
                    if (auditService != null) {
                        auditService.recordAudit(CommandAuditRecord.of(
                                mec.getCommandId(), idempKey, result.getExecutionId(),
                                isAutonomous ? AuditType.AUTONOMOUS_ENFORCEMENT : AuditType.MANUAL_REQUEST,
                                mec.getOperator(), mec.getTicket(), mec.getReason(),
                                CommandStatus.REJECTED, rejectMsg
                        ));
                    }
                } else if (isExplicitRelease && existingHost == null) {
                    String missingTrustMsg = "ERR_UNKNOWN_HOST_TRUST: Authoritative host trust history missing; cannot fail open on RESTORE";
                    log.warn("[Phase 1.1 Fail-Closed] Rejected RESTORE for unknown host mac={}", mec.getHostMac());
                    result = CommandDispatchResult.rejected(mec.getCommandId(), idempKey, missingTrustMsg);
                    if (auditService != null) {
                        auditService.recordAudit(CommandAuditRecord.of(
                                mec.getCommandId(), idempKey, result.getExecutionId(),
                                AuditType.VALIDATION_FAILED, mec.getOperator(), mec.getTicket(), mec.getReason(),
                                CommandStatus.REJECTED, missingTrustMsg
                        ));
                    }
                } else {
                    Boolean prevOverride = macKey != null ? state.manualOverrideActive.get(macKey) : null;
                    String prevActivePolicy = macKey != null ? state.activePoliciesByMac.get(macKey) : null;
                    boolean hadOverride = Boolean.TRUE.equals(prevOverride) || hasHardLockInStore || hasPendingEnforceIntent;

                    boolean updateOverride = false;
                    boolean targetOverrideValue = false;
                    if (locksOverride) {
                        updateOverride = true;
                        targetOverrideValue = true;
                    } else if (isExplicitRelease || isVerifyTrustSync) {
                        updateOverride = true;
                        targetOverrideValue = false;
                    }

                    PolicyDecision decision;
                    String targetActivePolicyId;
                    if (isExplicitRelease) {
                        float currentTrust = existingHost.getTrustScore();
                        Policy resolved = policyCatalog.getPolicyForTrustScore(currentTrust, false);
                        Integer resolvedRate = resolvePresetRateKbps(resolved);
                        decision = new PolicyDecision(
                                mec.getHostMac(),
                                "None",
                                resolved.getPolicyId(),
                                resolved.getTargetState(),
                                resolved.getActionProfile(),
                                resolved.getMeterProfile(),
                                String.format("Explicit override release at trust=%.1f -> %s (%s)",
                                        currentTrust, resolved.getPolicyId(), mec.getReason()),
                                hadOverride,
                                System.currentTimeMillis(),
                                resolvedRate,
                                null
                        );
                        targetActivePolicyId = null;
                    } else {
                        Float targetTrustSync = null;
                        String resolvedPolicyId = mec.getPolicyId();
                        SecurityState resolvedTargetState = mapActionProfileToState(mec.getActionProfile());
                        ActionProfile resolvedActionProfile = mec.getActionProfile();
                        MeterProfile resolvedMeterProfile = mec.getMeterProfile();
                        Integer resolvedCustomRate = mec.getCustomRateKbps();
                        boolean overrideStoreLock = locksOverride || (hadOverride && isVerifyTrustSync);
                        targetActivePolicyId = mec.getPolicyId();
                        if (!isAutonomous && Boolean.FALSE.equals(mec.getManualOverride())
                                && mec.getTrustScore() != null && mec.getTrustScore() > 0.0) {
                            // Explicit manual enforcement-trust contract: authorized manual ALLOW/VERIFY (80.0)
                            // and preset RATE_LIMIT (5M=75.0, 1M=65.0, 512K=55.0) synchronize authoritative trust
                            // to the selected policy band while leaving manualOverrideActive=false.
                            float requestedTrust = Math.max(0.0f, Math.min(100.0f, mec.getTrustScore().floatValue()));
                            targetTrustSync = requestedTrust;
                            Policy authoritative = policyCatalog.getPolicyForTrustScore(targetTrustSync, false);
                            resolvedPolicyId = authoritative.getPolicyId();
                            resolvedTargetState = authoritative.getTargetState();
                            resolvedActionProfile = authoritative.getActionProfile();
                            resolvedMeterProfile = authoritative.getMeterProfile();
                            resolvedCustomRate = resolvePresetRateKbps(authoritative);
                            targetActivePolicyId = null;
                        } else if (!isAutonomous && locksOverride && mec.getTrustScore() != null && mec.getTrustScore() > 0.0) {
                            // Explicit manual ISOLATE (40.0) and BLOCK (20.0) trust-sync contract:
                            // synchronize authoritative trust to the selected band while preserving the
                            // persistent manual override policy ID and manualOverrideActive=true lock.
                            targetTrustSync = Math.max(0.0f, Math.min(100.0f, mec.getTrustScore().floatValue()));
                        }
                        String decisionReason = (isVerifyTrustSync && hadOverride
                                ? "Manual release (verify trust sync): "
                                : "Manual enforcement: ") + mec.getReason();
                        decision = new PolicyDecision(
                                mec.getHostMac(),
                                "None",
                                resolvedPolicyId,
                                resolvedTargetState,
                                resolvedActionProfile,
                                resolvedMeterProfile,
                                decisionReason,
                                overrideStoreLock,
                                System.currentTimeMillis(),
                                resolvedCustomRate,
                                targetTrustSync
                        );
                    }

                    boolean bypassDedupForOverrideRelease = hadOverride && (isExplicitRelease || isVerifyTrustSync);
                    boolean bypassDedupForTrustSync = !isAutonomous
                            && decision.getTargetTrustScore() != null
                            && (existingHost == null
                                    || Math.abs(existingHost.getTrustScore() - decision.getTargetTrustScore()) > 0.01f);
                    boolean supersedingPendingIntent = existingDurableIntent != null
                            && (locksOverride || isExplicitRelease || isVerifyTrustSync);
                    if (!bypassDedupForOverrideRelease && !bypassDedupForTrustSync && !supersedingPendingIntent
                            && isDuplicateCommand(mec.getHostMac(), decision.getPolicyId())) {
                        result = CommandDispatchResult.duplicate(mec.getCommandId(), "DUPLICATE-" + mec.getHostMac(), idempKey,
                                "Duplicate active enforcement for MAC " + mec.getHostMac() + " -> " + decision.getPolicyId());
                    } else {
                        HostSecurityRecord host = existingHost;
                        if (host == null) {
                            host = new HostSecurityRecord(mec.getHostMac(), "0.0.0.0", System.currentTimeMillis());
                            if (securityStore != null) {
                                securityStore.putHost(org.sdnsentinel.security.model.HostKey.of(mec.getHostMac()), host);
                            }
                        }

                        // A1.1.4 OB-2 Part B: Persist durable ENFORCE or RELEASE intent BEFORE txGen advance or dispatch!
                        String persistedIntentCmdId = null;
                        long persistedIntentGen = 0L;
                        String previousIntentJson = null;
                        String persistedIntentType = (isExplicitRelease || isVerifyTrustSync) ? "RELEASE" : "ENFORCE";
                        boolean needsDurableIntent = !isAutonomous && macKey != null && intentStoreReady
                                && (locksOverride || isExplicitRelease || isVerifyTrustSync);
                        if (needsDurableIntent) {
                            persistedIntentGen = securityStore.nextPendingManualIntentGeneration();
                            persistedIntentCmdId = mec.getCommandId();
                            String intentJson = serializePendingIntent(
                                    persistedIntentType, macKey, mec, idempKey, persistedIntentGen, decision, host);
                            SecurityStoreService.PendingIntentWriteResult writeRes =
                                    securityStore.putOrReplacePendingManualIntent(
                                            macKey,
                                            intentJson,
                                            existingDurableIntent != null ? existingDurableIntent.intentGeneration : null,
                                            existingDurableIntent != null ? existingDurableIntent.commandId : null,
                                            maxPendingManualIntents);
                            if (!writeRes.isSuccess()) {
                                String errPrefix = writeRes.getStatus() == SecurityStoreService.PendingIntentWriteStatus.CAPACITY_EXHAUSTED
                                        ? "ERR_PENDING_INTENT_CAPACITY: "
                                        : (writeRes.getStatus() == SecurityStoreService.PendingIntentWriteStatus.CONFLICT
                                                ? "ERR_PENDING_INTENT_CONFLICT: "
                                                : "ERR_PENDING_INTENT_STORE_UNAVAILABLE: ");
                                String failReason = errPrefix + writeRes.getMessage();
                                result = CommandDispatchResult.rejected(mec.getCommandId(), idempKey, failReason);
                                if (auditService != null) {
                                    auditService.recordAudit(CommandAuditRecord.of(
                                            mec.getCommandId(), idempKey, "NONE", AuditType.MANUAL_REQUEST,
                                            mec.getOperator(), mec.getTicket(), failReason,
                                            CommandStatus.REJECTED, result.getMessage()
                                    ));
                                }
                                return result;
                            }
                            previousIntentJson = writeRes.getExistingValue();
                            // Update in-memory ref under lifecycleLock -> macLock strictly after durable persistence
                            lifecycleLock.readLock().lock();
                            try {
                                if (!deactivated && state == this.currentState) {
                                    Lock ml = state.macLock(macKey);
                                    ml.lock();
                                    try {
                                        if (!deactivated && state == this.currentState) {
                                            state.pendingIntentRefByMac.put(macKey, new PendingIntentRef(
                                                    persistedIntentCmdId, persistedIntentGen, persistedIntentType,
                                                    decision.getPolicyId(),
                                                    host.getPolicyVersion(), host.getVersion(), host.getAssignedPolicyId()));
                                            if ("RELEASE".equalsIgnoreCase(persistedIntentType)) {
                                                state.manualOverrideActive.remove(macKey);
                                                state.enforcementVerificationPending.put(macKey, Boolean.TRUE);
                                            }
                                        }
                                    } finally {
                                        ml.unlock();
                                    }
                                }
                            } finally {
                                lifecycleLock.readLock().unlock();
                            }
                        }

                        PendingBusMutation snap = macKey != null
                                ? new PendingBusMutation(macKey, prevOverride, prevActivePolicy, updateOverride,
                                        targetOverrideValue, targetActivePolicyId,
                                        persistedIntentCmdId, persistedIntentGen, persistedIntentType,
                                        host.getPolicyVersion(), host.getVersion(), host.getAssignedPolicyId())
                                : null;
                        String execId = submitCommandWithContext(host, decision, mec.getCommandId(), ctx, snap);
                        if ("DEACTIVATED".equals(execId) || (execId != null && execId.startsWith("REJECTED_DISPATCH:"))) {
                            String baseFailReason = "DEACTIVATED".equals(execId)
                                    ? "CommandBus is deactivated"
                                    : "EnforcementService submission rejected or deactivated";
                            // A1.1.4.1 R-02: Conditional durable rollback & same-epoch restoration strictly outside locks
                            if (needsDurableIntent && persistedIntentCmdId != null) {
                                result = handleRejectedDurableDispatch(
                                        state, macKey, host, mec, idempKey, execId, isAutonomous,
                                        persistedIntentCmdId, persistedIntentGen, previousIntentJson, baseFailReason);
                            } else {
                                result = CommandDispatchResult.rejected(mec.getCommandId(), idempKey, baseFailReason);
                                if (auditService != null) {
                                    AuditType resolvedAuditType = isAutonomous ? AuditType.AUTONOMOUS_ENFORCEMENT : AuditType.MANUAL_REQUEST;
                                    auditService.recordAudit(CommandAuditRecord.of(
                                            mec.getCommandId(), idempKey, execId, resolvedAuditType,
                                            mec.getOperator(), mec.getTicket(), baseFailReason,
                                            CommandStatus.REJECTED, result.getMessage()
                                    ));
                                }
                            }
                        } else if ("DUPLICATE".equals(execId)) {
                            result = CommandDispatchResult.duplicate(mec.getCommandId(), "DUPLICATE-" + mec.getHostMac(), idempKey,
                                    "Duplicate active enforcement for MAC " + mec.getHostMac());
                        } else {
                            result = CommandDispatchResult.dispatched(mec.getCommandId(), execId, idempKey, "Manual enforcement dispatched to coordinator");
                            if (auditService != null) {
                                AuditType resolvedAuditType = AuditType.MANUAL_REQUEST;
                                if (mec.getManualOverride() != null && !mec.getManualOverride()) {
                                    if (isAutonomous) {
                                        resolvedAuditType = AuditType.AUTONOMOUS_ENFORCEMENT;
                                    } else if (hadOverride) {
                                        resolvedAuditType = AuditType.MANUAL_OVERRIDE_RELEASED;
                                    }
                                }
                                auditService.recordAudit(CommandAuditRecord.of(
                                        mec.getCommandId(), idempKey, execId, resolvedAuditType,
                                        mec.getOperator(), mec.getTicket(), mec.getReason(),
                                        CommandStatus.DISPATCHED, result.getMessage()
                                ));
                            }
                        }
                    }
                }
            }
        } else if (command instanceof CancelTransactionCommand) {
            CancelTransactionCommand ctc = (CancelTransactionCommand) command;
            String targetTx = ctc.getTargetExecutionId();

            EnforcementContext cancelledCtx = state.activeContexts.get(targetTx);
            if (cancelledCtx != null) {
                boolean hadPendingSnap = state.pendingMutations.containsKey(targetTx);
                onTransactionOutcomeForState(state, cancelledCtx, false, FailureCategory.CANCELLED, "CANCELLED_TRANSACTION");
                if (!hadPendingSnap && cancelledCtx.getHost() != null) {
                    String cancelledMac = cancelledCtx.getHost().getMac();
                    if (cancelledMac != null) {
                        String cmUp = cancelledMac.trim().toUpperCase();
                        state.inFlightPoliciesByMac.remove(cmUp);
                        state.manualOverrideActive.remove(cmUp);
                        log.info("[Patch-1 Arbitration] Manual override CLEARED for mac={} after cancel of tx={}",
                                cancelledMac, targetTx);
                    }
                }
            }

            boolean cancelled = false;
            if (coordinator != null) {
                cancelled = coordinator.cancelTransaction(targetTx, ctc.getReason());
            }
            if (!cancelled && enforcementService != null) {
                cancelled = enforcementService.cancelEnforcement(targetTx, ctc.getReason());
            }
            if (!cancelled && state.activeContexts.containsKey(targetTx)) {
                state.activeContexts.remove(targetTx);
                cancelled = true;
            }
            CommandStatus status = cancelled ? CommandStatus.COMPLETED : CommandStatus.DISPATCHED;
            result = new CommandDispatchResult(true, ctc.getCommandId(), idempKey, targetTx, status,
                    cancelled ? "Transaction cancelled successfully" : "Cancellation request dispatched", CommandTimestamps.initial());
            if (auditService != null) {
                auditService.recordAudit(CommandAuditRecord.of(
                        ctc.getCommandId(), idempKey, targetTx, AuditType.TRANSACTION_CANCELLED,
                        ctc.getOperator(), "CANCELLATION", ctc.getReason(), status, result.getMessage()
                ));
            }
        } else if (command instanceof RunDemoScenarioCommand) {
            RunDemoScenarioCommand rdc = (RunDemoScenarioCommand) command;
            String demoExec = "DEMO-" + rdc.getScenarioName() + "-" + System.currentTimeMillis();
            result = CommandDispatchResult.dispatched(rdc.getCommandId(), demoExec, idempKey,
                    "Demo scenario " + rdc.getScenarioName() + " dispatched");
            if (auditService != null) {
                auditService.recordAudit(CommandAuditRecord.of(
                        rdc.getCommandId(), idempKey, demoExec, AuditType.DEMO_STARTED,
                        rdc.getOperator(), "DEMO", "Run demo scenario: " + rdc.getScenarioName(),
                        CommandStatus.DISPATCHED, result.getMessage()
                ));
            }
        } else {
            result = CommandDispatchResult.rejected(command.getCommandId(), idempKey,
                    "Unsupported command type: " + command.getClass().getSimpleName());
        }

        if (idempKey != null && result != null && result.isAccepted()) {
            state.idempotencyCache.put(idempKey.trim(), result);
        }
        return result;
    }

    @Override
    public CommandDispatchResult dispatchWithContext(EnforcementCommand command, CommandContext context) {
        if (command == null) {
            return CommandDispatchResult.rejected("UNKNOWN", "UNKNOWN", "Command cannot be null");
        }
        if (context != null) {
            String expectedChecksum = CommandValidator.computeChecksum(command);
            CommandValidationResult check = CommandValidator.validateContext(context, expectedChecksum);
            if (!check.isValid()) {
                BusEpochState state = this.currentState;
                if (state != null) {
                    state.recordRejectionCategory(command.getCommandId(), FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY);
                    if (command.getIdempotencyKey() != null) {
                        state.recordRejectionCategory(command.getIdempotencyKey().trim(), FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY);
                    }
                }
                log.warn("[Stage 5+ Command Bus] Cryptographic checksum validation failed for command {}: {}",
                        command.getCommandId(), check.getReason());
                CommandDispatchResult rej = CommandDispatchResult.rejected(
                        command.getCommandId(), command.getIdempotencyKey(), check.getErrorCode() + ": " + check.getReason());
                if (auditService != null) {
                    auditService.recordAudit(CommandAuditRecord.of(
                            command.getCommandId(), command.getIdempotencyKey(), rej.getExecutionId(),
                            AuditType.VALIDATION_FAILED, context.getOperator(), command.getTicket(),
                            "PERMANENT_CHECKSUM_OR_REPLAY: " + check.getErrorCode(),
                            CommandStatus.REJECTED, check.getReason()
                    ));
                }
                return rej;
            }
        }
        return internalDispatch(command, context);
    }

    @Override
    public boolean isDuplicate(String idempotencyKey) {
        if (idempotencyKey == null) return false;
        BusEpochState state = this.currentState;
        return state != null && state.idempotencyCache.containsKey(idempotencyKey.trim());
    }
}
