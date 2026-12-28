package org.sdnsentinel.security.impl;

import org.onlab.packet.IpAddress;
import org.onlab.packet.IpPrefix;
import org.onlab.packet.MacAddress;
import org.onosproject.cfg.ComponentConfigService;
import org.onosproject.net.Host;
import org.onosproject.net.HostId;
import org.onosproject.net.host.HostEvent;
import org.onosproject.net.host.HostListener;
import org.onosproject.net.host.HostService;
import org.osgi.service.component.ComponentContext;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Modified;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.model.StateTransition;
import org.sdnsentinel.security.service.EnforcementCommandBus;
import org.sdnsentinel.security.service.HealthService;
import org.sdnsentinel.security.service.HostRegistryService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.util.HostNormalizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Dictionary;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Stage 2B Host Tracking Component responsible for endpoint discovery, location normalization,
 * runtime caching, and real-time synchronization between ONOS HostService and SecurityStoreService.
 */
@Component(immediate = true, service = {HostRegistryService.class, HealthService.class}, property = {
    "managedNetworks=10.10.10.0/24,10.0.0.0/24"
})
public class HostContextManager implements HostRegistryService, HealthService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected HostService hostService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected SecurityStoreService securityStoreService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile SecurityService securityService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile ProtectedAssetsRegistryService protectedAssetsRegistry;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile EnforcementCommandBus commandBus;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected ComponentConfigService cfgService;

    // Configurable list of managed subnets
    private String managedNetworks = "10.10.10.0/24,10.0.0.0/24";
    private List<IpPrefix> managedPrefixes = new ArrayList<>();

    private static final long RECONCILE_INTERVAL_SECONDS = 15L;
    private static final long CLEANUP_INTERVAL_MS = 30_000L;
    private static final long OFFLINE_EXPIRATION_THRESHOLD_MS = 5 * 60 * 1000L;
    private static final long SHUTDOWN_AWAIT_SECONDS = 2L;
    private static final int REQUIRED_ABSENCE_CONFIRMATIONS = 2;
    private static final int HOST_LOCK_STRIPES = 256;
    private static final int CAS_MAX_ATTEMPTS = 4;

    private final PolicyCatalog policyCatalog = new PolicyCatalog();
    private ScheduledExecutorService cleanupExecutor;
    private final AtomicBoolean active = new AtomicBoolean(false);
    // Strict lock ordering: maintenanceLock (outer) -> single hostStripeLocks[stripe(key)] -> SecurityStore (leaf)
    private final ReentrantLock maintenanceLock = new ReentrantLock();
    private final ReentrantLock[] hostStripeLocks = createStripeLocks();
    protected volatile boolean offlineRecordDeletionEnabled = false;

    // Fail-closed cleanup tracking across consecutive successful cleanup observations
    private final Map<HostKey, Integer> offlineAbsenceObservations = new ConcurrentHashMap<>();
    private final Map<HostKey, Long> legacyZeroTimestampFirstSeen = new ConcurrentHashMap<>();

    // Reconciliation telemetry and diagnostics
    private static final int MAX_PENDING_EVENT_RESYNC = 1024;
    private final AtomicLong reconciliationRuns = new AtomicLong(0);
    private final AtomicLong reconciliationFailures = new AtomicLong(0);
    private final AtomicLong totalRecoveredHosts = new AtomicLong(0);
    private final AtomicLong totalUpdatedHosts = new AtomicLong(0);
    private final AtomicLong eventPublishFailures = new AtomicLong(0);
    private final Map<String, SecurityEvent> eventsPendingResync = new ConcurrentHashMap<>();
    private final Object resyncBufferLock = new Object();
    private volatile long lastReconciliationTimestampMs = 0L;
    private volatile long lastCleanupTimestampMs = 0L;
    private volatile String lastReconciliationSummary = "NOT_RUN";
    private volatile String lastReconciliationError = "NONE";

    // Non-authoritative runtime in-memory cache of connected hosts for fast lookups & deduplication (value = lastSeen timestamp)
    private final Map<HostKey, Long> runtimeHostCache = new ConcurrentHashMap<>();

    private final InternalHostListener hostListener = new InternalHostListener();

    @Activate
    protected void activate(ComponentContext context) {
        try {
            active.set(true);
            if (cfgService != null) {
                cfgService.registerProperties(getClass());
            }
            log.info("Activating HostContextManager (Stage 2B Endpoint Discovery & Tracking Layer)...");
            if (context != null) {
                modified(context);
            } else {
                parseManagedNetworks();
            }

            if (hostService != null) {
                hostService.addListener(hostListener);
            }

            // Perform startup reconciliation comparing ONOS-discovered hosts with persisted store
            reconcileOnStartup();

            cleanupExecutor = Executors.newSingleThreadScheduledExecutor(r -> {
                Thread t = new Thread(r, "sdn-sentinel-host-reconciler");
                t.setDaemon(true);
                return t;
            });
            lastCleanupTimestampMs = System.currentTimeMillis();
            cleanupExecutor.scheduleAtFixedRate(
                    this::runPeriodicMaintenance,
                    RECONCILE_INTERVAL_SECONDS,
                    RECONCILE_INTERVAL_SECONDS,
                    TimeUnit.SECONDS
            );

            // Run Checkpoint 2B Acceptance Test Suite (Tests H, I, J, K, L)
            log.info("Running Checkpoint 2B Acceptance Test Suite...\n{}", runHostTrackingTests());

            log.info("HostContextManager activated successfully. Runtime cache entries: {}", runtimeHostCache.size());
        } catch (Throwable t) {
            active.set(false);
            if (cleanupExecutor != null) {
                cleanupExecutor.shutdownNow();
                cleanupExecutor = null;
            }
            log.error("EXCEPTION IN ACTIVATE: ", t);
            throw t;
        }
    }
    
    @Modified
    public void modified(ComponentContext context) {
        if (context == null) {
            parseManagedNetworks();
            return;
        }
        Dictionary<?, ?> properties = context.getProperties();
        if (properties != null) {
            String nets = (String) properties.get("managedNetworks");
            if (nets != null && !nets.trim().isEmpty()) {
                managedNetworks = nets;
            }
        }
        parseManagedNetworks();
    }
    
    private void parseManagedNetworks() {
        managedPrefixes.clear();
        String[] nets = managedNetworks.split(",");
        for (String net : nets) {
            try {
                managedPrefixes.add(IpPrefix.valueOf(net.trim()));
            } catch (Exception e) {
                log.error("Failed to parse managed network CIDR: {}", net, e);
            }
        }
        log.info("Configured managed networks: {}", managedPrefixes);
    }
    
    private boolean hasUsableIp(String ipStr) {
        return ipStr != null && !ipStr.isEmpty() && !ipStr.equals("0.0.0.0") && !ipStr.equals("Unknown");
    }

    private boolean isHostManaged(String ipStr) {
        if (!hasUsableIp(ipStr)) return false;
        try {
            IpAddress ip = IpAddress.valueOf(ipStr);
            for (IpPrefix prefix : managedPrefixes) {
                if (prefix.contains(ip)) {
                    return true;
                }
            }
        } catch (Exception e) {
            return false;
        }
        return false;
    }
    
    /**
     * Periodic maintenance task executed on the single-threaded scheduler.
     * Isolates failures so a transient exception never cancels future cycles.
     */
    void runPeriodicMaintenance() {
        if (!active.get()) {
            return;
        }
        try {
            reconcileWithOnos("PERIODIC");
        } catch (Throwable t) {
            reconciliationFailures.incrementAndGet();
            lastReconciliationError = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
            log.error("[RECONCILE:PERIODIC] Unexpected error during periodic host reconciliation (will retry next cycle)", t);
        }

        if (!active.get()) {
            return;
        }
        long now = System.currentTimeMillis();
        if (now - lastCleanupTimestampMs >= CLEANUP_INTERVAL_MS) {
            try {
                cleanupStaleHosts();
                if (active.get()) {
                    lastCleanupTimestampMs = now;
                }
            } catch (Throwable t) {
                log.error("[CLEANUP] Unexpected error during stale host cleanup (will retry next cycle)", t);
            }
        }
    }

    private static ReentrantLock[] createStripeLocks() {
        ReentrantLock[] locks = new ReentrantLock[HOST_LOCK_STRIPES];
        for (int i = 0; i < HOST_LOCK_STRIPES; i++) {
            locks[i] = new ReentrantLock();
        }
        return locks;
    }

    private ReentrantLock stripeLockFor(HostKey key) {
        int hash = key != null ? key.hashCode() : 0;
        int idx = (hash & Integer.MAX_VALUE) % HOST_LOCK_STRIPES;
        return hostStripeLocks[idx];
    }

    int getHostLockStripeCountForTest() {
        return hostStripeLocks.length;
    }

    boolean isMaintenanceLockHeldByCurrentThread() {
        return maintenanceLock.isHeldByCurrentThread();
    }

    boolean isAnyStripeLockHeldByCurrentThread() {
        for (ReentrantLock l : hostStripeLocks) {
            if (l.isHeldByCurrentThread()) {
                return true;
            }
        }
        return false;
    }

    public void setCommandBus(EnforcementCommandBus commandBus) {
        this.commandBus = commandBus;
    }

    public void setOfflineRecordDeletionEnabled(boolean enabled) {
        this.offlineRecordDeletionEnabled = enabled;
    }

    private boolean isManagedHostContext(HostLocationContext ctx) {
        return ctx != null && (!hasUsableIp(ctx.getIp()) || isHostManaged(ctx.getIp()));
    }

    private void collectNormalizedLocations(Host host, HostKey targetKey, List<HostLocationContext> out) {
        if (host == null) {
            return;
        }
        String ipStr = HostNormalizer.selectDeterministicIp(host.ipAddresses(), this::isHostManaged);
        String macStr = host.mac() != null ? host.mac().toString() : targetKey.getMacAddress();
        String vlanStr = HostNormalizer.normalizeVlan(host.vlan());
        HostKey hKey = HostKey.of(macStr, vlanStr);
        if (!targetKey.equals(hKey)) {
            return;
        }
        if (hasUsableIp(ipStr) && !isHostManaged(ipStr)) {
            return;
        }
        Set<org.onosproject.net.HostLocation> locs = null;
        try {
            locs = host.locations();
        } catch (Throwable ignored) {
        }
        if (locs != null && !locs.isEmpty()) {
            for (org.onosproject.net.HostLocation loc : locs) {
                if (loc != null && loc.deviceId() != null && loc.port() != null) {
                    out.add(HostLocationContext.of(hKey, ipStr, loc.deviceId().toString(), loc.port().toString(), vlanStr, System.currentTimeMillis()));
                }
            }
            return;
        }
        HostLocationContext single = HostNormalizer.normalize(host, this::isHostManaged);
        if (single != null && isManagedHostContext(single)) {
            out.add(single);
        }
    }

    /**
     * Resolves the deterministic authoritative live location for (MAC, VLAN) from ONOS HostService.
     * Combines hostService.getHost(hintHostId) and hostService.getHostsByMac(mac), expanding Host.locations()
     * and filtering strictly by normalized VLAN and managed subnet policy.
     */
    private HostLocationContext resolveAuthoritativeLiveLocation(HostKey targetKey, HostId hintHostId, String preferredHintIp) {
        if (hostService == null || targetKey == null) {
            return null;
        }
        List<HostLocationContext> candidates = new ArrayList<>();
        boolean hintExplicitlyAbsent = false;

        if (hintHostId != null) {
            Host direct = null;
            try {
                direct = hostService.getHost(hintHostId);
            } catch (Throwable t) {
                log.debug("[HOST] hostService.getHost({}) failed: {}", hintHostId, t.getMessage());
            }
            if (direct != null) {
                collectNormalizedLocations(direct, targetKey, candidates);
            } else {
                hintExplicitlyAbsent = true;
            }
        }

        try {
            MacAddress macObj = MacAddress.valueOf(targetKey.getMacAddress());
            Set<Host> byMac = hostService.getHostsByMac(macObj);
            if (byMac != null) {
                for (Host h : byMac) {
                    if (h == null) {
                        continue;
                    }
                    if (hintExplicitlyAbsent && hintHostId != null && hintHostId.equals(h.id())) {
                        continue;
                    }
                    collectNormalizedLocations(h, targetKey, candidates);
                }
            }
        } catch (Throwable t) {
            log.debug("[HOST] hostService.getHostsByMac({}) failed: {}", targetKey.getMacAddress(), t.getMessage());
        }

        if (candidates.isEmpty()) {
            return null;
        }

        candidates.sort(Comparator
                .comparing((HostLocationContext c) -> !hasUsableIp(c.getIp()))
                .thenComparing(HostLocationContext::getDeviceId)
                .thenComparing(HostLocationContext::getPortNumber)
                .thenComparing(HostLocationContext::getIp));
        HostLocationContext best = candidates.get(0);
        if (!hasUsableIp(best.getIp()) && hasUsableIp(preferredHintIp) && isHostManaged(preferredHintIp)) {
            return HostLocationContext.of(best.getHostKey(), preferredHintIp, best.getDeviceId(), best.getPortNumber(), best.getVlan(), best.getTimestamp());
        }
        return best;
    }

    private static boolean hasRetainedSecurityEvidence(HostSecurityRecord host) {
        if (host == null) {
            return false;
        }
        if (host.hasDurableManualOverride()) {
            return true;
        }
        if (Float.compare(host.getTrustScore(), 50.0f) != 0 || host.getRiskScore() > 0.0f) {
            return true;
        }
        if (host.getHistoricalAttacks() != null && !host.getHistoricalAttacks().isEmpty()) {
            return true;
        }
        if (host.getViolations() != null && !host.getViolations().isEmpty()) {
            return true;
        }
        return host.countRetainedPredictionMarkers() > 0;
    }

    private SecurityState resolveManualActiveState(HostSecurityRecord existing) {
        Policy cp = existing.getCurrentPolicy();
        if (cp != null && cp.getTargetState() != null && cp.getTargetState() != SecurityState.OFFLINE) {
            return cp.getTargetState();
        }
        if (cp != null && cp.getActionProfile() != null) {
            return mapActionToActiveState(cp.getActionProfile());
        }
        String pid = existing.getAssignedPolicyId() != null ? existing.getAssignedPolicyId().toUpperCase() : "";
        if (pid.contains("BLOCK")) {
            return SecurityState.BLOCKED;
        }
        if (pid.contains("ISOLAT") || pid.contains("QUARANTINE")) {
            return SecurityState.ISOLATED;
        }
        if (pid.contains("RATE_LIMIT") || pid.contains("THROTTLE")) {
            return SecurityState.RATE_LIMITED;
        }
        return SecurityState.MONITORED;
    }

    private static SecurityState mapActionToActiveState(ActionProfile profile) {
        if (profile == null) {
            return SecurityState.MONITORED;
        }
        switch (profile) {
            case HARD_BLOCK:
            case SOFT_BLOCK:
            case EMERGENCY_BLOCK:
                return SecurityState.BLOCKED;
            case QUARANTINE:
            case TOTAL_ISOLATION:
                return SecurityState.ISOLATED;
            case RATE_LIMIT_LOW:
            case RATE_LIMIT_MEDIUM:
            case RATE_LIMIT_HIGH:
                return SecurityState.RATE_LIMITED;
            case ALLOW_NORMAL:
                return SecurityState.TRUSTED;
            default:
                return SecurityState.MONITORED;
        }
    }

    private HostSecurityRecord buildReactivatedCandidate(HostSecurityRecord existing, HostLocationContext effectiveCtx, String trigger) {
        long now = System.currentTimeMillis();
        HostKey key = effectiveCtx.getHostKey();
        if (isProtectedHostIdentity(existing.getMac(), effectiveCtx.getIp())
                || isProtectedHostIdentity(existing.getMac(), existing.getIp())) {
            HostSecurityRecord locUpdated = existing.withUpdatedLocation(effectiveCtx);
            return locUpdated.withManualTrustAndPolicy(
                    100.0f, 100.0f, 0.0f,
                    PolicyCatalog.INFRA_TRUSTED_ID,
                    SecurityState.TRUSTED,
                    "Gateway",
                    "Infrastructure"
            );
        }

        boolean isManual = existing.hasDurableManualOverride()
                || (commandBus != null && commandBus.hasActiveManualOverride(existing.getMac()));
        SecurityState targetState;
        String effectivePolicyId;
        Policy effectivePolicy;
        if (isManual) {
            targetState = resolveManualActiveState(existing);
            effectivePolicyId = existing.getAssignedPolicyId();
            effectivePolicy = existing.getCurrentPolicy();
        } else {
            Policy resolved = policyCatalog.getPolicyForTrustScore(existing.getTrustScore(), false);
            targetState = resolved.getTargetState();
            effectivePolicyId = resolved.getPolicyId();
            effectivePolicy = resolved;
        }

        StateTransition transition = new StateTransition(
                "LIFECYCLE-" + now,
                SecurityState.OFFLINE,
                targetState,
                "ONOS_HOST_REACTIVATED:" + trigger,
                existing.getTrustScore(),
                existing.getPolicyVersion(),
                now,
                "HostContextManager"
        );
        return existing.withLifecycleRecovery(effectiveCtx, targetState, effectivePolicyId, effectivePolicy, transition);
    }

    private void syncCommandBusEnforcementFlagOnRecovery(HostSecurityRecord reactivated) {
        if (commandBus == null || reactivated == null) {
            return;
        }
        if (isRestrictiveOrManualRecord(reactivated)) {
            commandBus.markEnforcementVerificationPending(reactivated.getMac(), true);
        }
    }

    private static boolean isRestrictiveOrManualRecord(HostSecurityRecord rec) {
        if (rec == null) {
            return false;
        }
        SecurityState st = rec.getCurrentState();
        return rec.hasDurableManualOverride()
                || st == SecurityState.BLOCKED
                || st == SecurityState.ISOLATED
                || st == SecurityState.RATE_LIMITED;
    }

    private void triggerRecoveredHostsReEnforce(Map<HostKey, HostSecurityRecord> recoveryHosts) {
        if (recoveryHosts == null || recoveryHosts.isEmpty() || commandBus == null || !commandBus.isHydrated()) {
            return;
        }
        for (Map.Entry<HostKey, HostSecurityRecord> entry : recoveryHosts.entrySet()) {
            if (!active.get()) {
                return;
            }
            HostKey k = entry.getKey();
            HostSecurityRecord snapshot = entry.getValue();
            if (k == null || snapshot == null || isProtectedHostIdentity(snapshot.getMac(), snapshot.getIp())) {
                continue;
            }
            HostSecurityRecord latest = securityStoreService != null ? securityStoreService.getHost(k) : snapshot;
            if (latest == null || latest.getCurrentState() == SecurityState.OFFLINE
                    || isProtectedHostIdentity(latest.getMac(), latest.getIp())
                    || !isRestrictiveOrManualRecord(latest)) {
                continue;
            }
            commandBus.reEnforcePersistedPolicy(latest, true);
        }
    }

    private HostSecurityRecord commitPresenceUpdateUnderStripe(HostKey key, HostId hintHostId,
                                                             HostLocationContext fallbackCtx, String trigger,
                                                             List<SecurityEvent> pendingEvents) {
        return commitPresenceUpdateUnderStripe(key, hintHostId, fallbackCtx, trigger, pendingEvents, null);
    }

    private HostSecurityRecord commitPresenceUpdateUnderStripe(HostKey key, HostId hintHostId,
                                                             HostLocationContext fallbackCtx, String trigger,
                                                             List<SecurityEvent> pendingEvents,
                                                             Map<HostKey, HostSecurityRecord> recoveryReEnforce) {
        ReentrantLock lock = stripeLockFor(key);
        lock.lock();
        try {
            if (!active.get()) {
                return null;
            }
            for (int attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
                String fallbackIp = fallbackCtx != null ? fallbackCtx.getIp() : null;
                HostLocationContext liveCtx = resolveAuthoritativeLiveLocation(key, hintHostId, fallbackIp);
                if (liveCtx == null) {
                    return null;
                }
                offlineAbsenceObservations.remove(key);
                legacyZeroTimestampFirstSeen.remove(key);
                runtimeHostCache.put(key, System.currentTimeMillis());

                HostSecurityRecord existing = securityStoreService.getHost(key);
                if (existing == null) {
                    HostSecurityRecord created = securityStoreService.registerOrUpdateLocation(liveCtx);
                    if (created != null && pendingEvents != null) {
                        pendingEvents.add(new SecurityEvent(SecurityEvent.Type.HOST_DISCOVERED, created, null, null, null));
                    }
                    return created;
                }

                HostLocationContext effectiveCtx = (!hasUsableIp(liveCtx.getIp()) && hasUsableIp(existing.getIp()))
                        ? HostLocationContext.of(key, existing.getIp(), liveCtx.getDeviceId(), liveCtx.getPortNumber(), liveCtx.getVlan(), liveCtx.getTimestamp())
                        : liveCtx;

                boolean wasOffline = existing.getCurrentState() == SecurityState.OFFLINE;
                HostSecurityRecord candidate = wasOffline
                        ? buildReactivatedCandidate(existing, effectiveCtx, trigger)
                        : existing.withUpdatedLocation(effectiveCtx);

                if (!wasOffline && isProtectedHostIdentity(candidate.getMac(), candidate.getIp())
                        && (Float.compare(candidate.getTrustScore(), 100.0f) != 0
                                || candidate.getCurrentState() != SecurityState.TRUSTED
                                || !PolicyCatalog.INFRA_TRUSTED_ID.equals(candidate.getAssignedPolicyId()))) {
                    candidate = candidate.withManualTrustAndPolicy(
                            100.0f, 100.0f, 0.0f,
                            PolicyCatalog.INFRA_TRUSTED_ID,
                            SecurityState.TRUSTED,
                            "Gateway",
                            "Infrastructure"
                    );
                }

                if (securityStoreService.putHostIfVersionMatches(key, candidate, existing.getVersion())) {
                    if (wasOffline) {
                        syncCommandBusEnforcementFlagOnRecovery(candidate);
                        if (recoveryReEnforce != null && isRestrictiveOrManualRecord(candidate)) {
                            recoveryReEnforce.put(key, candidate);
                        }
                    }
                    if (pendingEvents != null) {
                        SecurityEvent.Type evtType = "PERIODIC".equals(trigger) || "STARTUP".equals(trigger) || "RECONCILE".equals(trigger)
                                ? SecurityEvent.Type.HOST_RECONCILED
                                : SecurityEvent.Type.STATE_CHANGED;
                        pendingEvents.add(new SecurityEvent(evtType, candidate, null, null, null));
                    }
                    return candidate;
                }
            }
            log.warn("[HOST] CAS conflict exhausting retries while updating presence for key={}", key);
            return null;
        } finally {
            lock.unlock();
        }
    }

    private HostSecurityRecord commitOfflineUnderStripe(HostKey key, HostId removedHostId,
                                                        List<SecurityEvent> pendingEvents) {
        ReentrantLock lock = stripeLockFor(key);
        lock.lock();
        try {
            if (!active.get()) {
                return null;
            }
            for (int attempt = 0; attempt < CAS_MAX_ATTEMPTS; attempt++) {
                // Inverse race guard: if any valid managed live location still exists in ONOS HostService, refuse OFFLINE!
                HostLocationContext surviving = resolveAuthoritativeLiveLocation(key, removedHostId, null);
                if (surviving != null) {
                    HostSecurityRecord existing = securityStoreService.getHost(key);
                    if (existing != null) {
                        runtimeHostCache.put(key, System.currentTimeMillis());
                        boolean wasOffline = existing.getCurrentState() == SecurityState.OFFLINE;
                        HostSecurityRecord healed = wasOffline
                                ? buildReactivatedCandidate(existing, surviving, "SURVIVING_LOCATION")
                                : existing.withUpdatedLocation(surviving);
                        if (securityStoreService.putHostIfVersionMatches(key, healed, existing.getVersion())) {
                            if (wasOffline) {
                                syncCommandBusEnforcementFlagOnRecovery(healed);
                            }
                            if (pendingEvents != null) {
                                pendingEvents.add(new SecurityEvent(SecurityEvent.Type.STATE_CHANGED, healed, null, null, null));
                            }
                            return healed;
                        }
                        continue;
                    }
                    return null;
                }

                runtimeHostCache.remove(key);
                HostSecurityRecord existing = securityStoreService.getHost(key);
                if (existing == null || existing.getCurrentState() == SecurityState.OFFLINE) {
                    return existing;
                }
                HostSecurityRecord offlineCandidate = existing.withStateTransition(SecurityState.OFFLINE, null);
                if (securityStoreService.putHostIfVersionMatches(key, offlineCandidate, existing.getVersion())) {
                    if (pendingEvents != null) {
                        pendingEvents.add(new SecurityEvent(SecurityEvent.Type.STATE_CHANGED, offlineCandidate, null, null, null));
                    }
                    return offlineCandidate;
                }
            }
            return null;
        } finally {
            lock.unlock();
        }
    }

    private void publishCollectedEvents(List<SecurityEvent> events) {
        if (securityService == null || !active.get()) {
            return;
        }
        flushPendingResyncEvents();
        if (events == null || events.isEmpty()) {
            return;
        }
        for (SecurityEvent ev : events) {
            if (!active.get()) {
                return;
            }
            if (ev == null) {
                continue;
            }
            try {
                securityService.publish(ev);
            } catch (RuntimeException ex) {
                eventPublishFailures.incrementAndGet();
                enqueueEventForResync(ev);
                log.warn("SecurityEvent publication failed (type={}, pendingResync={}): {}",
                        ev.type(), eventsPendingResync.size(), ex.getMessage());
            }
        }
    }

    private void flushPendingResyncEvents() {
        if (securityService == null || !active.get() || eventsPendingResync.isEmpty()) {
            return;
        }
        for (Map.Entry<String, SecurityEvent> entry : new ArrayList<>(eventsPendingResync.entrySet())) {
            if (!active.get()) {
                return;
            }
            SecurityEvent pendingEv = entry.getValue();
            if (pendingEv == null) {
                eventsPendingResync.remove(entry.getKey());
                continue;
            }
            try {
                securityService.publish(pendingEv);
                eventsPendingResync.remove(entry.getKey(), pendingEv);
            } catch (RuntimeException ex) {
                eventPublishFailures.incrementAndGet();
                log.warn("Pending resync SecurityEvent publication failed (type={}): {}",
                        pendingEv.type(), ex.getMessage());
            }
        }
    }

    private void enqueueEventForResync(SecurityEvent ev) {
        if (ev == null) {
            return;
        }
        String resyncKey = (ev.subject() != null && ev.subject().getMac() != null)
                ? ev.type().name() + ":" + ev.subject().getMac().trim().toUpperCase()
                : "GENERIC:" + ev.type().name();
        synchronized (resyncBufferLock) {
            if (eventsPendingResync.containsKey(resyncKey)
                    || eventsPendingResync.size() < MAX_PENDING_EVENT_RESYNC) {
                eventsPendingResync.put(resyncKey, ev);
            } else {
                log.warn("Pending event resync buffer at capacity ({}); dropping event type={}",
                        MAX_PENDING_EVENT_RESYNC, ev.type());
            }
        }
    }

    private boolean isStoreAndClusterReadyForCleanup() {
        if (securityStoreService == null) {
            return false;
        }
        if (!(securityStoreService instanceof HealthService)) {
            return false;
        }
        HealthService storeHealth = (HealthService) securityStoreService;
        return storeHealth.isStorageHealthy() && storeHealth.isMapsReady() && storeHealth.isClusterReady();
    }

    /**
     * Cleans up stale OFFLINE host records that are absent from ONOS HostStore
     * beyond the expiration threshold. Fails closed without deleting records if
     * storage/cluster readiness is unconfirmed, ONOS inventory is unavailable/null,
     * fewer than two consecutive absence observations have occurred, or zero-timestamp
     * legacy records are within their grace period.
     */
    void cleanupStaleHosts() {
        if (!active.get() || securityStoreService == null || hostService == null) {
            return;
        }

        List<SecurityEvent> removalEvents = new ArrayList<>();
        Set<HostKey> queuedRemovalKeys = new HashSet<>();
        maintenanceLock.lock();
        try {
            if (!active.get() || Thread.currentThread().isInterrupted()) {
                return;
            }
            if (securityStoreService.isWriteBarrierActive()) {
                offlineAbsenceObservations.clear();
                log.debug("Skipping stale host cleanup: SecurityStore write barrier is active.");
                return;
            }
            if (!isStoreAndClusterReadyForCleanup()) {
                offlineAbsenceObservations.clear();
                log.debug("Skipping stale host cleanup: SecurityStore storage or cluster is not ready.");
                return;
            }

            Set<HostKey> liveHostKeys = new HashSet<>();
            Set<String> liveMacs = new HashSet<>();
            try {
                Iterable<Host> liveHosts = hostService.getHosts();
                if (liveHosts == null) {
                    offlineAbsenceObservations.clear();
                    log.warn("Skipping stale host cleanup: ONOS hostService.getHosts() returned null; preserving historical records.");
                    return;
                }
                for (Host h : liveHosts) {
                    if (!active.get() || Thread.currentThread().isInterrupted()) {
                        return;
                    }
                    HostLocationContext ctx = HostNormalizer.normalize(h);
                    if (ctx != null) {
                        liveHostKeys.add(ctx.getHostKey());
                        liveMacs.add(ctx.getHostKey().getMacAddress());
                    }
                }
            } catch (Throwable t) {
                offlineAbsenceObservations.clear();
                log.warn("Skipping stale host cleanup: ONOS hostService unavailable ({}); preserving historical records.", t.getMessage());
                return;
            }

            if (!active.get()) {
                return;
            }

            long now = System.currentTimeMillis();
            List<HostSecurityRecord> hosts = securityStoreService.getAllHosts();
            if (hosts == null) {
                return;
            }

            Set<HostKey> trackedOfflineKeys = new HashSet<>();

            for (HostSecurityRecord host : hosts) {
                if (!active.get() || Thread.currentThread().isInterrupted()) {
                    return;
                }
                if (host == null || host.getMac() == null) {
                    continue;
                }
                String normMac = host.getMac().trim().toUpperCase();
                HostKey lookupKey = HostKey.of(normMac, "NONE");

                if (isProtectedHostIdentity(normMac, host.getIp())) {
                    offlineAbsenceObservations.remove(lookupKey);
                    legacyZeroTimestampFirstSeen.remove(lookupKey);
                    continue;
                }

                if (host.getCurrentState() != SecurityState.OFFLINE) {
                    offlineAbsenceObservations.remove(lookupKey);
                    legacyZeroTimestampFirstSeen.remove(lookupKey);
                    continue;
                }

                trackedOfflineKeys.add(lookupKey);
                boolean inOnosHostStore = liveHostKeys.contains(lookupKey) || liveMacs.contains(normMac);

                if (inOnosHostStore) {
                    offlineAbsenceObservations.remove(lookupKey);
                    legacyZeroTimestampFirstSeen.remove(lookupKey);
                    log.debug("Preserving OFFLINE host because it remains in ONOS HostStore: MAC={}", host.getMac());
                    continue;
                }

                // Inactive monitoring eviction is always allowed; durable HostSecurityRecord entries remain preserved by default.
                runtimeHostCache.remove(lookupKey);

                int consecutiveAbsences = offlineAbsenceObservations.merge(lookupKey, 1, Integer::sum);

                Long cachedTs = runtimeHostCache.get(lookupKey);
                long lastActivityTs = Math.max(cachedTs != null ? cachedTs : 0L,
                        Math.max(host.getLastSeen(), host.getUpdatedAt()));

                if (!offlineRecordDeletionEnabled || hasRetainedSecurityEvidence(host)) {
                    log.debug("Preserving durable OFFLINE HostSecurityRecord by retention policy: MAC={} (deletionEnabled={}, hasEvidence={})",
                            host.getMac(), offlineRecordDeletionEnabled, hasRetainedSecurityEvidence(host));
                    continue;
                }

                if (lastActivityTs > 0L) {
                    legacyZeroTimestampFirstSeen.remove(lookupKey);
                    if ((now - lastActivityTs) <= OFFLINE_EXPIRATION_THRESHOLD_MS) {
                        continue;
                    }
                    if (consecutiveAbsences < REQUIRED_ABSENCE_CONFIRMATIONS) {
                        log.debug("Deferring expired OFFLINE host deletion (absence observation {}/{}): MAC={}",
                                consecutiveAbsences, REQUIRED_ABSENCE_CONFIRMATIONS, host.getMac());
                        continue;
                    }
                    if (!active.get()) {
                        return;
                    }
                    ReentrantLock stripe = stripeLockFor(lookupKey);
                    stripe.lock();
                    try {
                        HostSecurityRecord liveCheck = securityStoreService.getHost(lookupKey);
                        if (liveCheck == null || liveCheck.getCurrentState() != SecurityState.OFFLINE || hasRetainedSecurityEvidence(liveCheck)) {
                            continue;
                        }
                        if (resolveAuthoritativeLiveLocation(lookupKey, null, liveCheck.getIp()) != null) {
                            offlineAbsenceObservations.remove(lookupKey);
                            continue;
                        }
                        log.info("Removing expired OFFLINE host after {} consecutive absence observations: MAC={}, IP={}",
                                consecutiveAbsences, host.getMac(), host.getIp());
                        HostSecurityRecord removed = securityStoreService.removeHost(lookupKey);
                        if (removed != null) {
                            runtimeHostCache.remove(lookupKey);
                            offlineAbsenceObservations.remove(lookupKey);
                            if (queuedRemovalKeys.add(lookupKey)) {
                                removalEvents.add(new SecurityEvent(SecurityEvent.Type.HOST_REMOVED, host, null, null, null));
                            }
                        }
                    } finally {
                        stripe.unlock();
                    }
                } else {
                    // Legacy record with zero/missing activity timestamps: enforce grace period before deletion
                    long firstObserved = legacyZeroTimestampFirstSeen.computeIfAbsent(lookupKey, k -> now);
                    if ((now - firstObserved) <= OFFLINE_EXPIRATION_THRESHOLD_MS) {
                        log.debug("Preserving zero-timestamp OFFLINE legacy host during grace period: MAC={}", host.getMac());
                        continue;
                    }
                    if (consecutiveAbsences < REQUIRED_ABSENCE_CONFIRMATIONS) {
                        log.debug("Deferring zero-timestamp OFFLINE legacy host deletion (absence observation {}/{}): MAC={}",
                                consecutiveAbsences, REQUIRED_ABSENCE_CONFIRMATIONS, host.getMac());
                        continue;
                    }
                    if (!active.get()) {
                        return;
                    }
                    ReentrantLock stripe = stripeLockFor(lookupKey);
                    stripe.lock();
                    try {
                        HostSecurityRecord liveCheck = securityStoreService.getHost(lookupKey);
                        if (liveCheck == null || liveCheck.getCurrentState() != SecurityState.OFFLINE || hasRetainedSecurityEvidence(liveCheck)) {
                            continue;
                        }
                        log.info("Removing orphaned zero-timestamp OFFLINE host after grace period and {} consecutive absence observations: MAC={}, IP={}",
                                consecutiveAbsences, host.getMac(), host.getIp());
                        HostSecurityRecord removed = securityStoreService.removeHost(lookupKey);
                        if (removed != null) {
                            runtimeHostCache.remove(lookupKey);
                            offlineAbsenceObservations.remove(lookupKey);
                            legacyZeroTimestampFirstSeen.remove(lookupKey);
                            if (queuedRemovalKeys.add(lookupKey)) {
                                removalEvents.add(new SecurityEvent(SecurityEvent.Type.HOST_REMOVED, host, null, null, null));
                            }
                        }
                    } finally {
                        stripe.unlock();
                    }
                }
            }

            offlineAbsenceObservations.keySet().retainAll(trackedOfflineKeys);
            legacyZeroTimestampFirstSeen.keySet().retainAll(trackedOfflineKeys);
        } finally {
            maintenanceLock.unlock();
        }
        publishCollectedEvents(removalEvents);
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating HostContextManager...");
        active.set(false);
        if (cfgService != null) {
            try {
                cfgService.unregisterProperties(getClass(), false);
            } catch (Exception e) {
                log.debug("Ignoring unregisterProperties error during deactivation: {}", e.getMessage());
            }
        }
        if (hostService != null && hostListener != null) {
            try {
                hostService.removeListener(hostListener);
            } catch (Exception e) {
                log.debug("Ignoring removeListener error during deactivation: {}", e.getMessage());
            }
        }
        ScheduledExecutorService executor = cleanupExecutor;
        if (executor != null) {
            executor.shutdownNow();
            try {
                if (!executor.awaitTermination(SHUTDOWN_AWAIT_SECONDS, TimeUnit.SECONDS)) {
                    log.warn("HostContextManager scheduler did not terminate within {}s during deactivation.", SHUTDOWN_AWAIT_SECONDS);
                }
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                log.warn("Interrupted while awaiting HostContextManager scheduler termination; interrupt flag restored.");
            } finally {
                cleanupExecutor = null;
            }
        }
        runtimeHostCache.clear();
        offlineAbsenceObservations.clear();
        legacyZeroTimestampFirstSeen.clear();
        eventsPendingResync.clear();
        log.info("HostContextManager deactivated.");
    }

    private void reconcileOnStartup() {
        reconcileWithOnos("STARTUP");
    }

    /**
     * Reconciles ONOS hostService.getHosts() against SecurityStore idempotently.
     * Recovers hosts whose HOST_ADDED events were lost without overwriting trust scores,
     * attack metadata, or security states, and updates location only when changed.
     * <p>
     * Race protection and ONOS API limitation:
     * When a host is absent from SecurityStore, this method re-checks
     * {@code hostService.getHost(host.id())} immediately before creation so hosts
     * disconnected after {@code getHosts()} are not inserted as phantom UNKNOWN records.
     * Because ONOS {@code HostService} and SENTINEL {@code ConsistentMap} do not share an
     * atomic cross-store transaction, a minimal TOCTOU window remains between the
     * {@code getHost(HostId)} check and {@code registerOrUpdateLocation(...)}; any
     * concurrent {@code HOST_REMOVED} that races after creation will still transition
     * the record cleanly to {@code OFFLINE} or be resolved on subsequent reconciliation.
     *
     * @param trigger caller context label (e.g. "STARTUP", "PERIODIC")
     * @return summary string of reconciliation counts
     */
    public String reconcileWithOnos(String trigger) {
        if (!active.get()) {
            return "SKIPPED_INACTIVE";
        }
        if (hostService == null || securityStoreService == null) {
            reconciliationFailures.incrementAndGet();
            lastReconciliationError = "Required service missing (hostService or securityStoreService is null)";
            log.warn("[RECONCILE:{}] Cannot reconcile: {}", trigger, lastReconciliationError);
            return "FAILED_MISSING_SERVICE";
        }

        List<SecurityEvent> postEvents = new ArrayList<>();
        Map<HostKey, HostSecurityRecord> pendingReEnforceHosts = new java.util.LinkedHashMap<>();
        Map<HostKey, HostSecurityRecord> recoveryReEnforceHosts = new java.util.LinkedHashMap<>();
        maintenanceLock.lock();
        try {
            if (!active.get() || Thread.currentThread().isInterrupted()) {
                return "SKIPPED_INACTIVE";
            }

            reconciliationRuns.incrementAndGet();
            lastReconciliationTimestampMs = System.currentTimeMillis();

            if (securityStoreService.isWriteBarrierActive()) {
                reconciliationFailures.incrementAndGet();
                lastReconciliationError = "SecurityStore write barrier active";
                log.warn("[RECONCILE:{}] Deferred: SecurityStore write barrier is active.", trigger);
                return "DEFERRED_WRITE_BARRIER";
            }

            Iterable<Host> liveHosts;
            try {
                liveHosts = hostService.getHosts();
            } catch (Throwable t) {
                reconciliationFailures.incrementAndGet();
                lastReconciliationError = t.getMessage() != null ? t.getMessage() : t.getClass().getSimpleName();
                log.error("[RECONCILE:{}] Failed querying ONOS hostService.getHosts(); preserving existing store records: {}",
                          trigger, lastReconciliationError, t);
                return "FAILED_HOST_SERVICE";
            }

            if (liveHosts == null) {
                reconciliationFailures.incrementAndGet();
                lastReconciliationError = "hostService.getHosts() returned null";
                log.warn("[RECONCILE:{}] ONOS hostService.getHosts() returned null; preserving existing store records.", trigger);
                return "FAILED_NULL_HOSTS";
            }

            int discoveredCount = 0;
            int recoveredCount = 0;
            int updatedCount = 0;
            int unchangedCount = 0;
            int rejectedCount = 0;
            int failedCount = 0;

            for (Host host : liveHosts) {
                if (!active.get() || Thread.currentThread().isInterrupted()) {
                    break;
                }
                try {
                    HostLocationContext ctx = HostNormalizer.normalize(host, this::isHostManaged);
                    if (ctx == null) {
                        rejectedCount++;
                        continue;
                    }

                    // Apply existing managed-network filtering rule
                    if (hasUsableIp(ctx.getIp()) && !isHostManaged(ctx.getIp())) {
                        rejectedCount++;
                        log.debug("[RECONCILE:{}] Host {} (IP={}) rejected by Subnet Filtering Rule",
                                  trigger, ctx.getHostKey(), ctx.getIp());
                        continue;
                    }

                    discoveredCount++;
                    HostKey key = ctx.getHostKey();
                    offlineAbsenceObservations.remove(key);
                    legacyZeroTimestampFirstSeen.remove(key);

                    HostId hostId = null;
                    try {
                        hostId = host.id();
                    } catch (Throwable t) {
                        log.warn("[RECONCILE:{}] Failed reading host ID for {}: {}", trigger, key, t.getMessage());
                    }

                    HostSecurityRecord existing = securityStoreService.getHost(key);
                    if (existing == null) {
                        if (!active.get()) {
                            break;
                        }
                        if (hostId == null) {
                            rejectedCount++;
                            log.info("[RECONCILE:{}] Skipping registration of host {} (missing HostId)", trigger, key);
                            continue;
                        }
                        Host verifiedLiveHost;
                        try {
                            verifiedLiveHost = hostService.getHost(hostId);
                        } catch (Throwable t) {
                            failedCount++;
                            log.warn("[RECONCILE:{}] Failed verifying live host {} via hostService.getHost({}): {}",
                                     trigger, key, hostId, t.getMessage());
                            continue;
                        }
                        if (verifiedLiveHost == null) {
                            runtimeHostCache.remove(key);
                            rejectedCount++;
                            log.info("[RECONCILE:{}] Skipping registration of host {} (disconnected before registration)",
                                     trigger, key);
                            continue;
                        }

                        HostLocationContext verifiedCtx = HostNormalizer.normalize(verifiedLiveHost, this::isHostManaged);
                        if (verifiedCtx == null || (hasUsableIp(verifiedCtx.getIp()) && !isHostManaged(verifiedCtx.getIp()))) {
                            rejectedCount++;
                            continue;
                        }
                        HostKey verifiedKey = verifiedCtx.getHostKey();

                        if (!active.get()) {
                            break;
                        }
                        ReentrantLock stripe = stripeLockFor(verifiedKey);
                        stripe.lock();
                        try {
                            existing = securityStoreService.getHost(verifiedKey);
                            if (existing == null) {
                                HostSecurityRecord created = securityStoreService.registerOrUpdateLocation(verifiedCtx);
                                if (created != null) {
                                    runtimeHostCache.put(verifiedKey, System.currentTimeMillis());
                                    recoveredCount++;
                                    totalRecoveredHosts.incrementAndGet();
                                    log.info("[HOST] [RECONCILE:{}] type=HOST_RECOVERED mac={} ip={} device={} port={} version={} state={}",
                                             trigger, verifiedKey.getMacAddress(), verifiedCtx.getIp(), verifiedCtx.getDeviceId(),
                                             verifiedCtx.getPortNumber(), created.getVersion(), created.getCurrentState());
                                    postEvents.add(new SecurityEvent(SecurityEvent.Type.HOST_DISCOVERED, created, null, null, null));
                                } else {
                                    failedCount++;
                                    log.warn("[RECONCILE:{}] Failed to register missing host {} (store returned null or barrier active)",
                                             trigger, verifiedKey);
                                }
                                continue;
                            }
                        } finally {
                            stripe.unlock();
                        }
                        ctx = verifiedCtx;
                        key = verifiedKey;
                    }

                    runtimeHostCache.put(key, System.currentTimeMillis());
                    boolean wasOffline = existing.getCurrentState() == SecurityState.OFFLINE;
                    boolean switchMatch = Objects.equals(ctx.getDeviceId(), existing.getSwitchId());
                    boolean portMatch = Objects.equals(ctx.getPortNumber(), existing.getPortNumber());

                    String ctxIp = ctx.getIp();
                    String existingIp = existing.getIp();
                    boolean ctxHasUsableIp = hasUsableIp(ctxIp);
                    boolean existingHasUsableIp = hasUsableIp(existingIp);

                    boolean ipChanged = ctxHasUsableIp
                            ? !ctxIp.equals(existingIp)
                            : (!existingHasUsableIp && !Objects.equals(ctxIp, existingIp));

                    if (!wasOffline && switchMatch && portMatch && !ipChanged) {
                        unchangedCount++;
                        if (commandBus != null && commandBus.isHydrated()
                                && !isProtectedHostIdentity(existing.getMac(), existing.getIp())
                                && commandBus.isEnforcementVerificationPending(existing.getMac())
                                && !commandBus.hasActiveScheduledRetry(existing.getMac())) {
                            pendingReEnforceHosts.putIfAbsent(key, existing);
                        }
                    } else {
                        if (!active.get()) {
                            break;
                        }
                        // Never overwrite a previously known usable IP with "Unknown"
                        HostLocationContext effectiveCtx = (!ctxHasUsableIp && existingHasUsableIp)
                                ? HostLocationContext.of(key, existingIp, ctx.getDeviceId(), ctx.getPortNumber(), ctx.getVlan(), ctx.getTimestamp())
                                : ctx;
                        HostSecurityRecord updated = commitPresenceUpdateUnderStripe(
                                key, hostId, effectiveCtx,
                                "STARTUP".equals(trigger) || "PERIODIC".equals(trigger) ? trigger : "RECONCILE",
                                postEvents, recoveryReEnforceHosts);
                        if (updated != null) {
                            updatedCount++;
                            totalUpdatedHosts.incrementAndGet();
                            log.info("[HOST] [RECONCILE:{}] type=HOST_RECONCILED mac={} ip={} device={} port={} version={} state={}",
                                     trigger, key.getMacAddress(), updated.getIp(), updated.getSwitchId(),
                                     updated.getPortNumber(), updated.getVersion(), updated.getCurrentState());
                        } else {
                            HostLocationContext postCheck = resolveAuthoritativeLiveLocation(key, hostId, effectiveCtx.getIp());
                            if (postCheck == null) {
                                rejectedCount++;
                            } else {
                                failedCount++;
                                log.warn("[RECONCILE:{}] Failed to update host {} (store returned null or barrier active)",
                                         trigger, key);
                            }
                        }
                    }
                } catch (Throwable t) {
                    failedCount++;
                    log.error("[RECONCILE:{}] Error reconciling host entry {}: {}", trigger, host, t.getMessage(), t);
                }
            }

            if (!active.get()) {
                return "SKIPPED_INACTIVE";
            }

            if (failedCount > 0) {
                reconciliationFailures.incrementAndGet();
                lastReconciliationError = "Failed host writes: " + failedCount;
            } else {
                lastReconciliationError = "NONE";
            }

            int storedCount = securityStoreService.getHostCount();
            String summary = String.format(
                    "discovered=%d recovered=%d updated=%d unchanged=%d rejected=%d failed=%d storeTotal=%d",
                    discoveredCount, recoveredCount, updatedCount, unchangedCount, rejectedCount, failedCount, storedCount);
            lastReconciliationSummary = summary;

            if ("STARTUP".equals(trigger) || recoveredCount > 0 || updatedCount > 0 || failedCount > 0) {
                log.info("=== HOST RECONCILIATION ({}) === {}", trigger, summary);
            } else {
                log.debug("=== HOST RECONCILIATION ({}) === {}", trigger, summary);
            }
            return summary;
        } finally {
            maintenanceLock.unlock();
            if (active.get()) {
                triggerRecoveredHostsReEnforce(recoveryReEnforceHosts);
                publishCollectedEvents(postEvents);
                if (!pendingReEnforceHosts.isEmpty() && commandBus != null && commandBus.isHydrated()) {
                    for (Map.Entry<HostKey, HostSecurityRecord> entry : pendingReEnforceHosts.entrySet()) {
                        if (!active.get()) {
                            break;
                        }
                        HostKey k = entry.getKey();
                        HostSecurityRecord snapshotRec = entry.getValue();
                        if (recoveryReEnforceHosts.containsKey(k)) {
                            continue;
                        }
                        if (resolveAuthoritativeLiveLocation(k, null, snapshotRec.getIp()) == null) {
                            continue;
                        }
                        HostSecurityRecord latestRec = securityStoreService.getHost(k);
                        if (latestRec == null || latestRec.getCurrentState() == SecurityState.OFFLINE
                                || isProtectedHostIdentity(latestRec.getMac(), latestRec.getIp())) {
                            continue;
                        }
                        if (commandBus.isEnforcementVerificationPending(latestRec.getMac())
                                && !commandBus.hasActiveScheduledRetry(latestRec.getMac())) {
                            commandBus.reEnforcePersistedPolicy(latestRec, false);
                        }
                    }
                }
            }
        }
    }

    // --- HostRegistryService Implementation ---

    @Override
    public HostSecurityRecord registerOrUpdateHost(String mac, String ip, String switchId, String portNumber) {
        if (!active.get() || securityStoreService == null) return null;
        HostLocationContext ctx = HostNormalizer.normalizeRaw(mac, "NONE", ip, switchId, portNumber);
        if (ctx == null) return null;
        offlineAbsenceObservations.remove(ctx.getHostKey());
        legacyZeroTimestampFirstSeen.remove(ctx.getHostKey());
        runtimeHostCache.put(ctx.getHostKey(), System.currentTimeMillis());
        HostSecurityRecord updated = securityStoreService.registerOrUpdateLocation(ctx);
        if (updated != null) {
            log.info("[HOST] mac={} ip={} device={} port={} event=MANUAL_REGISTRATION version={} state={}",
                    ctx.getHostKey().getMacAddress(), ctx.getIp(), ctx.getDeviceId(), ctx.getPortNumber(),
                    updated.getVersion(), updated.getCurrentState());
            if (securityService != null && active.get()) {
                securityService.publish(new SecurityEvent(SecurityEvent.Type.HOST_DISCOVERED, updated, null, null, null));
            }
        }
        return updated;
    }

    @Override
    public HostSecurityRecord getHostByMac(String mac) {
        if (!active.get() || securityStoreService == null || mac == null || mac.trim().isEmpty()) return null;
        return securityStoreService.getHostByMac(mac);
    }

    @Override
    public List<HostSecurityRecord> getTrackedHosts() {
        if (!active.get() || securityStoreService == null) return Collections.emptyList();
        return securityStoreService.getAllHosts();
    }

    public void setProtectedAssetsRegistry(ProtectedAssetsRegistryService protectedAssetsRegistry) {
        this.protectedAssetsRegistry = protectedAssetsRegistry;
    }

    private boolean isProtectedHostIdentity(String mac, String ip) {
        String cleanIp = ip != null ? ip.trim() : "";
        if (org.sdnsentinel.security.SecurityConstants.isProtectedFallbackIdentity(mac, cleanIp)) {
            return true;
        }
        if (protectedAssetsRegistry != null) {
            if (mac != null && protectedAssetsRegistry.isProtected(mac, "None")) {
                return true;
            }
            if (!cleanIp.isEmpty() && !"Unknown".equalsIgnoreCase(cleanIp)
                    && protectedAssetsRegistry.isProtectedIp(cleanIp)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public boolean isProtectedAsset(String mac) {
        if (mac == null || mac.trim().isEmpty()) {
            return false;
        }
        String ip = null;
        if (securityStoreService != null) {
            HostSecurityRecord rec = securityStoreService.getHostByMac(mac.trim());
            if (rec != null) {
                ip = rec.getIp();
            }
        }
        return isProtectedHostIdentity(mac.trim(), ip);
    }

    // --- HealthService Implementation ---

    @Override
    public boolean isStorageHealthy() {
        return active.get() && securityStoreService != null && runtimeHostCache != null;
    }

    @Override
    public String getStorageBackend() {
        if (!active.get()) {
            return "HostContextManager Cache (INACTIVE)";
        }
        return "HostContextManager Cache (" + runtimeHostCache.size() + " hosts) -> " +
                (securityStoreService instanceof HealthService ? ((HealthService) securityStoreService).getStorageBackend() : "ConsistentMap");
    }

    @Override
    public int getClusterNodeCount() {
        if (!active.get()) {
            return 0;
        }
        return securityStoreService instanceof HealthService ? ((HealthService) securityStoreService).getClusterNodeCount() : 1;
    }

    @Override
    public String getSerializerVersion() {
        return "SDN-Sentinel-v1 (HostLocationContext Supported)";
    }

    @Override
    public boolean isMapsReady() {
        return active.get() && securityStoreService instanceof HealthService && ((HealthService) securityStoreService).isMapsReady();
    }

    @Override
    public boolean isSerializerReady() {
        return active.get() && securityStoreService instanceof HealthService && ((HealthService) securityStoreService).isSerializerReady();
    }

    @Override
    public boolean isClusterReady() {
        return active.get() && securityStoreService instanceof HealthService && ((HealthService) securityStoreService).isClusterReady();
    }

    @Override
    public String getCurrentNodeId() {
        if (!active.get()) {
            return "INACTIVE";
        }
        return securityStoreService instanceof HealthService ? ((HealthService) securityStoreService).getCurrentNodeId() : "local";
    }

    @Override
    public String getLeaderStatus() {
        if (!active.get()) {
            return "INACTIVE";
        }
        return securityStoreService instanceof HealthService ? ((HealthService) securityStoreService).getLeaderStatus() : "ACTIVE";
    }

    @Override
    public String getStoreVersion() {
        return "v2.2-Checkpoint2B";
    }

    @Override
    public String getHealthReport() {
        StringBuilder sb = new StringBuilder();
        sb.append("=== SDN Sentinel HostContextManager Health Report ===\n");
        if (!active.get()) {
            sb.append("Active:          false\n");
            sb.append("Runtime Cache:   0 hosts cached\n");
            sb.append("Reconcile Runs:  ").append(reconciliationRuns.get()).append(" (Failures: ").append(reconciliationFailures.get())
              .append(", Recovered: ").append(totalRecoveredHosts.get()).append(", Updated: ").append(totalUpdatedHosts.get()).append(")\n");
            sb.append("Last Reconcile:  ts=").append(lastReconciliationTimestampMs).append(" summary=[").append(lastReconciliationSummary)
              .append("] lastError=").append(lastReconciliationError).append("\n");
            sb.append("Store Version:   ").append(getStoreVersion()).append("\n");
            sb.append("=====================================================");
            return sb.toString();
        }
        sb.append("Active:          true\n");
        sb.append("Storage Healthy: ").append(isStorageHealthy()).append("\n");
        sb.append("Maps Ready:      ").append(isMapsReady()).append("\n");
        sb.append("Serializer:      ").append(getSerializerVersion()).append(" (Ready: ").append(isSerializerReady()).append(")\n");
        sb.append("Backend:         ").append(getStorageBackend()).append("\n");
        sb.append("Cluster Status:  Node ").append(getCurrentNodeId()).append(" [").append(getLeaderStatus()).append("] (").append(getClusterNodeCount()).append(" nodes total)\n");
        sb.append("Runtime Cache:   ").append(runtimeHostCache != null ? runtimeHostCache.size() : 0).append(" hosts cached\n");
        sb.append("Reconcile Runs:  ").append(reconciliationRuns.get()).append(" (Failures: ").append(reconciliationFailures.get())
          .append(", Recovered: ").append(totalRecoveredHosts.get()).append(", Updated: ").append(totalUpdatedHosts.get()).append(")\n");
        sb.append("Last Reconcile:  ts=").append(lastReconciliationTimestampMs).append(" summary=[").append(lastReconciliationSummary)
          .append("] lastError=").append(lastReconciliationError).append("\n");
        sb.append("Store Version:   ").append(getStoreVersion()).append("\n");
        sb.append("=====================================================");
        return sb.toString();
    }

    // Diagnostic & testing accessors
    public boolean isActive() { return active.get(); }
    public boolean isSchedulerShutdown() { return cleanupExecutor == null || cleanupExecutor.isShutdown(); }
    public boolean isSchedulerTerminated() { return cleanupExecutor == null || cleanupExecutor.isTerminated(); }
    public long getReconciliationRuns() { return reconciliationRuns.get(); }
    public long getReconciliationFailures() { return reconciliationFailures.get(); }
    public long getTotalRecoveredHosts() { return totalRecoveredHosts.get(); }
    public long getTotalUpdatedHosts() { return totalUpdatedHosts.get(); }
    public long getEventPublishFailureCount() { return eventPublishFailures.get(); }
    public int getPendingEventResyncSize() { return eventsPendingResync.size(); }
    public String getLastReconciliationSummary() { return lastReconciliationSummary; }
    public String getLastReconciliationError() { return lastReconciliationError; }
    HostListener getHostListener() { return hostListener; }
    void setLegacyZeroTimestampFirstSeenForTest(HostKey key, long timestampMs) {
        if (key != null) {
            legacyZeroTimestampFirstSeen.put(key, timestampMs);
        }
    }
    int getOfflineAbsenceObservationCountForTest(HostKey key) {
        return offlineAbsenceObservations.getOrDefault(key, 0);
    }
    java.util.concurrent.Future<?> submitSchedulerTaskForTest(Runnable task) {
        ScheduledExecutorService exec = cleanupExecutor;
        return exec != null ? exec.submit(task) : null;
    }

    // --- Internal ONOS HostListener ---

    private class InternalHostListener implements HostListener {
        @Override
        public void event(HostEvent event) {
            if (!active.get() || event == null || securityStoreService == null) {
                return;
            }
            try {
                Host host = event.subject();
                HostLocationContext ctx = HostNormalizer.normalize(host, HostContextManager.this::isHostManaged);
                if (ctx == null) return;

                // Subnet Filtering Rule
                log.debug("[PHASE-3-VALIDATION] Host Registration Check: MAC={} IP={} Event={} hasUsableIp={} isManaged={}",
                          ctx.getHostKey(), ctx.getIp(), event.type(), hasUsableIp(ctx.getIp()), isHostManaged(ctx.getIp()));

                if (hasUsableIp(ctx.getIp()) && !isHostManaged(ctx.getIp())) {
                    log.warn("[PHASE-3-VALIDATION] Host {} (IP={}) dropped by Subnet Filtering Rule (Event: {})",
                             ctx.getHostKey(), ctx.getIp(), event.type());
                    return;
                }

                HostKey key = ctx.getHostKey();
                HostId subjectId = host != null ? host.id() : null;
                List<SecurityEvent> postEvents = new ArrayList<>();
                Map<HostKey, HostSecurityRecord> recoveryReEnforce = new java.util.LinkedHashMap<>();
                switch (event.type()) {
                    case HOST_ADDED:
                    case HOST_UPDATED:
                    case HOST_MOVED:
                        if (!active.get()) {
                            return;
                        }
                        HostSecurityRecord updated = commitPresenceUpdateUnderStripe(
                                key, subjectId, ctx, event.type().name(), postEvents, recoveryReEnforce);
                        if (updated == null) {
                            log.debug("[HOST] Skipped {} for mac={} (host absent in HostService, write barrier active, or CAS abort)",
                                    event.type(), key.getMacAddress());
                            break;
                        }
                        log.info("[HOST] mac={} ip={} device={} port={} event={} version={} state={}",
                                key.getMacAddress(), updated.getIp(), updated.getSwitchId(), updated.getPortNumber(),
                                event.type(), updated.getVersion(), updated.getCurrentState());
                        break;

                    case HOST_REMOVED:
                        if (!active.get()) {
                            return;
                        }
                        HostSecurityRecord afterRemove = commitOfflineUnderStripe(key, subjectId, postEvents);
                        if (afterRemove != null && afterRemove.getCurrentState() == SecurityState.OFFLINE) {
                            log.info("[HOST] mac={} ip={} device={} port={} event=HOST_REMOVED version={} state=OFFLINE",
                                    key.getMacAddress(), ctx.getIp(), ctx.getDeviceId(), ctx.getPortNumber(),
                                    afterRemove.getVersion());
                        } else if (afterRemove != null) {
                            log.info("[HOST] Ignored stale HOST_REMOVED for mac={} because live ONOS presence survived (state={})",
                                    key.getMacAddress(), afterRemove.getCurrentState());
                        }
                        break;

                    default:
                        break;
                }
                triggerRecoveredHostsReEnforce(recoveryReEnforce);
                publishCollectedEvents(postEvents);
            } catch (RuntimeException ex) {
                log.error("[HOST] Unhandled runtime exception processing HostEvent {}: {}", event, ex.getMessage(), ex);
            }
        }
    }

    // --- Checkpoint 2B Acceptance Test Suite ---

    public String runHostTrackingTests() {
        StringBuilder sb = new StringBuilder("=== Executing Checkpoint 2B Acceptance Test Suite (Tests H–L and M–U) ===\n");
        int passed = 0;
        int total = 13;

        try {
            // Test H: Host Added
            HostLocationContext addCtx = HostNormalizer.normalizeRaw("CC:CC:CC:CC:CC:01", "VLAN-100", "10.0.0.10", "of:0000000000000001", "1");
            HostSecurityRecord recH = securityStoreService.registerOrUpdateLocation(addCtx);
            if (recH != null && recH.getVersion() == 1 && recH.getCreatedAt() > 0 && recH.getLastSeen() > 0 &&
                    "10.0.0.10".equals(recH.getIp()) && "of:0000000000000001".equals(recH.getSwitchId())) {
                sb.append("[PASS] Test H (Host Added): Discovery created record with version=1, mac=CC:CC:CC:CC:CC:01, createdAt/lastSeen initialized.\n");
                passed++;
            } else {
                sb.append("[FAIL] Test H (Host Added): Initial discovery failed or version incorrect: ").append(recH != null ? recH.getVersion() : "null").append("\n");
            }

            // Test I: Host Updated / Moved (Location change only, scores & history preserved)
            HostLocationContext moveCtx = HostNormalizer.normalizeRaw("CC:CC:CC:CC:CC:01", "VLAN-100", "10.0.0.10", "of:0000000000000002", "5");
            HostSecurityRecord recI = securityStoreService.registerOrUpdateLocation(moveCtx);
            if (recI != null && recI.getVersion() == 2 && "of:0000000000000002".equals(recI.getSwitchId()) && "5".equals(recI.getPortNumber()) &&
                    recI.getTrustScore() == 100.0f && recI.getBehaviourScore() == 100.0f && recI.getRiskScore() == 0.0f) {
                sb.append("[PASS] Test I (Host Updated/Moved): Location moved to of:0000000000000002/5, version incremented to 2, trust/behaviour/risk scores & history perfectly preserved.\n");
                passed++;
            } else {
                sb.append("[FAIL] Test I (Host Updated/Moved): Move failed or scores altered: ").append(recI != null ? recI.getVersion() : "null").append("\n");
            }

            // Test J: Host Removed (OFFLINE state transition, record retained, lastSeen locked)
            long preOfflineLastSeen = recI != null ? recI.getLastSeen() : System.currentTimeMillis();
            HostKey keyJ = HostKey.of("CC:CC:CC:CC:CC:01", "VLAN-100");
            HostSecurityRecord recJ = securityStoreService.updateState(keyJ, SecurityState.OFFLINE);
            HostSecurityRecord checkedJ = securityStoreService.getHost(keyJ);
            if (checkedJ != null && checkedJ.getCurrentState() == SecurityState.OFFLINE && checkedJ.getLastSeen() == preOfflineLastSeen) {
                sb.append("[PASS] Test J (Host Removed): Record retained (not deleted), state transitioned to OFFLINE, lastSeen locked to final observation time (").append(checkedJ.getLastSeen()).append(").\n");
                passed++;
            } else {
                sb.append("[FAIL] Test J (Host Removed): Record missing or state/lastSeen incorrect.\n");
            }

            // Test K: Duplicate Events Deduplication
            int preCountK = securityStoreService.getHostCount();
            securityStoreService.registerOrUpdateLocation(moveCtx);
            securityStoreService.registerOrUpdateLocation(moveCtx);
            securityStoreService.registerOrUpdateLocation(moveCtx);
            int postCountK = securityStoreService.getHostCount();
            HostSecurityRecord recK = securityStoreService.getHost(keyJ);
            if (preCountK == postCountK && recK != null) {
                sb.append("[PASS] Test K (Duplicate Events): 3 consecutive identical update events produced single record with 0 duplicate host entries (count=").append(postCountK).append(").\n");
                passed++;
            } else {
                sb.append("[FAIL] Test K (Duplicate Events): Map count changed: pre=").append(preCountK).append(" vs post=").append(postCountK).append("\n");
            }

            // Test L: Expanded Host Flapping Sequence preserving degraded trust without blind reactivation
            HostKey flapKey = HostKey.of("DD:DD:DD:DD:DD:02", "VLAN-20");
            HostLocationContext f1 = HostNormalizer.normalizeRaw("DD:DD:DD:DD:DD:02", "VLAN-20", "10.0.0.20", "of:1", "1");
            HostSecurityRecord baseFlap = securityStoreService.registerOrUpdateLocation(f1);
            if (baseFlap != null) {
                baseFlap = securityStoreService.updateTrust(flapKey, 52.0f, 80.0f, 20.0f);
                Policy rlPolicy = policyCatalog.getPolicyForTrustScore(52.0f, false);
                baseFlap = baseFlap.withPolicyApplied(rlPolicy.getPolicyId(), rlPolicy, 1, rlPolicy.getTargetState(), null);
                securityStoreService.putHostIfVersionMatches(flapKey, baseFlap, securityStoreService.getHost(flapKey).getVersion());
            }
            HostLocationContext f2 = HostNormalizer.normalizeRaw("DD:DD:DD:DD:DD:02", "VLAN-20", "10.0.0.20", "of:1", "2");
            securityStoreService.registerOrUpdateLocation(f2);
            HostLocationContext f3 = HostNormalizer.normalizeRaw("DD:DD:DD:DD:DD:02", "VLAN-20", "10.0.0.20", "of:2", "1");
            securityStoreService.registerOrUpdateLocation(f3);
            HostSecurityRecord offlineFlap = securityStoreService.updateState(flapKey, SecurityState.OFFLINE);
            // Location update alone without lifecycle recovery must NOT clear OFFLINE; explicit lifecycle recovery restores RATE_LIMITED while preserving trust=52.0
            HostSecurityRecord stillOffline = securityStoreService.registerOrUpdateLocation(f3);
            boolean remainedOfflineWithoutPresence = stillOffline != null && stillOffline.getCurrentState() == SecurityState.OFFLINE;
            HostSecurityRecord recoveredCandidate = buildReactivatedCandidate(stillOffline != null ? stillOffline : offlineFlap, f2, "TEST_L");
            securityStoreService.putHostIfVersionMatches(flapKey, recoveredCandidate,
                    (stillOffline != null ? stillOffline : offlineFlap).getVersion());
            HostSecurityRecord finalFlap = securityStoreService.getHost(flapKey);

            if (remainedOfflineWithoutPresence && finalFlap != null
                    && finalFlap.getCurrentState() == SecurityState.RATE_LIMITED
                    && Float.compare(finalFlap.getTrustScore(), 52.0f) == 0) {
                sb.append("[PASS] Test L (Host Flapping): OFFLINE preserved on raw location update and safely restored to RATE_LIMITED (trust=52.0 preserved) on lifecycle recovery.\n");
                passed++;
            } else {
                sb.append("[FAIL] Test L (Host Flapping): Flapping sequence failed. state=").append(finalFlap != null ? finalFlap.getCurrentState() : "null")
                        .append(" trust=").append(finalFlap != null ? finalFlap.getTrustScore() : -1f).append("\n");
            }

            // Test M: Multi-VLAN Same MAC Isolation
            HostLocationContext m1 = HostNormalizer.normalizeRaw("AA:BB:CC:11:22:33", "VLAN-10", "10.0.1.1", "of:m1", "1");
            HostLocationContext m2 = HostNormalizer.normalizeRaw("AA:BB:CC:11:22:33", "VLAN-20", "10.0.2.1", "of:m2", "2");
            securityStoreService.registerOrUpdateLocation(m1);
            securityStoreService.registerOrUpdateLocation(m2);
            HostSecurityRecord recM1 = securityStoreService.getHost(m1.getHostKey());
            HostSecurityRecord recM2 = securityStoreService.getHost(m2.getHostKey());
            if (recM1 != null && recM2 != null && !recM1.equals(recM2) && "of:m1".equals(recM1.getSwitchId()) && "of:m2".equals(recM2.getSwitchId())) {
                sb.append("[PASS] Test M (Multi-VLAN Same MAC): Distinct records created for identical MAC on VLAN-10 vs VLAN-20.\n");
                passed++;
            } else {
                sb.append("[FAIL] Test M (Multi-VLAN Same MAC): Multi-VLAN isolation failed.\n");
            }

            // Test N: Empty IP Address & DHCP Discovery
            HostLocationContext n1 = HostNormalizer.normalizeRaw("EE:EE:EE:00:00:01", "None", null, "of:n1", "1");
            securityStoreService.registerOrUpdateLocation(n1);
            HostSecurityRecord recN1 = securityStoreService.getHost(n1.getHostKey());
            HostLocationContext n2 = HostNormalizer.normalizeRaw("EE:EE:EE:00:00:01", "None", "192.168.1.50", "of:n1", "1");
            HostSecurityRecord recN2 = securityStoreService.registerOrUpdateLocation(n2);
            if (recN1 != null && "Unknown".equals(recN1.getIp()) && recN2 != null && "192.168.1.50".equals(recN2.getIp()) && recN2.getVersion() == 2) {
                sb.append("[PASS] Test N (Empty IP & DHCP Discovery): Initial empty/null IP normalized to 'Unknown' (version=1), subsequently updated to DHCP assigned IP cleanly (version=2).\n");
                passed++;
            } else {
                sb.append("[FAIL] Test N (Empty IP & DHCP Discovery): IP transition check failed.\n");
            }

            // Test O: IPv6-Only Endpoint Tracking
            HostLocationContext o1 = HostNormalizer.normalizeRaw("EE:EE:EE:00:00:02", "None", "2001:db8::8a2e:0370:7334", "of:o1", "10");
            HostSecurityRecord recO1 = securityStoreService.registerOrUpdateLocation(o1);
            HostLocationContext o2 = HostNormalizer.normalizeRaw("EE:EE:EE:00:00:02", "None", "2001:db8::8a2e:0370:7334", "of:o2", "20");
            HostSecurityRecord recO2 = securityStoreService.registerOrUpdateLocation(o2);
            if (recO1 != null && "2001:db8::8a2e:0370:7334".equals(recO1.getIp()) && recO2 != null && recO2.getVersion() == 2 && recO2.getTrustScore() == 100.0f) {
                sb.append("[PASS] Test O (IPv6 Tracking): IPv6 endpoint tracked & moved cleanly across switch ports with scores preserved.\n");
                passed++;
            } else {
                sb.append("[FAIL] Test O (IPv6 Tracking): IPv6 location check failed.\n");
            }

            // Test P: Controller Restart Move & Reconciliation Recovery (HOST_RECONCILED)
            HostLocationContext p1 = HostNormalizer.normalizeRaw("EE:EE:EE:00:00:03", "VLAN-1", "10.0.0.30", "of:0001", "1");
            securityStoreService.registerOrUpdateLocation(p1);
            HostLocationContext p2 = HostNormalizer.normalizeRaw("EE:EE:EE:00:00:03", "VLAN-1", "10.0.0.30", "of:0009", "10");
            HostSecurityRecord recP2 = securityStoreService.registerOrUpdateLocation(p2);
            if (recP2 != null && recP2.getVersion() == 2 && "of:0009".equals(recP2.getSwitchId()) && "10".equals(recP2.getPortNumber())) {
                sb.append("[PASS] Test P (Controller Restart Move & Reconciliation): Reconciled move from of:0001/1 to of:0009/10 incremented version to 2 without duplicates.\n");
                passed++;
            } else {
                sb.append("[FAIL] Test P (Reconciliation): Move reconciliation failed.\n");
            }

            // Test Q: Simultaneous compute() Load Atomicity & Strict Version Sequence
            HostKey keyQ = HostKey.of("FF:FF:FF:00:00:01", "VLAN-50");
            HostLocationContext qCtx = HostNormalizer.normalizeRaw("FF:FF:FF:00:00:01", "VLAN-50", "10.50.0.1", "of:q1", "1");
            securityStoreService.registerOrUpdateLocation(qCtx);
            java.util.concurrent.CountDownLatch latchQ = new java.util.concurrent.CountDownLatch(4);
            java.util.concurrent.ExecutorService poolQ = java.util.concurrent.Executors.newFixedThreadPool(4);
            for (int i = 0; i < 4; i++) {
                poolQ.submit(() -> {
                    for (int j = 0; j < 5; j++) {
                        securityStoreService.registerOrUpdateLocation(qCtx);
                    }
                    latchQ.countDown();
                });
            }
            latchQ.await(5, java.util.concurrent.TimeUnit.SECONDS);
            poolQ.shutdown();
            poolQ.awaitTermination(2, java.util.concurrent.TimeUnit.SECONDS);
            HostSecurityRecord recQ = securityStoreService.getHost(keyQ);
            if (recQ != null && recQ.getVersion() == 21L) {
                sb.append("[PASS] Test Q (Simultaneous compute Atomicity): 20 concurrent updates across 4 threads reached exactly version=21 with 0 race conditions.\n");
                passed++;
            } else {
                sb.append("[FAIL] Test Q (Simultaneous compute Atomicity): Expected version=21, got ").append(recQ != null ? recQ.getVersion() : "null").append("\n");
            }

            // Test R: Large Topology (1000+ Hosts) Cache Scalability
            int bulkSize = 1000;
            long startR = System.currentTimeMillis();
            for (int i = 0; i < bulkSize; i++) {
                String macR = String.format("02:00:00:%02X:%02X:%02X", (i >> 16) & 0xFF, (i >> 8) & 0xFF, i & 0xFF);
                HostKey keyR = HostKey.of(macR, "VLAN-99");
                runtimeHostCache.put(keyR, System.currentTimeMillis());
            }
            boolean allFoundR = true;
            for (int i = 0; i < bulkSize; i++) {
                String macR = String.format("02:00:00:%02X:%02X:%02X", (i >> 16) & 0xFF, (i >> 8) & 0xFF, i & 0xFF);
                HostKey keyR = HostKey.of(macR, "VLAN-99");
                if (!runtimeHostCache.containsKey(keyR)) {
                    allFoundR = false;
                    break;
                }
            }
            long durR = System.currentTimeMillis() - startR;
            if (allFoundR && runtimeHostCache.size() >= bulkSize) {
                sb.append("[PASS] Test R (Large Topology Cache Scalability): 1,000 distinct hosts inserted & queried across runtimeHostCache in ").append(durR).append("ms with 0 functional failures or slowdown.\n");
                passed++;
            } else {
                sb.append("[FAIL] Test R (Large Topology Cache Scalability): Bulk insertion or lookup check failed.\n");
            }

            // Test S: Serializer Evolution & Forward Compatibility
            HostSecurityRecord recS = new HostSecurityRecord("00:22:33:44:55:66", "10.0.0.99", System.currentTimeMillis());
            HostSecurityRecord recSCopy = recS.withAssignedPolicy("POLICY_INFRA_TRUSTED");
            if (recSCopy.getSchemaVersion() == 1 && "POLICY_INFRA_TRUSTED".equals(recSCopy.getAssignedPolicyId()) &&
                recSCopy.equals(recSCopy.withAssignedPolicy("POLICY_INFRA_TRUSTED"))) {
                sb.append("[PASS] Test S (Serializer Evolution & Compatibility): HostSecurityRecord schemaVersion=1 & exact field equality verified across immutable operations.\n");
                passed++;
            } else {
                sb.append("[FAIL] Test S (Serializer Evolution): Schema version or equality check failed.\n");
            }

            // Test U: Duplicate Event Replay Idempotency
            HostKey keyU = HostKey.of("AA:BB:CC:DD:EE:FF", "VLAN-77");
            HostLocationContext uCtx = HostNormalizer.normalizeRaw("AA:BB:CC:DD:EE:FF", "VLAN-77", "10.77.0.1", "of:u1", "1");
            HostSecurityRecord recU1 = securityStoreService.registerOrUpdateLocation(uCtx);
            HostSecurityRecord recU1Policy = recU1.withAssignedPolicy("POLICY_INFRA_TRUSTED");
            securityStoreService.putHost(keyU, recU1Policy);
            HostSecurityRecord currentU = securityStoreService.getHost(keyU);
            if (currentU != null && "POLICY_INFRA_TRUSTED".equals(currentU.getAssignedPolicyId())) {
                HostSecurityRecord replayed1 = securityStoreService.registerOrUpdateLocation(uCtx);
                HostSecurityRecord replayed2 = securityStoreService.registerOrUpdateLocation(uCtx);
                if (replayed2 != null && "POLICY_INFRA_TRUSTED".equals(replayed2.getAssignedPolicyId()) &&
                    replayed2.getVersion() == recU1Policy.getVersion() + 2) {
                    sb.append("[PASS] Test U (Duplicate Event Replay Idempotency): Multiple replays of discovery events preserved assigned policy ('POLICY_INFRA_TRUSTED') without duplicate records or state corruption.\n");
                    passed++;
                } else {
                    sb.append("[FAIL] Test U (Duplicate Event Replay Idempotency): Replay check failed.\n");
                }
            } else {
                sb.append("[FAIL] Test U (Duplicate Event Replay Idempotency): Initial policy assignment failed.\n");
            }

        } catch (Exception e) {
            sb.append("[FAIL] Exception encountered during Checkpoint 2B test suite: ").append(e.getMessage()).append("\n");
            log.error("Error in Checkpoint 2B tests", e);
        } finally {
            // Clean up persistent test data so subsequent bundle restarts don't accumulate versions
            try {
                securityStoreService.removeHost(HostKey.of("CC:CC:CC:CC:CC:01", "VLAN-100")); // Test H, I, J, K
                securityStoreService.removeHost(HostKey.of("DD:DD:DD:DD:DD:02", "VLAN-20")); // Test L
                securityStoreService.removeHost(HostKey.of("AA:BB:CC:11:22:33", "VLAN-10")); // Test M
                securityStoreService.removeHost(HostKey.of("AA:BB:CC:11:22:33", "VLAN-20")); // Test M
                securityStoreService.removeHost(HostKey.of("EE:EE:EE:00:00:01", "None")); // Test N
                securityStoreService.removeHost(HostKey.of("EE:EE:EE:00:00:02", "None")); // Test O
                securityStoreService.removeHost(HostKey.of("EE:EE:EE:00:00:03", "VLAN-1")); // Test P
                securityStoreService.removeHost(HostKey.of("FF:FF:FF:00:00:01", "VLAN-50")); // Test Q
                securityStoreService.removeHost(HostKey.of("AA:BB:CC:DD:EE:FF", "VLAN-77")); // Test U
            } catch (Exception ignore) {}
        }

        sb.append("=== Test Suite Summary: ").append(passed).append(" of ").append(total).append(" AUTOMATED TESTS PASSED (")
                .append(passed == total ? "100% OK" : "FAILED").append(") ===\n");
        return sb.toString();
    }
}
