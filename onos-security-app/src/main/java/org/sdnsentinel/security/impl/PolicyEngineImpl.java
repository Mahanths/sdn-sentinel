package org.sdnsentinel.security.impl;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AttackRecord;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.PredictionRecord;
import org.sdnsentinel.security.model.PredictionStatus;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.rest.dto.PredictionRequestDto;
import org.sdnsentinel.security.service.EnforcementCommandBus;
import org.sdnsentinel.security.service.PolicyEngineService;
import org.sdnsentinel.security.service.PredictionHistoryRepository;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.service.TrustManagerService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Event-driven Policy Engine component for the SDN Sentinel platform.
 *
 * <p>Subscribes to the {@link SecurityService} event bus as a {@link SecurityListener} and
 * autonomously evaluates host policies upon receiving domain events (HOST_DISCOVERED,
 * HOST_RECONCILED, STATE_CHANGED, POLICY_ASSIGNED). Policy evaluation is a pure function
 * that consults:</p>
 * <ol>
 *   <li>{@link ProtectedAssetsRegistryService} — protected infrastructure assets always receive
 *       POLICY_INFRA_TRUSTED regardless of trust score</li>
 *   <li>{@link PolicyCatalog} — trust-score-to-policy mapping for all other endpoints</li>
 * </ol>
 *
 * <p>State mutation is delegated exclusively to {@link SecurityStoreService#applyPolicy(PolicyDecision)},
 * which internally enforces idempotency to prevent unnecessary version increments.</p>
 */
@Component(immediate = true, service = PolicyEngineService.class)
public class PolicyEngineImpl implements PolicyEngineService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected SecurityService securityService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected SecurityStoreService securityStoreService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected ProtectedAssetsRegistryService protectedAssetsRegistry;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile EnforcementCommandBus commandBus;

    private static final float CRITICAL_BYPASS_MIN_SEVERITY_WEIGHT = 0.80f;
    private static final double CRITICAL_BYPASS_MIN_CONFIDENCE = 0.75;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile TrustManagerService trustManagerService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile PredictionHistoryRepository predictionHistoryRepo;

    private final PolicyCatalog catalog = new PolicyCatalog();

    private final AtomicLong evaluationCount = new AtomicLong(0);
    private final AtomicLong suppressionCount = new AtomicLong(0);
    private final AtomicLong applicationCount = new AtomicLong(0);

    private final InternalSecurityListener listener = new InternalSecurityListener();

    @Activate
    protected void activate() {
        if (securityService != null) {
            securityService.addListener(listener);
        }
        log.info("PolicyEngineImpl activated — listening for SecurityEvents");
    }

    @Deactivate
    protected void deactivate() {
        if (securityService != null) {
            securityService.removeListener(listener);
        }
        log.info("PolicyEngineImpl deactivated — evaluations={} applied={} suppressed={}",
                evaluationCount.get(), applicationCount.get(), suppressionCount.get());
    }

    // --- PolicyEngineService Implementation ---

    @Override
    public PolicyDecision evaluate(HostSecurityRecord record) {
        evaluationCount.incrementAndGet();
        if (record == null) {
            log.warn("[POLICY-ENGINE] evaluate() called with null record, returning DEFAULT_MONITORED");
            return buildDecision(null, "None", PolicyCatalog.POLICY_DEFAULT_MONITORED, "NULL_RECORD_FALLBACK");
        }

        String mac = record.getMac();
        String vlanId = "None"; // VLAN defaults to "None" per HostKey contract
        float trustScore = record.getTrustScore();

        // Priority 1: Protected infrastructure assets always get INFRA_TRUSTED
        boolean isProtected = isHostProtected(record);
        if (isProtected) {
            log.debug("[POLICY-ENGINE] mac={} isProtected=true -> POLICY_INFRA_TRUSTED", mac);
            return buildDecision(mac, vlanId, PolicyCatalog.POLICY_INFRA_TRUSTED, "PROTECTED_ASSET");
        }

        // Priority 2: OFFLINE hosts should not be re-evaluated
        if (record.getCurrentState() == SecurityState.OFFLINE) {
            log.debug("[POLICY-ENGINE] mac={} state=OFFLINE -> skipping evaluation", mac);
            return buildDecision(mac, vlanId,
                    catalog.getPolicy(record.getAssignedPolicyId()),
                    "OFFLINE_NO_CHANGE");
        }

        // Phase 8 Priority 2.5: Manual Enforcement Bypass
        if (record.hasDurableManualOverride()
                || (commandBus != null && commandBus.hasActiveManualOverride(mac))) {
            log.debug("[POLICY-ENGINE] mac={} has MANUAL policy -> skipping automatic evaluation", mac);
            return null;
        }

        // Priority 3: Trust-score-driven policy selection from the catalog
        Policy resolved = catalog.getPolicyForTrustScore(trustScore, false);
        String reason = String.format("TRUST_SCORE=%.1f -> %s", trustScore, resolved.getPolicyId());
        log.debug("[POLICY-ENGINE] mac={} trust={} -> policyId={}", mac, trustScore, resolved.getPolicyId());

        return buildDecision(mac, vlanId, resolved, reason);
    }

    @Override
    public boolean evaluateAndApply(HostSecurityRecord record) {
        if (record == null) return false;

        boolean isProtected = isHostProtected(record);
        if (isProtected) {
            boolean needsInfraSync = !PolicyCatalog.INFRA_TRUSTED_ID.equals(record.getAssignedPolicyId())
                    || record.getCurrentState() != SecurityState.TRUSTED
                    || Float.compare(record.getTrustScore(), 100.0f) != 0;
            if (!needsInfraSync) {
                suppressionCount.incrementAndGet();
                return false;
            }
            PolicyDecision infraDecision = new PolicyDecision(
                    record.getMac(),
                    "None",
                    PolicyCatalog.INFRA_TRUSTED_ID,
                    SecurityState.TRUSTED,
                    ActionProfile.ALLOW_NORMAL,
                    null,
                    "PROTECTED_ASSET",
                    true,
                    System.currentTimeMillis(),
                    null,
                    100.0f
            );
            boolean applied = securityStoreService.applyPolicy(infraDecision);
            if (applied) {
                applicationCount.incrementAndGet();
                log.info("[POLICY-ENGINE] PROTECTED_ASSET synced mac={} ip={} -> trust=100.0 POLICY_INFRA_TRUSTED",
                        record.getMac(), record.getIp());
                if (securityService != null) {
                    Map<String, Object> payload = new java.util.HashMap<>();
                    payload.put("decision", infraDecision);
                    securityService.publish(new SecurityEvent(
                            SecurityEvent.Type.POLICY_ASSIGNED, record,
                            null, null, payload));
                }
            }
            return applied;
        }

        // Patch 1: Arbitration - Hydrate and Respect Manual Overrides
        if (commandBus != null && !commandBus.isHydrated()) {
            commandBus.reconcileOverridesFromStore();
        }
        if (commandBus != null && !commandBus.isHydrated()) {
            log.warn("[POLICY-ENGINE] Fail-closed: suppressing autonomous evaluation for mac={} while CommandBus override hydration is incomplete.", record.getMac());
            return false;
        }
        if (record.hasDurableManualOverride()
                || (commandBus != null && commandBus.hasActiveManualOverride(record.getMac()))) {
            log.info("[POLICY-ENGINE] Suppressing autonomous policy evaluation for mac={} due to active manual override.", record.getMac());
            return false;
        }
        if (commandBus != null && commandBus.isEnforcementVerificationPending(record.getMac())) {
            suppressionCount.incrementAndGet();
            log.info("[POLICY-ENGINE] Suppressing autonomous policy evaluation for mac={} while enforcement verification is pending.", record.getMac());
            return false;
        }

        if (record.getCurrentState() == SecurityState.OFFLINE) {
            suppressionCount.incrementAndGet();
            log.debug("[POLICY-ENGINE] Suppressing policy evaluation for OFFLINE mac={}", record.getMac());
            return false;
        }

        PolicyDecision decision = evaluate(record);
        if (decision == null || decision.getMacAddress() == null) {
            return false;
        }

        // Check if the host already has this exact policy & state — short-circuit before store call
        if (isAlreadyApplied(record, decision)) {
            suppressionCount.incrementAndGet();
            log.debug("[POLICY-ENGINE] mac={} policyId={} already applied — suppressed",
                    decision.getMacAddress(), decision.getPolicyId());
            return false;
        }

        if (trustManagerService != null && shouldSuppressByHysteresis(record, decision)) {
            suppressionCount.incrementAndGet();
            log.debug("[POLICY-ENGINE] Suppressing mac={} boundary transition {} -> {} (ADR-005 hysteresis not sustained)",
                    decision.getMacAddress(), record.getAssignedPolicyId(), decision.getPolicyId());
            return false;
        }

        boolean applied = securityStoreService.applyPolicy(decision);
        if (applied) {
            applicationCount.incrementAndGet();
            log.info("[POLICY-ENGINE] APPLIED mac={} policyId={} state={} reason={}",
                    decision.getMacAddress(), decision.getPolicyId(),
                    decision.getTargetState(), decision.getReason());
            // Emit POLICY_ASSIGNED event to downstream listeners
            if (securityService != null && record != null) {
                Map<String, Object> payload = new java.util.HashMap<>();
                payload.put("decision", decision);
                securityService.publish(new SecurityEvent(
                        SecurityEvent.Type.POLICY_ASSIGNED, record,
                        null, null, payload));
            }
        } else {
            suppressionCount.incrementAndGet();
            log.debug("[POLICY-ENGINE] SUPPRESSED mac={} policyId={} (store idempotency)",
                    decision.getMacAddress(), decision.getPolicyId());
        }
        return applied;
    }

    @Override
    public int reconcileAll() {
        log.info("[POLICY-ENGINE] Reconciling all tracked hosts...");
        if (commandBus != null && !commandBus.isHydrated()) {
            commandBus.reconcileOverridesFromStore();
        }
        if (commandBus != null && !commandBus.isHydrated()) {
            log.warn("[POLICY-ENGINE] Fail-closed: skipping reconcileAll() while CommandBus override hydration is incomplete.");
            return 0;
        }
        List<HostSecurityRecord> allHosts = securityStoreService.getAllHosts();
        int changedCount = 0;
        int totalCount = 0;
        for (HostSecurityRecord host : allHosts) {
            totalCount++;
            if (host.getCurrentState() == SecurityState.OFFLINE) {
                continue; // Skip offline hosts during bulk reconciliation
            }
            if (commandBus != null
                    && !isHostProtected(host)
                    && commandBus.isEnforcementVerificationPending(host.getMac())) {
                if (!commandBus.hasActiveScheduledRetry(host.getMac())) {
                    commandBus.reEnforcePersistedPolicy(host, false);
                }
                // Do not issue a competing autonomous decision while persisted restrictive/manual enforcement is still pending verification
                if (commandBus.isEnforcementVerificationPending(host.getMac())) {
                    continue;
                }
            }
            if (evaluateAndApply(host)) {
                changedCount++;
            }
        }
        log.info("[POLICY-ENGINE] Reconciliation complete: total={} changed={} unchanged={}",
                totalCount, changedCount, totalCount - changedCount);
        return changedCount;
    }

    @Override
    public long getEvaluationCount() {
        return evaluationCount.get();
    }

    @Override
    public long getSuppressionCount() {
        return suppressionCount.get();
    }

    // --- Internal Event Listener ---

    /**
     * Subscribes to SecurityEvents and triggers policy evaluation for relevant domain events.
     * Only processes events that indicate a host state change requiring policy re-evaluation.
     */
    private class InternalSecurityListener implements SecurityListener {
        @Override
        public void event(SecurityEvent event) {
            if (event == null || event.subject() == null) {
                return;
            }

            switch (event.type()) {
                case HOST_DISCOVERED:
                case HOST_RECONCILED:
                case STATE_CHANGED:
                case TRUST_SCORE_UPDATED:
                case VIOLATION_DETECTED:
                    handleHostEvent(event);
                    break;

                case ASSETS_REGISTRY_READY:
                case CONFIG_RELOADED:
                    handleRegistryEvent(event);
                    break;

                case POLICY_ASSIGNED:
                    // Ignore — we emitted this; avoid infinite loop
                    break;

                default:
                    log.trace("[POLICY-ENGINE] Ignoring event type={}", event.type());
                    break;
            }
        }
    }

    private void handleHostEvent(SecurityEvent event) {
        HostSecurityRecord subject = event.subject();
        if (subject == null || subject.getMac() == null) {
            return;
        }

        // Fetch the freshest record from the store to avoid stale event data
        HostSecurityRecord freshRecord = securityStoreService.getHostByMac(subject.getMac());
        if (freshRecord == null) {
            log.warn("[POLICY-ENGINE] Received {} for mac={} but host not found in store",
                    event.type(), subject.getMac());
            return;
        }

        log.debug("[POLICY-ENGINE] Processing {} for mac={} trust={} currentPolicy={}",
                event.type(), freshRecord.getMac(), freshRecord.getTrustScore(),
                freshRecord.getAssignedPolicyId());

        if ((event.type() == SecurityEvent.Type.HOST_RECONCILED || event.type() == SecurityEvent.Type.STATE_CHANGED)
                && freshRecord.getCurrentState() != SecurityState.OFFLINE
                && !isHostProtected(freshRecord)
                && commandBus != null
                && (freshRecord.hasDurableManualOverride()
                        || freshRecord.getCurrentState() == SecurityState.BLOCKED
                        || freshRecord.getCurrentState() == SecurityState.ISOLATED
                        || freshRecord.getCurrentState() == SecurityState.RATE_LIMITED)) {
            commandBus.reEnforcePersistedPolicy(freshRecord, false);
        }

        evaluateAndApply(freshRecord);
    }

    private void handleRegistryEvent(SecurityEvent event) {
        log.info("[POLICY-ENGINE] Registry event {} — triggering full reconciliation", event.type());
        reconcileAll();
    }

    // --- Pure Helpers ---

    /**
     * Checks whether a host is a protected infrastructure asset by consulting the registry.
     */
    private boolean isHostProtected(HostSecurityRecord record) {
        if (record == null) {
            return false;
        }
        String mac = record.getMac();
        String ip = record.getIp();
        String cleanIp = ip != null ? ip.trim() : "";

        if (org.sdnsentinel.security.SecurityConstants.isProtectedFallbackIdentity(mac, cleanIp)) {
            return true;
        }
        if (protectedAssetsRegistry == null) {
            return false;
        }

        // Check MAC-based protection (primary)
        boolean macProtected = mac != null && protectedAssetsRegistry.isProtected(mac, "None");
        if (macProtected) {
            return true;
        }

        // Check IP-based protection (secondary, for gateway/DHCP server IPs)
        if (!cleanIp.isEmpty() && !"Unknown".equalsIgnoreCase(cleanIp)) {
            return protectedAssetsRegistry.isProtectedIp(cleanIp);
        }

        return false;
    }

    /**
     * Pre-check to see if the evaluated decision is already the current assignment.
     * Avoids an unnecessary store round-trip when the policy engine and store agree.
     */
    private boolean isAlreadyApplied(HostSecurityRecord record, PolicyDecision decision) {
        if (record == null || decision == null) {
            return false;
        }
        String currentPolicyId = record.getAssignedPolicyId();
        SecurityState currentState = record.getCurrentState();

        return Objects.equals(currentPolicyId, decision.getPolicyId()) &&
               currentState == decision.getTargetState();
    }

    /**
     * Enforces ADR-005 hysteresis for established hosts crossing a trust-band boundary.
     * Initial classification from UNKNOWN/LEARNING and protected infrastructure assets transition immediately.
     */
    private boolean shouldSuppressByHysteresis(HostSecurityRecord record, PolicyDecision decision) {
        if (record == null || decision == null || isHostProtected(record)) {
            return false;
        }
        SecurityState currentState = record.getCurrentState();
        if (currentState == null
                || currentState == SecurityState.UNKNOWN
                || currentState == SecurityState.LEARNING
                || currentState == SecurityState.OFFLINE) {
            return false;
        }
        Policy currentPolicy = catalog.getPolicy(record.getAssignedPolicyId());
        Policy targetPolicy = catalog.getPolicy(decision.getPolicyId());
        if (currentPolicy == null || targetPolicy == null
                || Objects.equals(currentPolicy.getPolicyId(), targetPolicy.getPolicyId())) {
            return false;
        }
        if (targetPolicy.getTrustMin() > currentPolicy.getTrustMin()) {
            return !trustManagerService.isSustainedBoundaryCrossing(record, targetPolicy.getTrustMin(), true);
        }
        if (targetPolicy.getTrustMin() < currentPolicy.getTrustMin()) {
            if (isEmergencyCriticalAttackBypass(record, decision)) {
                log.warn("[POLICY-ENGINE] Emergency downward hysteresis bypass activated for mac={} -> {} ({})",
                        record.getMac(), decision.getPolicyId(), decision.getTargetState());
                return false;
            }
            return !trustManagerService.isSustainedBoundaryCrossing(record, currentPolicy.getTrustMin(), false);
        }
        return false;
    }

    /**
     * Permits immediate downward transition to ISOLATED or BLOCKED without waiting for 3 samples ONLY when
     * validated critical attack evidence exists at or after the host's last policy update.
     */
    private boolean isEmergencyCriticalAttackBypass(HostSecurityRecord record, PolicyDecision decision) {
        if (record == null || decision == null || isHostProtected(record)) {
            return false;
        }
        if (record.hasDurableManualOverride()) {
            return false;
        }
        if (commandBus != null && commandBus.hasActiveManualOverride(record.getMac())) {
            return false;
        }
        SecurityState targetState = decision.getTargetState();
        if (targetState != SecurityState.ISOLATED && targetState != SecurityState.BLOCKED) {
            return false;
        }
        if (record.getLastAttackDetected() <= 0L) {
            return false;
        }
        List<AttackRecord> attacks = record.getHistoricalAttacks();
        if (attacks == null || attacks.isEmpty()) {
            return false;
        }
        AttackRecord latestAttack = attacks.get(attacks.size() - 1);
        if (latestAttack == null || !"CRITICAL".equalsIgnoreCase(latestAttack.getSeverity())) {
            return false;
        }
        if (latestAttack.getTimestamp() < record.getLastPolicyUpdate()) {
            return false;
        }
        if (predictionHistoryRepo == null || record.getMac() == null) {
            return false;
        }
        String normMac = record.getMac().trim().toUpperCase();
        if (normMac.isEmpty()) {
            return false;
        }
        List<PredictionRecord> preds = predictionHistoryRepo.getByMac(normMac);
        if (preds == null || preds.isEmpty()) {
            return false;
        }
        for (int i = preds.size() - 1; i >= 0; i--) {
            PredictionRecord p = preds.get(i);
            if (p == null) {
                continue;
            }
            if (Math.abs(p.getReceivedAt() - latestAttack.getTimestamp()) <= 60_000L) {
                PredictionRequestDto dto = p.getPrediction();
                if (dto != null
                        && dto.isFinal()
                        && dto.getPredictedClass() > 0
                        && p.getStatus() == PredictionStatus.TRUST_UPDATED
                        && dto.getConfidence() >= CRITICAL_BYPASS_MIN_CONFIDENCE
                        && p.getSeverityWeight() >= CRITICAL_BYPASS_MIN_SEVERITY_WEIGHT) {
                    return true;
                }
            }
        }
        return false;
    }

    /**
     * Builds a deterministic PolicyDecision from a resolved Policy.
     */
    private PolicyDecision buildDecision(String mac, String vlanId, Policy policy, String reason) {
        if (policy == null) {
            policy = PolicyCatalog.POLICY_DEFAULT_MONITORED;
        }
        return new PolicyDecision(
                mac,
                vlanId,
                policy.getPolicyId(),
                policy.getTargetState(),
                policy.getActionProfile(),
                policy.getMeterProfile(),
                reason,
                false,  // overrideCurrent — only true for manual/emergency overrides
                System.currentTimeMillis()
        );
    }
}
