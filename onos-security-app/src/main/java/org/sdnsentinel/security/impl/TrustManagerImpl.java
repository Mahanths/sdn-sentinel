package org.sdnsentinel.security.impl;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.onlab.packet.MacAddress;
import org.onlab.packet.VlanId;
import org.onosproject.net.Host;
import org.onosproject.net.host.HostService;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.osgi.service.component.annotations.ReferencePolicy;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.model.AttackRecord;
import org.sdnsentinel.security.model.AuditEntry;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.PredictionClaimLease;
import org.sdnsentinel.security.model.PredictionRecord;
import org.sdnsentinel.security.model.PredictionStatus;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.rest.dto.PredictionRequestDto;
import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.EnforcementCommandBus;
import org.sdnsentinel.security.service.PredictionHistoryRepository;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.service.TrustManagerService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * Stage 4 OSGi component implementing {@link TrustManagerService}.
 * Coordinates atomic distributed prediction reservations, single-CAS host mutation
 * with signed prediction deduplication markers, strict MAC/VLAN host resolution,
 * and fail-closed storage/clock protection.
 */
@Component(immediate = true, service = TrustManagerService.class)
public class TrustManagerImpl implements TrustManagerService {

    private final Logger log = LoggerFactory.getLogger(getClass());
    private final ObjectMapper json = new ObjectMapper();

    private static final float HYSTERESIS_MARGIN = 2.0f;
    private static final int MIN_SUSTAINED_SAMPLES = 3;
    private static final float CRITICAL_SEVERITY_WEIGHT_THRESHOLD = 0.80f;
    private static final double CRITICAL_CONFIDENCE_THRESHOLD = 0.75;
    private static final long DEFAULT_IN_FLIGHT_CLAIM_TIMEOUT_MS = 5000L;
    private static final int MAX_TRACKED_PREDICTION_IDS = 2048;
    private static final org.sdnsentinel.security.model.PolicyCatalog SHADOW_POLICY_CATALOG =
            new org.sdnsentinel.security.model.PolicyCatalog();

    volatile long inFlightClaimTimeoutMs = DEFAULT_IN_FLIGHT_CLAIM_TIMEOUT_MS;

    private static final class InFlightPredictionClaim {
        final CompletableFuture<HostSecurityRecord> completion = new CompletableFuture<>();
    }

    private final ConcurrentHashMap<String, InFlightPredictionClaim> inFlightPredictions = new ConcurrentHashMap<>();
    private final Set<String> processedPredictionIds = Collections.synchronizedSet(
            Collections.newSetFromMap(new LinkedHashMap<String, Boolean>(256, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Boolean> eldest) {
                    return size() > MAX_TRACKED_PREDICTION_IDS;
                }
            })
    );

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected SecurityStoreService storageService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected AuditService auditService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected SecurityService securityService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected org.sdnsentinel.security.service.PredictionEvaluationPolicy evaluationPolicy;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected org.sdnsentinel.security.service.TrustRecoveryPolicy recoveryPolicy;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected org.sdnsentinel.security.service.PredictionHistoryRepository predictionHistoryRepo;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected org.sdnsentinel.security.validation.ShadowValidatorService shadowValidatorService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected org.sdnsentinel.security.service.ProtectedAssetsRegistryService protectedAssetsRegistry;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = ReferencePolicy.DYNAMIC)
    protected volatile EnforcementCommandBus commandBus;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected org.sdnsentinel.security.service.AttackSeverityPolicy attackSeverityPolicy;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL)
    protected HostService hostService;

    @Activate
    protected void activate() {
        log.info("Activating TrustManagerImpl (Stage 4 ML Trust Pipeline)...");
        if (storageService == null || auditService == null) {
            log.error("Mandatory OSGi references not injected for TrustManagerImpl!");
            throw new IllegalStateException("Mandatory dependencies missing");
        }
        log.info("TrustManagerImpl activated successfully.");
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating TrustManagerImpl...");
        log.info("TrustManagerImpl deactivated.");
    }

    private boolean isProtectedHost(String mac, HostSecurityRecord rec, HostKey key) {
        String ip = rec != null && rec.getIp() != null ? rec.getIp().trim() : "";
        String checkMac = (mac != null && !mac.isEmpty()) ? mac.trim() : (key != null ? key.getMacAddress() : null);
        if (org.sdnsentinel.security.SecurityConstants.isProtectedFallbackIdentity(checkMac, ip)) {
            return true;
        }
        String vlan = key != null && key.getVlanId() != null ? key.getVlanId() : "None";
        if (protectedAssetsRegistry != null) {
            if (checkMac != null && protectedAssetsRegistry.isProtected(checkMac, vlan)) {
                return true;
            }
            if (!ip.isEmpty() && !"Unknown".equalsIgnoreCase(ip) && protectedAssetsRegistry.isProtectedIp(ip)) {
                return true;
            }
        }
        return false;
    }

    private HostSecurityRecord enforceProtectedGatewayTrust(HostKey key, HostSecurityRecord current) {
        if (storageService == null || key == null) {
            return current;
        }
        storageService.applyPolicy(new org.sdnsentinel.security.model.PolicyDecision(
                key.getMacAddress(),
                key.getVlanId() != null ? key.getVlanId() : "None",
                org.sdnsentinel.security.model.PolicyCatalog.INFRA_TRUSTED_ID,
                SecurityState.TRUSTED,
                org.sdnsentinel.security.model.ActionProfile.ALLOW_NORMAL,
                null,
                "PROTECTED_ASSET",
                true,
                System.currentTimeMillis(),
                null,
                100.0f
        ));
        HostSecurityRecord refreshed = storageService.getHost(key);
        return refreshed != null ? refreshed : current;
    }

    @Override
    public HostSecurityRecord updateScores(String mac, float trustScore, float behaviourScore, float riskScore) {
        if (mac == null || mac.trim().isEmpty()) {
            throw new IllegalArgumentException("MAC address cannot be null or empty");
        }
        if (Float.isNaN(trustScore) || Float.isInfinite(trustScore)
                || Float.isNaN(behaviourScore) || Float.isInfinite(behaviourScore)
                || Float.isNaN(riskScore) || Float.isInfinite(riskScore)) {
            throw new IllegalArgumentException("Scores cannot be NaN or Infinity");
        }

        String normMac = mac.trim().toUpperCase(Locale.ROOT);
        float clampedTrust = Math.max(0.0f, Math.min(100.0f, trustScore));
        float clampedBehaviour = Math.max(0.0f, Math.min(100.0f, behaviourScore));
        float clampedRisk = Math.max(0.0f, Math.min(100.0f, riskScore));

        HostKey targetKey = resolveHostKey(normMac);
        if (targetKey == null) {
            log.warn("Host with MAC {} not found in SecurityStore during updateScores", normMac);
            return null;
        }

        HostSecurityRecord currentRec = storageService.getHost(targetKey);
        if (isProtectedHost(normMac, currentRec, targetKey)) {
            HostSecurityRecord pinned = enforceProtectedGatewayTrust(targetKey, currentRec);
            if (pinned != null && securityService != null) {
                Map<String, Object> payload = new HashMap<>();
                payload.put("trustScore", pinned.getTrustScore());
                payload.put("behaviourScore", pinned.getBehaviourScore());
                payload.put("riskScore", pinned.getRiskScore());
                payload.put("trustTrend", pinned.getBehaviourTrend());
                securityService.publish(new SecurityEvent(
                        SecurityEvent.Type.TRUST_SCORE_UPDATED, pinned,
                        System.currentTimeMillis(), UUID.randomUUID().toString(), UUID.randomUUID().toString(), payload
                ));
            }
            return pinned;
        }

        HostSecurityRecord updated = storageService.updateTrust(targetKey, clampedTrust, clampedBehaviour, clampedRisk);
        if (updated == null) {
            log.warn("SecurityStore updateTrust returned null for host {}", targetKey);
            return null;
        }

        String txId = UUID.randomUUID().toString();
        String corId = UUID.randomUUID().toString();
        AuditEntry auditEntry = new AuditEntry(
                txId, corId, normMac, "TrustManagerImpl",
                updated.getCurrentState(), updated.getCurrentState(),
                "TRUST_EVALUATED", updated.getPolicyVersion(),
                0, 0, 0L, "SUCCESS", System.currentTimeMillis()
        );
        auditService.logAudit(auditEntry);

        if (securityService != null) {
            Map<String, Object> payload = new HashMap<>();
            payload.put("trustScore", updated.getTrustScore());
            payload.put("behaviourScore", updated.getBehaviourScore());
            payload.put("riskScore", updated.getRiskScore());
            payload.put("trustTrend", updated.getBehaviourTrend());
            securityService.publish(new SecurityEvent(
                    SecurityEvent.Type.TRUST_SCORE_UPDATED, updated,
                    System.currentTimeMillis(), txId, corId, payload
            ));
        }
        return updated;
    }

    @Override
    public HostSecurityRecord recordViolation(String mac, String attackType, String severity, String details, float trustImpact) {
        if (mac == null || mac.trim().isEmpty()) {
            throw new IllegalArgumentException("MAC address cannot be null or empty");
        }
        if (attackType == null || attackType.trim().isEmpty()) {
            throw new IllegalArgumentException("Attack type cannot be null or empty");
        }
        if (Float.isNaN(trustImpact) || Float.isInfinite(trustImpact) || trustImpact < 0.0f) {
            throw new IllegalArgumentException("Trust impact must be a non-negative finite number");
        }

        String normMac = mac.trim().toUpperCase(Locale.ROOT);
        HostKey targetKey = resolveHostKey(normMac);
        if (targetKey == null) {
            log.warn("Host with MAC {} not found during recordViolation", normMac);
            return null;
        }

        HostSecurityRecord existing = storageService.getHost(targetKey);
        if (existing == null) {
            log.warn("Host record for key {} not found during recordViolation", targetKey);
            return null;
        }
        if (isProtectedHost(normMac, existing, targetKey)) {
            log.warn("[IMMUTABILITY-GUARD] Ignored recordViolation '{}' targeting protected asset {} ({})",
                    attackType, normMac, existing.getIp());
            return enforceProtectedGatewayTrust(targetKey, existing);
        }

        AttackRecord attack = new AttackRecord(attackType, severity, details != null ? details : "", trustImpact, System.currentTimeMillis());
        HostSecurityRecord finalRecord = null;
        for (int attempt = 0; attempt < 4; attempt++) {
            float newTrust = Math.max(0.0f, existing.getTrustScore() - trustImpact);
            HostSecurityRecord candidate = existing.withAttackEvaluation(
                    newTrust, existing.getBehaviourScore(), existing.getRiskScore(), attack);
            if (storageService.putHostIfVersionMatches(targetKey, candidate, existing.getVersion())) {
                finalRecord = candidate;
                break;
            }
            HostSecurityRecord reloaded = storageService.getHost(targetKey);
            if (reloaded == null) {
                return null;
            }
            if (reloaded.getVersion() == existing.getVersion()) {
                HostSecurityRecord updatedScores = storageService.updateTrust(
                        targetKey, newTrust, existing.getBehaviourScore(), existing.getRiskScore());
                if (updatedScores == null) {
                    return null;
                }
                HostSecurityRecord withAttack = updatedScores.withAttackRecord(attack);
                if (!storageService.putHostIfVersionMatches(targetKey, withAttack, updatedScores.getVersion())) {
                    storageService.putHost(targetKey, withAttack);
                }
                finalRecord = storageService.getHost(targetKey);
                if (finalRecord == null) {
                    finalRecord = withAttack;
                }
                break;
            }
            existing = reloaded;
        }
        if (finalRecord == null) {
            return null;
        }

        emitViolationAuditAndEvent(normMac, finalRecord, attackType, severity, details, trustImpact);
        return finalRecord;
    }

    @Override
    public boolean isSustainedBoundaryCrossing(HostSecurityRecord record, float threshold, boolean above) {
        if (record == null) return false;
        List<Float> recent = record.getLastTenTrustScores();
        if (recent == null || recent.size() < MIN_SUSTAINED_SAMPLES) return false;
        int start = recent.size() - MIN_SUSTAINED_SAMPLES;
        for (int i = start; i < recent.size(); i++) {
            float score = recent.get(i);
            if (above) {
                if (score <= (threshold + HYSTERESIS_MARGIN)) return false;
            } else {
                if (score >= (threshold - HYSTERESIS_MARGIN)) return false;
            }
        }
        return true;
    }

    @Override
    public HostSecurityRecord getHostRecord(String mac) {
        HostResolutionResult res = resolveHostIdentity(mac, null);
        return res.getStatus() == HostResolutionStatus.RESOLVED ? res.getHostRecord() : null;
    }

    @Override
    public HostResolutionResult resolveHostIdentity(String mac, String vlanId) {
        String canonMac = PredictionHistoryRepositoryImpl.canonicalizeValidMac(mac);
        if (canonMac == null) {
            return new HostResolutionResult(HostResolutionStatus.INVALID_MAC, null, null,
                    "Malformed, blank, zero, or broadcast MAC: " + mac);
        }
        if (storageService == null) {
            return new HostResolutionResult(HostResolutionStatus.MISSING, null, null, "SecurityStore unavailable");
        }

        String canonVlan = PredictionHistoryRepositoryImpl.canonicalizeVlanId(vlanId);
        if ("".equals(canonVlan)) {
            return new HostResolutionResult(HostResolutionStatus.INVALID_VLAN, null, null,
                    "Invalid vlanId format: " + vlanId);
        }

        // Explicit vlanId (including explicit "NONE"): strict lookup with ZERO fallback to VLAN-1 or other VLANs!
        if (canonVlan != null) {
            HostKey exactKey = HostKey.of(canonMac, canonVlan);
            HostSecurityRecord exactRec = storageService.getHost(exactKey);
            if (exactRec == null) {
                return new HostResolutionResult(HostResolutionStatus.MISSING, exactKey, null,
                        "Host resolution failed for " + exactKey);
            }
            return new HostResolutionResult(HostResolutionStatus.RESOLVED, exactKey, exactRec, null);
        }

        // Omitted vlanId: fail closed when > 1 distinct VLAN hosts exist for canonical MAC
        int matchCount = 0;
        List<HostSecurityRecord> allHosts = storageService.getAllHosts();
        if (allHosts != null) {
            for (HostSecurityRecord candidate : allHosts) {
                if (candidate != null && candidate.getMac() != null) {
                    String candCanon = candidate.getMac().trim().replace('-', ':').toUpperCase(Locale.ROOT);
                    if (canonMac.equals(candCanon)) {
                        matchCount++;
                        if (matchCount > 1) {
                            return new HostResolutionResult(HostResolutionStatus.AMBIGUOUS_MULTI_VLAN, null, null,
                                    "Ambiguous host MAC across multiple VLANs (>1) — vlanId required");
                        }
                    }
                }
            }
        }

        HostKey noneKey = HostKey.of(canonMac, "NONE");
        HostSecurityRecord noneRec = storageService.getHost(noneKey);
        if (noneRec != null) {
            return new HostResolutionResult(HostResolutionStatus.RESOLVED, noneKey, noneRec, null);
        }

        if (matchCount == 0) {
            return new HostResolutionResult(HostResolutionStatus.MISSING, null, null,
                    "Host resolution failed for MAC: " + canonMac);
        }

        if (hostService != null) {
            try {
                Set<Host> onosHosts = hostService.getHostsByMac(MacAddress.valueOf(canonMac));
                if (onosHosts != null) {
                    if (onosHosts.size() > 1) {
                        return new HostResolutionResult(HostResolutionStatus.AMBIGUOUS_MULTI_VLAN, null, null,
                                "Ambiguous host MAC in ONOS HostService — vlanId required");
                    }
                    if (onosHosts.size() == 1) {
                        Host h = onosHosts.iterator().next();
                        VlanId vid = h.vlan();
                        String vlanStr = (vid == null || vid.equals(VlanId.NONE)) ? "NONE" : vid.toString();
                        HostKey resolved = HostKey.of(canonMac, vlanStr);
                        HostSecurityRecord r = storageService.getHost(resolved);
                        if (r != null) {
                            return new HostResolutionResult(HostResolutionStatus.RESOLVED, resolved, r, null);
                        }
                    }
                }
            } catch (Exception ignored) {
            }
        }

        HostKey vlan1Key = HostKey.of(canonMac, "VLAN-1");
        HostSecurityRecord vlan1Rec = storageService.getHost(vlan1Key);
        if (vlan1Rec != null) {
            return new HostResolutionResult(HostResolutionStatus.RESOLVED, vlan1Key, vlan1Rec, null);
        }

        return new HostResolutionResult(HostResolutionStatus.MISSING, null, null,
                "Host resolution failed for MAC without explicit vlanId: " + canonMac);
    }

    private HostKey resolveHostKey(String normMac) {
        HostResolutionResult res = resolveHostIdentity(normMac, null);
        return res.getStatus() == HostResolutionStatus.RESOLVED ? res.getHostKey() : null;
    }

    @Override
    public HostSecurityRecord evaluatePredictionAndUpdateTrust(PredictionRecord recordWrapper) {
        return evaluateInternal(recordWrapper, false);
    }

    @Override
    public HostSecurityRecord evaluatePrediction(PredictionRecord recordWrapper, boolean restOrigin) {
        return evaluateInternal(recordWrapper, restOrigin);
    }

    private HostSecurityRecord evaluateInternal(PredictionRecord recordWrapper, boolean restOrigin) {
        if (recordWrapper == null || recordWrapper.getPrediction() == null || recordWrapper.getPrediction().getMac() == null) {
            return null;
        }
        PredictionRequestDto prediction = recordWrapper.getPrediction();
        if (!prediction.isFinal()) {
            recordWrapper.setStatus(PredictionStatus.PROCESSED);
            recordWrapper.setRejectionReason("Prediction not final");
            return null;
        }

        String canonMac = PredictionHistoryRepositoryImpl.canonicalizeValidMac(prediction.getMac());
        if (canonMac == null) {
            recordWrapper.setStatus(PredictionStatus.REJECTED);
            recordWrapper.setRejectionReason("Invalid or forbidden MAC address");
            return null;
        }

        boolean isAttackPrediction = prediction.getPredictedClass() > 0;
        String rawPredictionId = prediction.getPredictionId();
        String trimmedId = null;
        if (rawPredictionId != null) {
            trimmedId = PredictionHistoryRepositoryImpl.canonicalizePredictionId(rawPredictionId);
            if (trimmedId == null) {
                recordWrapper.setStatus(PredictionStatus.REJECTED);
                recordWrapper.setRejectionReason("Blank or malformed predictionId");
                return null;
            }
        } else if (isAttackPrediction || restOrigin) {
            recordWrapper.setStatus(PredictionStatus.REJECTED);
            recordWrapper.setRejectionReason("Missing predictionId for evaluation");
            return null;
        }

        HostResolutionResult resolved = resolveHostIdentity(canonMac, prediction.getVlanId());
        if (resolved.getStatus() == HostResolutionStatus.INVALID_VLAN
                || resolved.getStatus() == HostResolutionStatus.INVALID_MAC
                || resolved.getStatus() == HostResolutionStatus.AMBIGUOUS_MULTI_VLAN) {
            recordWrapper.setStatus(PredictionStatus.REJECTED);
            recordWrapper.setRejectionReason(resolved.getMessage());
            return null;
        }
        if (resolved.getStatus() != HostResolutionStatus.RESOLVED
                || resolved.getHostKey() == null || resolved.getHostRecord() == null) {
            recordWrapper.setStatus(PredictionStatus.FAILED);
            recordWrapper.setRejectionReason(resolved.getMessage() != null ? resolved.getMessage() : "Host not found");
            return null;
        }

        HostKey targetKey = resolved.getHostKey();
        HostSecurityRecord record = resolved.getHostRecord();

        if (isProtectedHost(canonMac, record, targetKey)) {
            HostSecurityRecord healed = enforceProtectedGatewayTrust(targetKey, record);
            float pinnedTrust = healed != null ? healed.getTrustScore() : 100.0f;
            recordWrapper.setTrustPenalty(0.0f);
            recordWrapper.setTrustRecovery(0.0f);
            recordWrapper.setFinalTrust(pinnedTrust);
            recordWrapper.setStatus(PredictionStatus.REJECTED);
            recordWrapper.setRejectionReason("Protected infrastructure gateway is permanently exempt at trust 100.0");
            publishShadowTelemetry(prediction, targetKey, pinnedTrust, 0.0f, 0.0f, pinnedTrust);
            return healed;
        }

        if (recordWrapper.getStatus() == PredictionStatus.TRUST_UPDATED
                || recordWrapper.getStatus() == PredictionStatus.DUPLICATE) {
            recordWrapper.setFinalTrust(record.getTrustScore());
            recordWrapper.setRejectionReason("Duplicate prediction ignored");
            return record;
        }

        final boolean distributedReady = (predictionHistoryRepo != null && predictionHistoryRepo.isDistributedReady());
        if (distributedReady && trimmedId != null) {
            return evaluateDistributedInternal(recordWrapper, prediction, targetKey, record, trimmedId, restOrigin);
        }
        return evaluateLegacySingleJvmInternal(recordWrapper, prediction, canonMac, targetKey, record, trimmedId, isAttackPrediction);
    }

    private HostSecurityRecord evaluateDistributedInternal(PredictionRecord recordWrapper,
                                                             PredictionRequestDto prediction,
                                                             HostKey targetKey,
                                                             HostSecurityRecord initialHost,
                                                             String trimmedId,
                                                             boolean restOrigin) {
        String predKey = PredictionHistoryRepositoryImpl.buildPredKey(targetKey, trimmedId);
        String markerKey = PredictionHistoryRepositoryImpl.buildMarkerKey(predKey);
        String fenceKey = PredictionHistoryRepositoryImpl.buildFenceKey(predKey);
        String collectorId = prediction.getCollectorId();
        Long sequenceNumber = prediction.getSequenceNumber();

        PredictionHistoryRepository.ReconcileOrClaimOutcome claimOutcome;
        try {
            claimOutcome = predictionHistoryRepo.tryClaimPrediction(
                    targetKey, initialHost, trimmedId, collectorId, sequenceNumber, !restOrigin);
        } catch (PredictionHistoryRepository.ClaimCapacityExhaustedException capEx) {
            recordWrapper.setStatus(PredictionStatus.SERVICE_UNAVAILABLE);
            recordWrapper.setRejectionReason("CAPACITY_EXHAUSTED: " + capEx.getMessage());
            return null;
        } catch (PredictionHistoryRepository.ClockUnavailableException
                 | PredictionHistoryRepository.MarkerIntegrityException
                 | PredictionHistoryRepository.DistributedStorageUnavailableException ex) {
            recordWrapper.setStatus(PredictionStatus.SERVICE_UNAVAILABLE);
            recordWrapper.setRejectionReason(ex.getMessage());
            return null;
        }

        if (claimOutcome.getAction() != PredictionHistoryRepository.ClaimOutcomeAction.CLAIMED_FRESH
                && claimOutcome.getAction() != PredictionHistoryRepository.ClaimOutcomeAction.CLAIMED_TAKEOVER_R7) {
            switch (claimOutcome.getAction()) {
                case CONFLICT_APPLIED:
                    if (claimOutcome.getReconciledTrust() != null) {
                        recordWrapper.setFinalTrust(claimOutcome.getReconciledTrust());
                    } else {
                        recordWrapper.setFinalTrust(initialHost.getTrustScore());
                    }
                    if (restOrigin) {
                        recordWrapper.setStatus(PredictionStatus.CONFLICT_APPLIED);
                        recordWrapper.setRejectionReason(claimOutcome.getReason());
                        return null;
                    }
                    recordWrapper.setStatus(PredictionStatus.DUPLICATE);
                    recordWrapper.setRejectionReason("Duplicate prediction ignored");
                    HostSecurityRecord latestApplied = storageService.getHost(targetKey);
                    return latestApplied != null ? latestApplied : initialHost;
                case CONFLICT_IN_PROGRESS:
                    if (!restOrigin) {
                        InFlightPredictionClaim existingLocal = inFlightPredictions.get(predKey);
                        if (existingLocal != null) {
                            return awaitConcurrentClaim(existingLocal, trimmedId, targetKey.getMacAddress(), recordWrapper);
                        }
                    }
                    recordWrapper.setStatus(restOrigin ? PredictionStatus.CONFLICT_IN_PROGRESS : PredictionStatus.TIMED_OUT);
                    recordWrapper.setRejectionReason(claimOutcome.getReason());
                    return null;
                case CONFLICT_REJECTED:
                    recordWrapper.setStatus(restOrigin ? PredictionStatus.CONFLICT_REJECTED : PredictionStatus.REJECTED);
                    recordWrapper.setRejectionReason(claimOutcome.getReason());
                    return null;
                case CONFLICT_SEQUENCE_APPLIED:
                case CONFLICT_SEQUENCE_IN_PROGRESS:
                    recordWrapper.setStatus(PredictionStatus.CONFLICT_SEQUENCE);
                    recordWrapper.setRejectionReason(claimOutcome.getReason());
                    return null;
                case CAPACITY_EXHAUSTED:
                    recordWrapper.setStatus(PredictionStatus.SERVICE_UNAVAILABLE);
                    recordWrapper.setRejectionReason("CAPACITY_EXHAUSTED: " + claimOutcome.getReason());
                    return null;
                default:
                    recordWrapper.setStatus(PredictionStatus.SERVICE_UNAVAILABLE);
                    recordWrapper.setRejectionReason(claimOutcome.getReason());
                    return null;
            }
        }

        PredictionClaimLease claim = claimOutcome.getClaim();
        String claimToken = claim.getClaimToken();
        long fencingEpoch = claim.getFencingEpoch();
        String ownerNodeId = claim.getOwnerNodeId();

        InFlightPredictionClaim localClaim = new InFlightPredictionClaim();
        inFlightPredictions.putIfAbsent(predKey, localClaim);
        HostSecurityRecord committedHost = null;

        try {
            HostSecurityRecord currentHost = storageService.getHost(targetKey);
            if (currentHost == null) {
                predictionHistoryRepo.releaseTransientPredictionClaimIfUnapplied(
                        targetKey, trimmedId, collectorId, sequenceNumber, claimToken, fencingEpoch, null);
                recordWrapper.setStatus(PredictionStatus.FAILED);
                recordWrapper.setRejectionReason("Host record vanished");
                return null;
            }

            // Outside-callback pruning + HARD_MAX_RETAINED_PREDICTION_MARKERS = 1024 ceiling enforcement
            int prunedCount = 0;
            if (currentHost.countRetainedPredictionMarkers() >= PredictionClaimLease.SOFT_CONFIRMED_MARKER_TARGET) {
                Set<String> prunable = predictionHistoryRepo.selectPrunableMarkerKeys(targetKey, currentHost.getAppliedMutations());
                if (prunable != null && !prunable.isEmpty()) {
                    HostSecurityRecord pruned = currentHost.withPrunedPredictionMarkers(prunable);
                    if (pruned != currentHost && storageService.putHostIfVersionMatches(targetKey, pruned, currentHost.getVersion())) {
                        prunedCount = prunable.size();
                        currentHost = pruned;
                    } else {
                        HostSecurityRecord reloaded = storageService.getHost(targetKey);
                        if (reloaded != null) {
                            currentHost = reloaded;
                        }
                    }
                }
            }
            if (currentHost.countRetainedPredictionMarkers() >= PredictionClaimLease.HARD_MAX_RETAINED_PREDICTION_MARKERS) {
                predictionHistoryRepo.releaseTransientPredictionClaimIfUnapplied(
                        targetKey, trimmedId, collectorId, sequenceNumber, claimToken, fencingEpoch, currentHost);
                recordWrapper.setStatus(PredictionStatus.SERVICE_UNAVAILABLE);
                recordWrapper.setRejectionReason(prunedCount == 0
                        ? "RECONCILIATION_BACKLOG: Retained markers >= 1024 (unprunable backlog)"
                        : "HIGH_VOLUME_MARKER_BACKPRESSURE: Retained markers >= 1024");
                return null;
            }

            // Expired-lease takeover preemption fence BEFORE evaluation (R7 ONLY)
            if (claimOutcome.getAction() == PredictionHistoryRepository.ClaimOutcomeAction.CLAIMED_TAKEOVER_R7) {
                HostSecurityRecord fenced = fenceHostForTakeover(targetKey, currentHost, fenceKey, fencingEpoch, ownerNodeId);
                if (fenced == null) {
                    HostSecurityRecord reloaded = storageService.getHost(targetKey);
                    predictionHistoryRepo.releaseTransientPredictionClaimIfUnapplied(
                            targetKey, trimmedId, collectorId, sequenceNumber, claimToken, fencingEpoch, reloaded);
                    recordWrapper.setStatus(restOrigin ? PredictionStatus.CONFLICT_IN_PROGRESS : PredictionStatus.FAILED);
                    recordWrapper.setRejectionReason("Preemption fence failed due to higher epoch or concurrent commit");
                    return null;
                }
                currentHost = fenced;
            }

            PredictionHistoryRepository.ClockSnapshot commitClock;
            try {
                commitClock = predictionHistoryRepo.currentClockSnapshot();
            } catch (Exception ce) {
                predictionHistoryRepo.releaseTransientPredictionClaimIfUnapplied(
                        targetKey, trimmedId, collectorId, sequenceNumber, claimToken, fencingEpoch, currentHost);
                recordWrapper.setStatus(PredictionStatus.SERVICE_UNAVAILABLE);
                recordWrapper.setRejectionReason("ClusterConsensusClock unavailable prior to host CAS commit");
                return null;
            }

            boolean isAttackClass = prediction.getPredictedClass() > 0;
            double delta = evaluationPolicy.evaluateTrustDelta(prediction);
            boolean isAttackPrediction = isAttackClass && delta < 0.0;
            if (commandBus != null && !commandBus.isHydrated()) {
                commandBus.reconcileOverridesFromStore();
            }
            boolean hydrationIncomplete = commandBus != null && !commandBus.isHydrated();
            boolean verificationPending = commandBus != null && commandBus.isEnforcementVerificationPending(targetKey.getMacAddress());
            boolean hardManualOverrideActive = (commandBus != null && commandBus.hasActiveManualOverride(targetKey.getMacAddress()))
                    || currentHost.hasDurableManualOverride();
            boolean manualRestrictionActive = hydrationIncomplete
                    || verificationPending
                    || hardManualOverrideActive
                    || currentHost.getCurrentState() == SecurityState.OFFLINE;
            double recovery = (isAttackClass || delta < 0 || manualRestrictionActive)
                    ? 0.0
                    : recoveryPolicy.calculateRecovery(currentHost);
            float severityWeight = (isAttackPrediction && attackSeverityPolicy != null)
                    ? (float) attackSeverityPolicy.severityWeight(prediction.getPredictedClass())
                    : 0.0f;
            float rawPenaltyAmount = (delta < 0) ? (float) -delta : 0.0f;
            float penaltyAmount = hardManualOverrideActive ? 0.0f : rawPenaltyAmount;

            recordWrapper.setTrustPenalty(penaltyAmount);
            recordWrapper.setTrustRecovery((float) recovery);
            recordWrapper.setSeverityWeight(severityWeight);
            recordWrapper.setConfidence((float) prediction.getConfidence());
            recordWrapper.setAnomalyScore((float) prediction.getAnomalyScore());

            String attackType = null;
            String attackSeverity = "HIGH";
            String reasonStr;
            AttackRecord attack = null;
            if (isAttackPrediction) {
                attackType = prediction.getPrediction() != null ? prediction.getPrediction() : "ATTACK_CLASS_" + prediction.getPredictedClass();
                boolean isValidatedCritical = severityWeight >= CRITICAL_SEVERITY_WEIGHT_THRESHOLD
                        && prediction.getConfidence() >= CRITICAL_CONFIDENCE_THRESHOLD;
                attackSeverity = isValidatedCritical ? "CRITICAL"
                        : ((severityWeight >= 0.60f || prediction.getConfidence() >= CRITICAL_CONFIDENCE_THRESHOLD) ? "HIGH" : "MEDIUM");
                reasonStr = hardManualOverrideActive
                        ? String.format("%s (Conf: %.2f) -> Evidence recorded | Trust pinned by active manual override (rawPenalty=%.2f)",
                                attackType, prediction.getConfidence(), rawPenaltyAmount)
                        : String.format("%s (Conf: %.2f) -> Penalty: %.2f | Recovery: %.2f",
                                attackType, prediction.getConfidence(), penaltyAmount, (float) recovery);
                attack = new AttackRecord(attackType, attackSeverity, reasonStr, penaltyAmount, System.currentTimeMillis());
            } else if (isAttackClass) {
                attackType = prediction.getPrediction() != null ? prediction.getPrediction() : "ATTACK_CLASS_" + prediction.getPredictedClass();
                reasonStr = String.format("Low-confidence %s gated (Conf: %.2f)", attackType, prediction.getConfidence());
            } else {
                reasonStr = hardManualOverrideActive
                        ? "Trust pinned by active manual override"
                        : (delta < 0 ? "Anomalous traffic" : (recovery > 0.0 ? String.format("Benign recovery +%.2f", (float) recovery) : "Benign traffic"));
            }
            recordWrapper.setReason(reasonStr);

            PredictionClaimLease.DurablePredictionMarker committedMarker = null;
            HostSecurityRecord base = currentHost;
            for (int attempt = 0; attempt < 4; attempt++) {
                if (base.hasAppliedMutation(markerKey)) {
                    // Another node already committed Host CAS -> reconcile cleanly without double penalty!
                    predictionHistoryRepo.releaseTransientPredictionClaimIfUnapplied(
                            targetKey, trimmedId, collectorId, sequenceNumber, claimToken, fencingEpoch, base);
                    recordWrapper.setFinalTrust(base.getTrustScore());
                    recordWrapper.setStatus(restOrigin ? PredictionStatus.CONFLICT_APPLIED : PredictionStatus.DUPLICATE);
                    recordWrapper.setRejectionReason("Already APPLIED on concurrent node");
                    return restOrigin ? null : base;
                }
                if (base.getHighestFencingToken() > fencingEpoch) {
                    predictionHistoryRepo.releaseTransientPredictionClaimIfUnapplied(
                            targetKey, trimmedId, collectorId, sequenceNumber, claimToken, fencingEpoch, base);
                    recordWrapper.setStatus(restOrigin ? PredictionStatus.CONFLICT_IN_PROGRESS : PredictionStatus.FAILED);
                    recordWrapper.setRejectionReason("Fenced by newer epoch takeover");
                    return null;
                }

                float baseTrust = base.getTrustScore();
                // R21: Re-check hard manual override against the latest CAS record so a concurrent
                // manual ISOLATE (40.0) or BLOCK (20.0) pins trust/behaviour/risk while keeping evidence.
                boolean lockedOnBase = hardManualOverrideActive
                        || (commandBus != null && commandBus.hasActiveManualOverride(targetKey.getMacAddress()))
                        || base.hasDurableManualOverride();
                double effectiveAdjustment = lockedOnBase ? 0.0 : (isAttackClass ? delta : (delta + recovery));
                float targetTrust = lockedOnBase
                        ? baseTrust
                        : (float) Math.max(0.0, Math.min(100.0, baseTrust + effectiveAdjustment));
                float targetBehaviour = (delta < 0 && !lockedOnBase)
                        ? (float) Math.max(0.0, base.getBehaviourScore() + delta)
                        : base.getBehaviourScore();
                float targetRisk = (delta < 0 && !lockedOnBase)
                        ? (float) Math.min(100.0, base.getRiskScore() - delta)
                        : base.getRiskScore();
                boolean shouldUpdateScores = !lockedOnBase && (isAttackPrediction
                        || Float.compare(targetTrust, baseTrust) != 0
                        || Float.compare(targetBehaviour, base.getBehaviourScore()) != 0
                        || Float.compare(targetRisk, base.getRiskScore()) != 0);

                long recordTs = prediction.getTimestamp() != null ? prediction.getTimestamp() : System.currentTimeMillis();
                PredictionClaimLease.DurablePredictionMarker marker = new PredictionClaimLease.DurablePredictionMarker(
                        predKey,
                        targetKey.getMacAddress(),
                        targetKey.getVlanId(),
                        trimmedId,
                        collectorId != null ? collectorId.trim() : null,
                        sequenceNumber,
                        fencingEpoch,
                        claimToken,
                        prediction.getPredictedClass(),
                        prediction.getConfidence(),
                        severityWeight,
                        baseTrust,
                        targetTrust,
                        commitClock.getConsensusEpochMs(),
                        commitClock.getCommittedLogicalTick(),
                        recordTs
                );
                byte[] markerBytes = marker.encodeSignedBytes(json);

                HostSecurityRecord candidate = base.withFencedPredictionMutation(
                        targetTrust, targetBehaviour, targetRisk,
                        attack, shouldUpdateScores, markerKey, markerBytes, fencingEpoch, ownerNodeId);

                if (storageService.putHostIfVersionMatches(targetKey, candidate, base.getVersion())) {
                    committedHost = candidate;
                    committedMarker = marker;
                    break;
                }

                HostSecurityRecord reloaded = storageService.getHost(targetKey);
                if (reloaded == null || reloaded.getVersion() == base.getVersion()) {
                    // Strictly single-CAS: zero non-CAS putHost() fallback!
                    predictionHistoryRepo.releaseTransientPredictionClaimIfUnapplied(
                            targetKey, trimmedId, collectorId, sequenceNumber, claimToken, fencingEpoch, reloaded);
                    if (reloaded == null) {
                        recordWrapper.setStatus(PredictionStatus.FAILED);
                        recordWrapper.setRejectionReason("Host record vanished");
                    } else {
                        recordWrapper.setStatus(PredictionStatus.SERVICE_UNAVAILABLE);
                        recordWrapper.setRejectionReason("Host CAS failed atomically (no non-CAS fallback)");
                    }
                    return null;
                }
                base = reloaded;
            }

            if (committedHost == null || committedMarker == null) {
                HostSecurityRecord latest = storageService.getHost(targetKey);
                predictionHistoryRepo.releaseTransientPredictionClaimIfUnapplied(
                        targetKey, trimmedId, collectorId, sequenceNumber, claimToken, fencingEpoch, latest);
                recordWrapper.setStatus(PredictionStatus.FAILED);
                recordWrapper.setRejectionReason("Host CAS retries exhausted");
                return null;
            }

            recordWrapper.setFinalTrust(committedHost.getTrustScore());
            recordWrapper.setStatus(PredictionStatus.TRUST_UPDATED);
            processedPredictionIds.add(predKey);

            // Commit historyMap + claim maps BEFORE publishing SecurityEvents so PolicyEngineImpl's
            // emergency critical-attack hysteresis bypass sees the persisted TRUST_UPDATED prediction.
            try {
                predictionHistoryRepo.completePredictionClaim(
                        targetKey, committedMarker, claimToken, fencingEpoch, reasonStr, recordWrapper);
            } catch (Exception completeErr) {
                // Host CAS + durable "pred:" marker ALREADY committed; forward recovery R1/R2 heals claim maps cleanly!
                log.warn("Post-Host-CAS claim completion deferred for {}: {}", predKey, completeErr.getMessage());
            }

            if (isAttackPrediction) {
                emitViolationAuditAndEvent(targetKey.getMacAddress(), committedHost, attackType, attackSeverity, reasonStr, penaltyAmount);
            } else if (!isAttackClass && Float.compare(committedHost.getTrustScore(), initialHost.getTrustScore()) != 0) {
                emitTrustUpdatedAuditAndEvent(targetKey.getMacAddress(), committedHost, initialHost.getTrustScore(), (float) recovery, reasonStr);
            }

            publishShadowTelemetry(prediction, targetKey, initialHost.getTrustScore(), penaltyAmount, (float) recovery, committedHost.getTrustScore());
            return committedHost;
        } catch (PredictionHistoryRepository.DistributedStorageUnavailableException storageEx) {
            HostSecurityRecord latest = storageService != null ? storageService.getHost(targetKey) : null;
            try {
                predictionHistoryRepo.releaseTransientPredictionClaimIfUnapplied(
                        targetKey, trimmedId, collectorId, sequenceNumber, claimToken, fencingEpoch, latest);
            } catch (Exception ignored) {
            }
            recordWrapper.setStatus(PredictionStatus.SERVICE_UNAVAILABLE);
            recordWrapper.setRejectionReason(storageEx.getMessage());
            return null;
        } catch (Exception unexpected) {
            log.error("Unexpected failure evaluating distributed prediction {}: {}", predKey, unexpected.getMessage());
            HostSecurityRecord latest = storageService != null ? storageService.getHost(targetKey) : null;
            try {
                predictionHistoryRepo.releaseTransientPredictionClaimIfUnapplied(
                        targetKey, trimmedId, collectorId, sequenceNumber, claimToken, fencingEpoch, latest);
            } catch (Exception ignored) {
            }
            recordWrapper.setStatus(PredictionStatus.FAILED);
            recordWrapper.setRejectionReason("Failed to persist trust evaluation: " + unexpected.getMessage());
            return null;
        } finally {
            localClaim.completion.complete(committedHost);
            inFlightPredictions.remove(predKey, localClaim);
        }
    }

    private HostSecurityRecord fenceHostForTakeover(HostKey targetKey, HostSecurityRecord base,
                                                    String fenceKey, long fencingEpoch, String ownerNodeId) {
        HostSecurityRecord cur = base;
        for (int attempt = 0; attempt < 4; attempt++) {
            if (cur == null || cur.getHighestFencingToken() > fencingEpoch) {
                return null;
            }
            HostSecurityRecord candidate = cur.withPreemptionFence(fenceKey, fencingEpoch, ownerNodeId);
            if (storageService.putHostIfVersionMatches(targetKey, candidate, cur.getVersion())) {
                return candidate;
            }
            HostSecurityRecord reloaded = storageService.getHost(targetKey);
            if (reloaded == null || reloaded.getVersion() == cur.getVersion()) {
                return null;
            }
            cur = reloaded;
        }
        return null;
    }

    // Legacy single-JVM unactivated repository fallback for Phase1TrustAndPolicyRemediationTest / Phase7RegressionTest
    private HostSecurityRecord evaluateLegacySingleJvmInternal(PredictionRecord recordWrapper,
                                                               PredictionRequestDto prediction,
                                                               String normMac,
                                                               HostKey targetKey,
                                                               HostSecurityRecord record,
                                                               String trimmedId,
                                                               boolean isAttackPrediction) {
        final String claimKey = (trimmedId != null) ? (normMac + "|" + trimmedId) : null;
        InFlightPredictionClaim myClaim = null;
        if (claimKey != null) {
            if (isPredictionAlreadyProcessedLegacy(claimKey, trimmedId, normMac, recordWrapper)) {
                recordWrapper.setFinalTrust(record.getTrustScore());
                recordWrapper.setStatus(PredictionStatus.DUPLICATE);
                recordWrapper.setRejectionReason("Duplicate prediction ignored");
                return record;
            }
            myClaim = new InFlightPredictionClaim();
            InFlightPredictionClaim existingClaim = inFlightPredictions.putIfAbsent(claimKey, myClaim);
            if (existingClaim != null) {
                return awaitConcurrentClaim(existingClaim, trimmedId, normMac, recordWrapper);
            }
        }

        HostSecurityRecord updated = null;
        try {
            if (claimKey != null) {
                HostSecurityRecord latestHost = storageService.getHost(targetKey);
                if (latestHost == null) {
                    recordWrapper.setStatus(PredictionStatus.FAILED);
                    recordWrapper.setRejectionReason("Host record vanished");
                    return null;
                }
                record = latestHost;
                if (isPredictionAlreadyProcessedLegacy(claimKey, trimmedId, normMac, recordWrapper)) {
                    recordWrapper.setFinalTrust(record.getTrustScore());
                    recordWrapper.setStatus(PredictionStatus.DUPLICATE);
                    recordWrapper.setRejectionReason("Duplicate prediction ignored");
                    updated = record;
                    return record;
                }
            }

            double delta = evaluationPolicy.evaluateTrustDelta(prediction);
            if (commandBus != null && !commandBus.isHydrated()) {
                commandBus.reconcileOverridesFromStore();
            }
            boolean hydrationIncomplete = commandBus != null && !commandBus.isHydrated();
            boolean verificationPending = commandBus != null && commandBus.isEnforcementVerificationPending(normMac);
            boolean hardManualOverrideActive = (commandBus != null && commandBus.hasActiveManualOverride(normMac))
                    || record.hasDurableManualOverride();
            boolean manualRestrictionActive = hydrationIncomplete
                    || verificationPending
                    || hardManualOverrideActive
                    || record.getCurrentState() == SecurityState.OFFLINE;
            double recovery = (isAttackPrediction || delta < 0 || manualRestrictionActive)
                    ? 0.0
                    : recoveryPolicy.calculateRecovery(record);
            float severityWeight = (isAttackPrediction && attackSeverityPolicy != null)
                    ? (float) attackSeverityPolicy.severityWeight(prediction.getPredictedClass())
                    : 0.0f;

            float currentTrust = record.getTrustScore();
            float computedNewTrust = hardManualOverrideActive
                    ? currentTrust
                    : (float) Math.max(0.0, Math.min(100.0, currentTrust + delta + recovery));
            float newBehaviour = (delta < 0 && !hardManualOverrideActive)
                    ? (float) Math.max(0.0, record.getBehaviourScore() + delta)
                    : record.getBehaviourScore();
            float newRisk = (delta < 0 && !hardManualOverrideActive)
                    ? (float) Math.min(100.0, record.getRiskScore() - delta)
                    : record.getRiskScore();
            float rawPenaltyAmount = (delta < 0) ? (float) -delta : 0.0f;
            float penaltyAmount = hardManualOverrideActive ? 0.0f : rawPenaltyAmount;

            recordWrapper.setTrustPenalty(penaltyAmount);
            recordWrapper.setTrustRecovery((float) recovery);
            recordWrapper.setSeverityWeight(severityWeight);
            recordWrapper.setConfidence((float) prediction.getConfidence());
            recordWrapper.setAnomalyScore((float) prediction.getAnomalyScore());
            recordWrapper.setFinalTrust(computedNewTrust);
            recordWrapper.setStatus(PredictionStatus.PROCESSED);

            String attackType = null;
            String attackSeverity = "HIGH";
            String reasonStr = null;

            if (isAttackPrediction) {
                attackType = prediction.getPrediction() != null ? prediction.getPrediction() : "ATTACK_CLASS_" + prediction.getPredictedClass();
                boolean isValidatedCritical = severityWeight >= CRITICAL_SEVERITY_WEIGHT_THRESHOLD
                        && prediction.getConfidence() >= CRITICAL_CONFIDENCE_THRESHOLD;
                attackSeverity = isValidatedCritical ? "CRITICAL"
                        : ((severityWeight >= 0.60f || prediction.getConfidence() >= CRITICAL_CONFIDENCE_THRESHOLD) ? "HIGH" : "MEDIUM");
                reasonStr = hardManualOverrideActive
                        ? String.format("%s (Conf: %.2f) -> Evidence recorded | Trust pinned by active manual override (rawPenalty=%.2f)",
                                attackType, prediction.getConfidence(), rawPenaltyAmount)
                        : String.format("%s (Conf: %.2f) -> Penalty: %.2f | Recovery: %.2f",
                                attackType, prediction.getConfidence(), penaltyAmount, (float) recovery);
                recordWrapper.setReason(reasonStr);

                AttackRecord attack = new AttackRecord(attackType, attackSeverity, reasonStr, penaltyAmount, System.currentTimeMillis());
                HostSecurityRecord base = record;
                for (int attempt = 0; attempt < 4; attempt++) {
                    boolean lockedOnBase = hardManualOverrideActive
                            || (commandBus != null && commandBus.hasActiveManualOverride(normMac))
                            || base.hasDurableManualOverride();
                    float targetTrust = lockedOnBase
                            ? base.getTrustScore()
                            : (float) Math.max(0.0, Math.min(100.0, base.getTrustScore() + delta));
                    float targetBehaviour = (delta < 0 && !lockedOnBase)
                            ? (float) Math.max(0.0, base.getBehaviourScore() + delta)
                            : base.getBehaviourScore();
                    float targetRisk = (delta < 0 && !lockedOnBase)
                            ? (float) Math.min(100.0, base.getRiskScore() - delta)
                            : base.getRiskScore();

                    HostSecurityRecord candidate = base.withAttackEvaluation(targetTrust, targetBehaviour, targetRisk, attack);
                    if (storageService.putHostIfVersionMatches(targetKey, candidate, base.getVersion())) {
                        updated = candidate;
                        break;
                    }
                    HostSecurityRecord reloaded = storageService.getHost(targetKey);
                    if (reloaded == null || reloaded.getVersion() == base.getVersion()) {
                        break;
                    }
                    base = reloaded;
                }
            } else if (Float.compare(computedNewTrust, currentTrust) == 0
                    && Float.compare(newBehaviour, record.getBehaviourScore()) == 0
                    && Float.compare(newRisk, record.getRiskScore()) == 0) {
                updated = record;
                recordWrapper.setReason(hardManualOverrideActive ? "Trust pinned by active manual override" : "Benign traffic");
            } else {
                updated = updateScores(normMac, computedNewTrust, newBehaviour, newRisk);
                recordWrapper.setReason(delta < 0 ? "Anomalous traffic" : "Benign traffic");
            }

            float finalPersistedTrust = updated != null ? updated.getTrustScore() : computedNewTrust;
            recordWrapper.setFinalTrust(finalPersistedTrust);

            if (updated != null) {
                recordWrapper.setStatus(PredictionStatus.TRUST_UPDATED);
                if (claimKey != null) {
                    processedPredictionIds.add(claimKey);
                }
                if (isAttackPrediction) {
                    emitViolationAuditAndEvent(normMac, updated, attackType, attackSeverity, reasonStr, penaltyAmount);
                }
            } else {
                recordWrapper.setStatus(PredictionStatus.FAILED);
                recordWrapper.setRejectionReason("Failed to persist trust evaluation");
            }

            publishShadowTelemetry(prediction, targetKey, currentTrust, penaltyAmount, (float) recovery, finalPersistedTrust);
            return updated;
        } finally {
            if (myClaim != null && claimKey != null) {
                myClaim.completion.complete(updated);
                inFlightPredictions.remove(claimKey, myClaim);
            }
        }
    }

    private void publishShadowTelemetry(PredictionRequestDto prediction, HostKey hostKey,
                                        float currentTrust, float penaltyAmount,
                                        float recovery, float finalPersistedTrust) {
        if (shadowValidatorService == null) {
            return;
        }
        try {
            boolean isProtected = isProtectedHost(hostKey.getMacAddress(), null, hostKey);
            org.sdnsentinel.security.model.Policy policy = SHADOW_POLICY_CATALOG.getPolicyForTrustScore(finalPersistedTrust, isProtected);
            String flowIdStr = prediction.getFlowId();
            if (flowIdStr != null && flowIdStr.contains("-") && flowIdStr.contains(":")) {
                String[] parts = flowIdStr.split("-");
                if (parts.length == 3) {
                    String[] srcParts = parts[0].split(":");
                    String[] dstParts = parts[1].split(":");
                    int protocol = Integer.parseInt(parts[2]);
                    org.sdnsentinel.security.validation.FlowCorrelationKey key = new org.sdnsentinel.security.validation.FlowCorrelationKey(
                            srcParts[0], dstParts[0], Integer.parseInt(srcParts[1]), Integer.parseInt(dstParts[1]),
                            protocol, prediction.getTimestamp() != null ? prediction.getTimestamp() : System.currentTimeMillis()
                    );
                    shadowValidatorService.submitTelemetryEvent(new org.sdnsentinel.security.event.TelemetryPredictionEvent(
                            key, prediction.getFeatures(), prediction.getPredictedClass(),
                            prediction.getConfidence(), prediction.getAnomalyScore(),
                            prediction.getModelVersion() != null ? prediction.getModelVersion() : "N/A",
                            prediction.getFeatureSchema() != null ? prediction.getFeatureSchema() : "N/A",
                            prediction.getPredictionSchema() != null ? prediction.getPredictionSchema() : "N/A",
                            currentTrust, penaltyAmount, recovery, finalPersistedTrust,
                            policy.getPolicyId(), 0L
                    ));
                }
            }
        } catch (Exception e) {
            log.warn("Failed to publish TelemetryPredictionEvent to ShadowValidator: {}", e.getMessage());
        }
    }

    private HostSecurityRecord awaitConcurrentClaim(
            InFlightPredictionClaim existingClaim,
            String trimmedId,
            String normMac,
            PredictionRecord recordWrapper) {
        try {
            HostSecurityRecord leaderResult = existingClaim.completion.get(inFlightClaimTimeoutMs, TimeUnit.MILLISECONDS);
            if (leaderResult != null) {
                recordWrapper.setFinalTrust(leaderResult.getTrustScore());
                recordWrapper.setStatus(PredictionStatus.DUPLICATE);
                recordWrapper.setRejectionReason("Concurrent duplicate prediction ignored");
                return leaderResult;
            }
            recordWrapper.setStatus(PredictionStatus.FAILED);
            recordWrapper.setRejectionReason("Concurrent prediction claim did not commit");
            return null;
        } catch (java.util.concurrent.TimeoutException te) {
            recordWrapper.setStatus(PredictionStatus.TIMED_OUT);
            recordWrapper.setRejectionReason("Timed out waiting for in-flight prediction claim");
            return null;
        } catch (InterruptedException ie) {
            Thread.currentThread().interrupt();
            recordWrapper.setStatus(PredictionStatus.TIMED_OUT);
            recordWrapper.setRejectionReason("Interrupted waiting for in-flight prediction claim");
            return null;
        } catch (Exception e) {
            recordWrapper.setStatus(PredictionStatus.FAILED);
            recordWrapper.setRejectionReason("Concurrent prediction claim did not commit");
            return null;
        }
    }

    private boolean isPredictionAlreadyProcessedLegacy(String claimKey, String trimmedId, String normMac,
                                                       PredictionRecord currentWrapper) {
        if (trimmedId == null || trimmedId.isEmpty() || claimKey == null) {
            return false;
        }
        if (processedPredictionIds.contains(claimKey)) {
            return true;
        }
        if (predictionHistoryRepo != null) {
            List<PredictionRecord> history = predictionHistoryRepo.getByMac(normMac);
            if (history != null) {
                for (PredictionRecord existing : history) {
                    if (existing == null || existing == currentWrapper || existing.getPrediction() == null) {
                        continue;
                    }
                    if (trimmedId.equals(existing.getPrediction().getPredictionId())
                            && PredictionHistoryRepository.isCommittedStatus(existing.getStatus())) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    private void emitViolationAuditAndEvent(String normMac, HostSecurityRecord finalRecord,
                                            String attackType, String severity, String details, float trustImpact) {
        String txId = UUID.randomUUID().toString();
        String corId = UUID.randomUUID().toString();
        auditService.logAudit(new AuditEntry(
                txId, corId, normMac, "TrustManagerImpl",
                finalRecord.getCurrentState(), finalRecord.getCurrentState(),
                "VIOLATION_RECORDED", finalRecord.getPolicyVersion(),
                0, 0, 0L, "VIOLATION: " + attackType, System.currentTimeMillis()
        ));
        if (securityService != null) {
            Map<String, Object> payload = new HashMap<>();
            payload.put("attackType", attackType);
            payload.put("severity", severity);
            payload.put("details", details != null ? details : "");
            payload.put("trustImpact", trustImpact);
            payload.put("newTrustScore", finalRecord.getTrustScore());
            payload.put("trustScore", finalRecord.getTrustScore());
            payload.put("behaviourScore", finalRecord.getBehaviourScore());
            payload.put("riskScore", finalRecord.getRiskScore());
            payload.put("trustTrend", finalRecord.getBehaviourTrend());
            securityService.publish(new SecurityEvent(
                    SecurityEvent.Type.VIOLATION_DETECTED, finalRecord,
                    System.currentTimeMillis(), txId, corId, payload
            ));
        }
    }

    private void emitTrustUpdatedAuditAndEvent(String normMac, HostSecurityRecord finalRecord,
                                              float oldTrustScore, float recoveryAmount, String details) {
        String txId = UUID.randomUUID().toString();
        String corId = UUID.randomUUID().toString();
        if (auditService != null) {
            auditService.logAudit(new AuditEntry(
                    txId, corId, normMac, "TrustManagerImpl",
                    finalRecord.getCurrentState(), finalRecord.getCurrentState(),
                    "TRUST_RECOVERED", finalRecord.getPolicyVersion(),
                    0, 0, 0L, details != null ? details : "Distributed trust recovery", System.currentTimeMillis()
            ));
        }
        if (securityService != null) {
            Map<String, Object> payload = new HashMap<>();
            payload.put("oldTrustScore", oldTrustScore);
            payload.put("newTrustScore", finalRecord.getTrustScore());
            payload.put("trustScore", finalRecord.getTrustScore());
            payload.put("recoveryAmount", recoveryAmount);
            payload.put("details", details != null ? details : "");
            securityService.publish(new SecurityEvent(
                    SecurityEvent.Type.TRUST_SCORE_UPDATED, finalRecord,
                    System.currentTimeMillis(), txId, corId, payload
            ));
        }
    }
}
