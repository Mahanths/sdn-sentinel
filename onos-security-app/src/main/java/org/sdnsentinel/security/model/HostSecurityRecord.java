package org.sdnsentinel.security.model;

import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * The primary digital identity and complete security context record for an endpoint in the network.
 * Implements immutable-style versioned updates and comprehensive lifecycle timestamps for safe, race-free
 * distributed storage inside ONOS ConsistentMap via SecurityStore.
 *
 * Evolution (V2 -> V3):
 * Adds monotonic fencing tokens, worker ownership discriminators, and durable applied mutation records
 * for cross-map transactional reconciliation and crash recovery.
 */
public final class HostSecurityRecord implements Serializable {
    private static final long serialVersionUID = 3L;

    // --- Versioning & Lifecycle Timestamps ---
    private final long version;
    private final long createdAt;
    private final long updatedAt;
    private final long lastSeen;
    private final long lastPolicyUpdate;
    private final long lastTrustUpdate;
    private final long lastAttackDetected;

    // --- Identity ---
    private final String mac;
    private final String ip;
    private final String manufacturer;
    private final String deviceType;
    private final String role;

    // --- Location ---
    private final String switchId;
    private final String portNumber;

    // --- Temporal Metrics ---
    private final long firstSeen;
    private final long sessionTime;
    private final int connectionCount;

    // --- Security Scores ---
    private final float trustScore;
    private final float behaviourScore;
    private final float riskScore;

    // --- Traffic Analytics ---
    private final float avgBandwidthKbps;
    private final float avgPacketRate;
    private final float avgLatencyMs;
    private final float avgRttMs;
    private final Map<String, Integer> protocolHistogram;

    // --- Behaviour Trend ---
    private final float behaviourTrend; // positive = improving, negative = degrading
    private final List<Float> lastTenTrustScores;
    private final float avgEnforcementLatencyMs;

    // --- State ---
    private final SecurityState currentState;
    private final List<StateTransition> stateHistory;

    // --- Policy ---
    private final Policy currentPolicy;
    private final int policyVersion;
    private final String assignedPolicyId;
    private final int schemaVersion = 1;

    // --- Enforcement ---
    private final Set<String> installedFlowIds;
    private final Set<String> installedMeterIds;
    private final Set<String> installedIntentIds;

    // --- Security History ---
    private final List<String> violations;
    private final List<String> mlHistory;
    private final List<AttackRecord> historicalAttacks;

    // --- Statistics ---
    private final HostStatistics statistics;

    // --- V3 Distributed Fencing & Crash Recovery ---
    private final long highestFencingToken;
    private final String fencingWorkerId;
    private final Map<String, byte[]> appliedMutations;

    /**
     * Default constructor for Kryo serialization.
     */
    public HostSecurityRecord() {
        this("00:00:00:00:00:00", "0.0.0.0", System.currentTimeMillis());
    }

    /**
     * Initial bootstrap constructor when an endpoint is first discovered.
     */
    public HostSecurityRecord(String mac, String ip, long firstSeen) {
        long now = System.currentTimeMillis();
        this.version = 1L;
        this.createdAt = now;
        this.updatedAt = now;
        this.lastSeen = firstSeen > 0 ? firstSeen : now;
        this.lastPolicyUpdate = 0L;
        this.lastTrustUpdate = now;
        this.lastAttackDetected = 0L;

        this.mac = mac;
        this.ip = ip;
        this.manufacturer = "Unknown";
        this.deviceType = "Endpoint";
        this.role = "Citizen";
        this.switchId = "Unknown";
        this.portNumber = "Unknown";

        this.firstSeen = firstSeen > 0 ? firstSeen : now;
        this.sessionTime = 0L;
        this.connectionCount = 1;

        this.trustScore = 50.0f;
        this.behaviourScore = 100.0f;
        this.riskScore = 0.0f;

        this.avgBandwidthKbps = 0.0f;
        this.avgPacketRate = 0.0f;
        this.avgLatencyMs = 0.0f;
        this.avgRttMs = 0.0f;
        this.protocolHistogram = new HashMap<>();

        this.behaviourTrend = 0.0f;
        this.lastTenTrustScores = new ArrayList<>();
        this.lastTenTrustScores.add(50.0f);
        this.avgEnforcementLatencyMs = 0.0f;

        this.currentState = SecurityState.UNKNOWN;
        this.stateHistory = new ArrayList<>();

        this.currentPolicy = null;
        this.policyVersion = 0;
        this.assignedPolicyId = "POLICY_DEFAULT_MONITORED";

        this.installedFlowIds = new HashSet<>();
        this.installedMeterIds = new HashSet<>();
        this.installedIntentIds = new HashSet<>();

        this.violations = new ArrayList<>();
        this.mlHistory = new ArrayList<>();
        this.historicalAttacks = new ArrayList<>();
        this.statistics = new HostStatistics();

        this.highestFencingToken = 0L;
        this.fencingWorkerId = "NONE";
        this.appliedMutations = new HashMap<>();
    }

    /**
     * Bootstrap constructor creating a record directly from a normalized HostLocationContext.
     */
    public HostSecurityRecord(HostLocationContext context) {
        long now = context.getTimestamp() > 0 ? context.getTimestamp() : System.currentTimeMillis();
        this.version = 1L;
        this.createdAt = now;
        this.updatedAt = now;
        this.lastSeen = now;
        this.lastPolicyUpdate = 0L;
        this.lastTrustUpdate = now;
        this.lastAttackDetected = 0L;

        this.mac = context.getHostKey().getMacAddress();
        this.ip = context.getIp();
        this.manufacturer = "Unknown";
        this.deviceType = "Endpoint";
        this.role = "Citizen";
        this.switchId = context.getDeviceId();
        this.portNumber = context.getPortNumber();

        this.firstSeen = now;
        this.sessionTime = 0L;
        this.connectionCount = 1;

        this.trustScore = 50.0f;
        this.behaviourScore = 100.0f;
        this.riskScore = 0.0f;

        this.avgBandwidthKbps = 0.0f;
        this.avgPacketRate = 0.0f;
        this.avgLatencyMs = 0.0f;
        this.avgRttMs = 0.0f;
        this.protocolHistogram = new HashMap<>();

        this.behaviourTrend = 0.0f;
        this.lastTenTrustScores = new ArrayList<>();
        this.lastTenTrustScores.add(50.0f);
        this.avgEnforcementLatencyMs = 0.0f;

        this.currentState = SecurityState.UNKNOWN;
        this.stateHistory = new ArrayList<>();

        this.currentPolicy = null;
        this.policyVersion = 0;
        this.assignedPolicyId = "POLICY_DEFAULT_MONITORED";

        this.installedFlowIds = new HashSet<>();
        this.installedMeterIds = new HashSet<>();
        this.installedIntentIds = new HashSet<>();

        this.violations = new ArrayList<>();
        this.mlHistory = new ArrayList<>();
        this.historicalAttacks = new ArrayList<>();
        this.statistics = new HostStatistics();

        this.highestFencingToken = 0L;
        this.fencingWorkerId = "NONE";
        this.appliedMutations = new HashMap<>();
    }

    /**
     * Comprehensive internal copy constructor for immutable-style versioned updates.
     */
    private HostSecurityRecord(long version, long createdAt, long updatedAt, long lastSeen,
                               long lastPolicyUpdate, long lastTrustUpdate, long lastAttackDetected,
                               String mac, String ip, String manufacturer, String deviceType, String role,
                               String switchId, String portNumber, long firstSeen, long sessionTime, int connectionCount,
                               float trustScore, float behaviourScore, float riskScore,
                               float avgBandwidthKbps, float avgPacketRate, float avgLatencyMs, float avgRttMs,
                               Map<String, Integer> protocolHistogram, float behaviourTrend, List<Float> lastTenTrustScores,
                               float avgEnforcementLatencyMs, SecurityState currentState, List<StateTransition> stateHistory,
                               Policy currentPolicy, int policyVersion, String assignedPolicyId, Set<String> installedFlowIds,
                               Set<String> installedMeterIds, Set<String> installedIntentIds, List<String> violations,
                               List<String> mlHistory, List<AttackRecord> historicalAttacks, HostStatistics statistics,
                               long highestFencingToken, String fencingWorkerId, Map<String, byte[]> appliedMutations) {
        this.version = version;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
        this.lastSeen = lastSeen;
        this.lastPolicyUpdate = lastPolicyUpdate;
        this.lastTrustUpdate = lastTrustUpdate;
        this.lastAttackDetected = lastAttackDetected;
        this.mac = mac;
        this.ip = ip;
        this.manufacturer = manufacturer;
        this.deviceType = deviceType;
        this.role = role;
        this.switchId = switchId;
        this.portNumber = portNumber;
        this.firstSeen = firstSeen;
        this.sessionTime = sessionTime;
        this.connectionCount = connectionCount;
        this.trustScore = trustScore;
        this.behaviourScore = behaviourScore;
        this.riskScore = riskScore;
        this.avgBandwidthKbps = avgBandwidthKbps;
        this.avgPacketRate = avgPacketRate;
        this.avgLatencyMs = avgLatencyMs;
        this.avgRttMs = avgRttMs;
        this.protocolHistogram = new HashMap<>(protocolHistogram);
        this.behaviourTrend = behaviourTrend;
        this.lastTenTrustScores = new ArrayList<>(lastTenTrustScores);
        this.avgEnforcementLatencyMs = avgEnforcementLatencyMs;
        this.currentState = currentState;
        this.stateHistory = new ArrayList<>(stateHistory);
        this.currentPolicy = currentPolicy;
        this.policyVersion = policyVersion;
        this.assignedPolicyId = assignedPolicyId != null ? assignedPolicyId : "POLICY_DEFAULT_MONITORED";
        this.installedFlowIds = new HashSet<>(installedFlowIds);
        this.installedMeterIds = new HashSet<>(installedMeterIds);
        this.installedIntentIds = new HashSet<>(installedIntentIds);
        this.violations = new ArrayList<>(violations);
        this.mlHistory = new ArrayList<>(mlHistory);
        this.historicalAttacks = new ArrayList<>(historicalAttacks);
        this.statistics = statistics;
        this.highestFencingToken = highestFencingToken;
        this.fencingWorkerId = fencingWorkerId != null ? fencingWorkerId : "NONE";
        this.appliedMutations = appliedMutations != null ? new HashMap<>(appliedMutations) : new HashMap<>();
    }

    // --- Immutable Update Helpers returning a new record with version + 1 ---

    public HostSecurityRecord withUpdatedScores(float newTrust, float newBehaviour, float newRisk) {
        long now = System.currentTimeMillis();
        List<Float> newScores = new ArrayList<>(this.lastTenTrustScores);
        newScores.add(newTrust);
        if (newScores.size() > 10) newScores.remove(0);
        float trend = newScores.size() >= 2 ? newScores.get(newScores.size() - 1) - newScores.get(0) : 0.0f;

        return new HostSecurityRecord(this.version + 1, this.createdAt, now, now,
                this.lastPolicyUpdate, now, this.lastAttackDetected,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                newTrust, newBehaviour, newRisk, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, trend, newScores, avgEnforcementLatencyMs, currentState, stateHistory,
                currentPolicy, policyVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, violations,
                mlHistory, historicalAttacks, statistics, highestFencingToken, fencingWorkerId, appliedMutations);
    }

    public HostSecurityRecord withStateTransition(SecurityState newState, StateTransition transition) {
        long now = System.currentTimeMillis();
        long newLastSeen = (newState == SecurityState.OFFLINE) ? this.lastSeen : now;
        List<StateTransition> newHistory = new ArrayList<>(this.stateHistory);
        if (transition != null) {
            newHistory.add(transition);
            if (newHistory.size() > 50) newHistory.remove(0);
        }
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, newLastSeen,
                this.lastPolicyUpdate, this.lastTrustUpdate, this.lastAttackDetected,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, newState, newHistory,
                currentPolicy, policyVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, violations,
                mlHistory, historicalAttacks, statistics, highestFencingToken, fencingWorkerId, appliedMutations);
    }

    public HostSecurityRecord withAttackRecord(AttackRecord attack) {
        long now = System.currentTimeMillis();
        List<AttackRecord> newAttacks = new ArrayList<>(this.historicalAttacks);
        List<String> newViolations = new ArrayList<>(this.violations);
        if (attack != null) {
            newAttacks.add(attack);
            newViolations.add(attack.getAttackType() + " (" + attack.getSeverity() + ")");
        }
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, now,
                this.lastPolicyUpdate, this.lastTrustUpdate, now,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, currentState, stateHistory,
                currentPolicy, policyVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, newViolations,
                mlHistory, newAttacks, statistics, highestFencingToken, fencingWorkerId, appliedMutations);
    }

    /**
     * Atomically applies a single trust/behaviour/risk evaluation together with an optional attack record,
     * incrementing {@code version} exactly once and advancing {@code lastTrustUpdate} and {@code lastAttackDetected}.
     */
    public HostSecurityRecord withAttackEvaluation(float newTrust, float newBehaviour, float newRisk, AttackRecord attack) {
        long now = System.currentTimeMillis();
        List<Float> newScores = new ArrayList<>(this.lastTenTrustScores);
        newScores.add(newTrust);
        if (newScores.size() > 10) {
            newScores.remove(0);
        }
        float trend = newScores.size() >= 2 ? newScores.get(newScores.size() - 1) - newScores.get(0) : 0.0f;

        List<AttackRecord> newAttacks = new ArrayList<>(this.historicalAttacks);
        List<String> newViolations = new ArrayList<>(this.violations);
        long attackTs = this.lastAttackDetected;
        if (attack != null) {
            newAttacks.add(attack);
            newViolations.add(attack.getAttackType() + " (" + attack.getSeverity() + ")");
            attackTs = now;
        }

        return new HostSecurityRecord(this.version + 1, this.createdAt, now, now,
                this.lastPolicyUpdate, now, attackTs,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                newTrust, newBehaviour, newRisk, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, trend, newScores, avgEnforcementLatencyMs, currentState, stateHistory,
                currentPolicy, policyVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, newViolations,
                mlHistory, newAttacks, statistics, highestFencingToken, fencingWorkerId, appliedMutations);
    }

    public HostSecurityRecord withUpdatedLocation(String newIp, String newSwitchId, String newPortNumber) {
        long now = System.currentTimeMillis();
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, now,
                this.lastPolicyUpdate, this.lastTrustUpdate, this.lastAttackDetected,
                mac, newIp != null ? newIp : this.ip, manufacturer, deviceType, role,
                newSwitchId != null ? newSwitchId : this.switchId,
                newPortNumber != null ? newPortNumber : this.portNumber,
                firstSeen, sessionTime, connectionCount + 1,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, currentState, stateHistory,
                currentPolicy, policyVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, violations,
                mlHistory, historicalAttacks, statistics, highestFencingToken, fencingWorkerId, appliedMutations);
    }

    private static boolean isUsableIp(String ipStr) {
        if (ipStr == null) {
            return false;
        }
        String clean = ipStr.trim();
        return !clean.isEmpty() && !"0.0.0.0".equals(clean) && !"Unknown".equalsIgnoreCase(clean);
    }

    public HostSecurityRecord withUpdatedLocation(HostLocationContext context) {
        long now = context.getTimestamp() > 0 ? context.getTimestamp() : System.currentTimeMillis();
        String resolvedIp = isUsableIp(context.getIp())
                ? context.getIp()
                : (isUsableIp(this.ip) ? this.ip : (context.getIp() != null ? context.getIp() : this.ip));
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, now,
                this.lastPolicyUpdate, this.lastTrustUpdate, this.lastAttackDetected,
                mac, resolvedIp, manufacturer, deviceType, role,
                context.getDeviceId() != null ? context.getDeviceId() : this.switchId,
                context.getPortNumber() != null ? context.getPortNumber() : this.portNumber,
                firstSeen, sessionTime, connectionCount + 1,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, currentState, stateHistory,
                currentPolicy, policyVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, violations,
                mlHistory, historicalAttacks, statistics, highestFencingToken, fencingWorkerId, appliedMutations);
    }

    /**
     * Atomically transitions host lifecycle state (for example OFFLINE -> active) and updates location/lastSeen
     * without altering trust, behaviour, risk scores, attack history, or durable prediction markers.
     */
    public HostSecurityRecord withLifecycleRecovery(HostLocationContext context,
                                                    SecurityState nextState,
                                                    String effectivePolicyId,
                                                    Policy effectivePolicy,
                                                    StateTransition transition) {
        long now = (context != null && context.getTimestamp() > 0) ? context.getTimestamp() : System.currentTimeMillis();
        String resolvedIp = this.ip;
        String resolvedSwitch = this.switchId;
        String resolvedPort = this.portNumber;
        if (context != null) {
            resolvedIp = isUsableIp(context.getIp())
                    ? context.getIp()
                    : (isUsableIp(this.ip) ? this.ip : (context.getIp() != null ? context.getIp() : this.ip));
            if (context.getDeviceId() != null) {
                resolvedSwitch = context.getDeviceId();
            }
            if (context.getPortNumber() != null) {
                resolvedPort = context.getPortNumber();
            }
        }
        SecurityState resolvedState = nextState != null ? nextState : this.currentState;
        long nextLastSeen = (resolvedState == SecurityState.OFFLINE) ? this.lastSeen : now;
        String resolvedPolicyId = effectivePolicyId != null ? effectivePolicyId : this.assignedPolicyId;
        Policy resolvedPolicy = effectivePolicy != null ? effectivePolicy : this.currentPolicy;
        long nextPolicyUpdate = (!Objects.equals(resolvedPolicyId, this.assignedPolicyId)
                || !Objects.equals(resolvedPolicy, this.currentPolicy)) ? now : this.lastPolicyUpdate;
        List<StateTransition> newHistory = new ArrayList<>(this.stateHistory);
        if (transition != null) {
            newHistory.add(transition);
            if (newHistory.size() > 50) {
                newHistory.remove(0);
            }
        }
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, nextLastSeen,
                nextPolicyUpdate, this.lastTrustUpdate, this.lastAttackDetected,
                mac, resolvedIp, manufacturer, deviceType, role, resolvedSwitch, resolvedPort,
                firstSeen, sessionTime, connectionCount + 1,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, resolvedState, newHistory,
                resolvedPolicy, policyVersion, resolvedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, violations,
                mlHistory, historicalAttacks, statistics, highestFencingToken, fencingWorkerId, appliedMutations);
    }

    /**
     * Atomically applies an assigned policy ID, full Policy object, and optional state transition.
     */
    public HostSecurityRecord withPolicyApplied(String newPolicyId, Policy newPolicy, int newPolicyVersion,
                                                SecurityState newState, StateTransition transition) {
        long now = System.currentTimeMillis();
        SecurityState resolvedState = newState != null ? newState : this.currentState;
        long nextLastSeen = (resolvedState == SecurityState.OFFLINE) ? this.lastSeen : now;
        List<StateTransition> newHistory = new ArrayList<>(this.stateHistory);
        if (transition != null) {
            newHistory.add(transition);
            if (newHistory.size() > 50) {
                newHistory.remove(0);
            }
        }
        String resolvedPolicyId = newPolicyId != null ? newPolicyId : this.assignedPolicyId;
        Policy resolvedPolicy = newPolicy != null ? newPolicy : this.currentPolicy;
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, nextLastSeen,
                now, this.lastTrustUpdate, this.lastAttackDetected,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, resolvedState, newHistory,
                resolvedPolicy, newPolicyVersion, resolvedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, violations,
                mlHistory, historicalAttacks, statistics, highestFencingToken, fencingWorkerId, appliedMutations);
    }

    public static boolean isManualPolicy(Policy policy) {
        if (policy == null) {
            return false;
        }
        String id = policy.getPolicyId();
        if (id != null && id.startsWith("POLICY_MANUAL_")) {
            return true;
        }
        String desc = policy.getDescription();
        return desc != null && desc.contains("manualOverride=true");
    }

    public static Integer extractCustomRateKbps(Policy policy) {
        if (policy == null || policy.getDescription() == null) {
            return null;
        }
        String desc = policy.getDescription();
        int idx = desc.indexOf("rateKbps=");
        if (idx < 0) {
            return null;
        }
        int start = idx + "rateKbps=".length();
        int end = start;
        while (end < desc.length() && Character.isDigit(desc.charAt(end))) {
            end++;
        }
        if (end == start) {
            return null;
        }
        try {
            return Integer.parseInt(desc.substring(start, end));
        } catch (NumberFormatException e) {
            return null;
        }
    }

    public boolean hasDurableManualOverride() {
        if (this.assignedPolicyId != null && this.assignedPolicyId.startsWith("POLICY_MANUAL_")) {
            return true;
        }
        return isManualPolicy(this.currentPolicy);
    }

    public HostSecurityRecord withPolicy(Policy policy, int newVersion) {
        long now = System.currentTimeMillis();
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, this.lastSeen,
                now, this.lastTrustUpdate, this.lastAttackDetected,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, currentState, stateHistory,
                policy, newVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, violations,
                mlHistory, historicalAttacks, statistics, highestFencingToken, fencingWorkerId, appliedMutations);
    }

    public HostSecurityRecord withAssignedPolicy(String newPolicyId) {
        if (Objects.equals(this.getAssignedPolicyId(), newPolicyId)) {
            return this;
        }
        long now = System.currentTimeMillis();
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, this.lastSeen,
                now, this.lastTrustUpdate, this.lastAttackDetected,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, currentState, stateHistory,
                currentPolicy, policyVersion, newPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, violations,
                mlHistory, historicalAttacks, statistics, highestFencingToken, fencingWorkerId, appliedMutations);
    }

    /**
     * Atomically synchronizes an authoritative manual/protected trust score with policy ID and state
     * without altering Kryo field layout. Seeds sustained score samples so PolicyEngine hysteresis agrees.
     */
    public HostSecurityRecord withManualTrustAndPolicy(float newTrust,
                                                       float newBehaviour,
                                                       float newRisk,
                                                       String newPolicyId,
                                                       SecurityState newState,
                                                       String newDeviceType,
                                                       String newRole) {
        long now = System.currentTimeMillis();
        float clampedTrust = Math.max(0.0f, Math.min(100.0f, newTrust));
        List<Float> seededScores = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            seededScores.add(clampedTrust);
        }
        String resolvedPolicyId = newPolicyId != null ? newPolicyId : this.assignedPolicyId;
        SecurityState resolvedState = newState != null ? newState : this.currentState;
        String resolvedType = (newDeviceType != null && !newDeviceType.isEmpty()) ? newDeviceType : this.deviceType;
        String resolvedRole = (newRole != null && !newRole.isEmpty()) ? newRole : this.role;
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, now,
                now, now, this.lastAttackDetected,
                mac, ip, manufacturer, resolvedType, resolvedRole, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                clampedTrust, newBehaviour, newRisk, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, 0.0f, seededScores, avgEnforcementLatencyMs, resolvedState, stateHistory,
                currentPolicy, policyVersion, resolvedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, violations,
                mlHistory, historicalAttacks, statistics, highestFencingToken, fencingWorkerId, appliedMutations);
    }

    // --- V3 Fencing and Mutation Helpers ---

    public HostSecurityRecord withHighestFencingToken(long token, String workerId) {
        long now = System.currentTimeMillis();
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, this.lastSeen,
                this.lastPolicyUpdate, this.lastTrustUpdate, this.lastAttackDetected,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, currentState, stateHistory,
                currentPolicy, policyVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, violations,
                mlHistory, historicalAttacks, statistics, token, workerId, appliedMutations);
    }

    public HostSecurityRecord withHighestFencingToken(FencingToken token) {
        if (token == null) return this;
        return withHighestFencingToken(token.composedValue(), token.getWorkerId());
    }

    public HostSecurityRecord withAppliedMutation(String correlationId, byte[] payload, long token, String workerId) {
        long now = System.currentTimeMillis();
        Map<String, byte[]> nextMutations = new HashMap<>(this.appliedMutations);
        nextMutations.put(correlationId, payload != null ? payload : new byte[0]);
        long nextToken = Math.max(this.highestFencingToken, token);
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, this.lastSeen,
                this.lastPolicyUpdate, this.lastTrustUpdate, this.lastAttackDetected,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, currentState, stateHistory,
                currentPolicy, policyVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds, violations,
                mlHistory, historicalAttacks, statistics, nextToken, workerId, nextMutations);
    }

    /**
     * Atomically applies a prediction trust/attack evaluation, stores the durable signed prediction
     * marker inside {@code appliedMutations}, advances fencing ownership, and increments version once.
     */
    public HostSecurityRecord withFencedPredictionMutation(float newTrust, float newBehaviour, float newRisk,
                                                             AttackRecord attack, boolean updateScores,
                                                             String markerKey, byte[] markerPayload,
                                                             long fencingEpoch, String workerId) {
        long now = System.currentTimeMillis();
        float nextTrust = updateScores ? newTrust : this.trustScore;
        float nextBehaviour = updateScores ? newBehaviour : this.behaviourScore;
        float nextRisk = updateScores ? newRisk : this.riskScore;
        long nextTrustTs = updateScores ? now : this.lastTrustUpdate;

        List<Float> nextScores = new ArrayList<>(this.lastTenTrustScores);
        float nextTrend = this.behaviourTrend;
        if (updateScores) {
            nextScores.add(nextTrust);
            if (nextScores.size() > 10) {
                nextScores.remove(0);
            }
            nextTrend = nextScores.size() >= 2 ? nextScores.get(nextScores.size() - 1) - nextScores.get(0) : 0.0f;
        }

        List<AttackRecord> nextAttacks = new ArrayList<>(this.historicalAttacks);
        List<String> nextViolations = new ArrayList<>(this.violations);
        long nextAttackTs = this.lastAttackDetected;
        if (attack != null) {
            nextAttacks.add(attack);
            nextViolations.add(attack.getAttackType() + " (" + attack.getSeverity() + ")");
            nextAttackTs = now;
        }

        Map<String, byte[]> nextMutations = this.appliedMutations != null
                ? new HashMap<>(this.appliedMutations) : new HashMap<>();
        if (markerKey != null && !markerKey.isEmpty()) {
            nextMutations.put(markerKey, markerPayload != null ? Arrays.copyOf(markerPayload, markerPayload.length) : new byte[0]);
        }
        long nextToken = Math.max(this.highestFencingToken, fencingEpoch);
        String nextWorker = (workerId != null && !workerId.isEmpty()) ? workerId : this.fencingWorkerId;
        long nextLastSeen = updateScores || attack != null ? now : this.lastSeen;

        return new HostSecurityRecord(this.version + 1, this.createdAt, now, nextLastSeen,
                this.lastPolicyUpdate, nextTrustTs, nextAttackTs,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                nextTrust, nextBehaviour, nextRisk, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, nextTrend, nextScores, avgEnforcementLatencyMs, currentState, stateHistory,
                currentPolicy, policyVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds,
                nextViolations, mlHistory, nextAttacks, statistics, nextToken, nextWorker, nextMutations);
    }

    /**
     * Stamps a durable preemption fence marker for expired-lease takeover prior to re-evaluating.
     */
    public HostSecurityRecord withPreemptionFence(String fenceKey, long fencingEpoch, String workerId) {
        long now = System.currentTimeMillis();
        Map<String, byte[]> nextMutations = this.appliedMutations != null
                ? new HashMap<>(this.appliedMutations) : new HashMap<>();
        if (fenceKey != null && !fenceKey.isEmpty()) {
            nextMutations.put(fenceKey, ("FENCE:" + fencingEpoch).getBytes(StandardCharsets.UTF_8));
        }
        long nextToken = Math.max(this.highestFencingToken, fencingEpoch);
        String nextWorker = (workerId != null && !workerId.isEmpty()) ? workerId : this.fencingWorkerId;
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, this.lastSeen,
                this.lastPolicyUpdate, this.lastTrustUpdate, this.lastAttackDetected,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, currentState, stateHistory,
                currentPolicy, policyVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds,
                violations, mlHistory, historicalAttacks, statistics, nextToken, nextWorker, nextMutations);
    }

    /**
     * Removes aged confirmed prediction markers strictly when verified safe outside ConsistentMap callbacks.
     */
    public HostSecurityRecord withPrunedPredictionMarkers(Set<String> markerKeysToRemove) {
        if (this.appliedMutations == null || this.appliedMutations.isEmpty()
                || markerKeysToRemove == null || markerKeysToRemove.isEmpty()) {
            return this;
        }
        boolean anyPresent = false;
        for (String key : markerKeysToRemove) {
            if (key != null && this.appliedMutations.containsKey(key)) {
                anyPresent = true;
                break;
            }
        }
        if (!anyPresent) {
            return this;
        }
        long now = System.currentTimeMillis();
        Map<String, byte[]> nextMutations = new HashMap<>(this.appliedMutations);
        for (String key : markerKeysToRemove) {
            if (key != null) {
                nextMutations.remove(key);
            }
        }
        return new HostSecurityRecord(this.version + 1, this.createdAt, now, this.lastSeen,
                this.lastPolicyUpdate, this.lastTrustUpdate, this.lastAttackDetected,
                mac, ip, manufacturer, deviceType, role, switchId, portNumber, firstSeen, sessionTime, connectionCount,
                trustScore, behaviourScore, riskScore, avgBandwidthKbps, avgPacketRate, avgLatencyMs, avgRttMs,
                protocolHistogram, behaviourTrend, lastTenTrustScores, avgEnforcementLatencyMs, currentState, stateHistory,
                currentPolicy, policyVersion, assignedPolicyId, installedFlowIds, installedMeterIds, installedIntentIds,
                violations, mlHistory, historicalAttacks, statistics, highestFencingToken, fencingWorkerId, nextMutations);
    }

    public int countRetainedPredictionMarkers() {
        if (appliedMutations == null || appliedMutations.isEmpty()) {
            return 0;
        }
        int count = 0;
        for (String key : appliedMutations.keySet()) {
            if (key != null && key.startsWith("pred:")) {
                count++;
            }
        }
        return count;
    }

    // --- Getters ---
    public long getVersion() { return version; }
    public long getCreatedAt() { return createdAt; }
    public long getUpdatedAt() { return updatedAt; }
    public long getLastSeen() { return lastSeen; }
    public long getLastPolicyUpdate() { return lastPolicyUpdate; }
    public long getLastTrustUpdate() { return lastTrustUpdate; }
    public long getLastAttackDetected() { return lastAttackDetected; }

    public String getMac() { return mac; }
    public String getIp() { return ip; }
    public String getManufacturer() { return manufacturer; }
    public String getDeviceType() { return deviceType; }
    public String getRole() { return role; }
    public String getSwitchId() { return switchId; }
    public String getPortNumber() { return portNumber; }
    public long getFirstSeen() { return firstSeen; }
    public long getSessionTime() { return sessionTime; }
    public int getConnectionCount() { return connectionCount; }
    public float getTrustScore() { return trustScore; }
    public float getBehaviourScore() { return behaviourScore; }
    public float getRiskScore() { return riskScore; }
    public float getAvgBandwidthKbps() { return avgBandwidthKbps; }
    public float getAvgPacketRate() { return avgPacketRate; }
    public float getAvgLatencyMs() { return avgLatencyMs; }
    public float getAvgRttMs() { return avgRttMs; }
    public Map<String, Integer> getProtocolHistogram() { return new HashMap<>(protocolHistogram); }
    public float getBehaviourTrend() { return behaviourTrend; }
    public List<Float> getLastTenTrustScores() { return new ArrayList<>(lastTenTrustScores); }
    public float getAvgEnforcementLatencyMs() { return avgEnforcementLatencyMs; }
    public SecurityState getCurrentState() { return currentState; }
    public List<StateTransition> getStateHistory() { return new ArrayList<>(stateHistory); }
    public Policy getCurrentPolicy() { return currentPolicy; }
    public int getPolicyVersion() { return policyVersion; }
    public String getAssignedPolicyId() { return assignedPolicyId != null ? assignedPolicyId : "POLICY_DEFAULT_MONITORED"; }
    public int getSchemaVersion() { return schemaVersion; }
    public Set<String> getInstalledFlowIds() { return new HashSet<>(installedFlowIds); }
    public Set<String> getInstalledMeterIds() { return new HashSet<>(installedMeterIds); }
    public Set<String> getInstalledIntentIds() { return new HashSet<>(installedIntentIds); }
    public List<String> getViolations() { return new ArrayList<>(violations); }
    public List<String> getMlHistory() { return new ArrayList<>(mlHistory); }
    public List<AttackRecord> getHistoricalAttacks() { return new ArrayList<>(historicalAttacks); }
    public HostStatistics getStatistics() { return statistics; }

    public long getHighestFencingToken() { return highestFencingToken; }
    public String getFencingWorkerId() { return fencingWorkerId != null ? fencingWorkerId : "NONE"; }
    public FencingToken getFencingToken() {
        return new FencingToken(highestFencingToken >>> 32, highestFencingToken & 0xFFFFFFFFL, fencingWorkerId != null ? fencingWorkerId : "NONE");
    }
    public boolean hasAppliedMutation(String correlationId) {
        return appliedMutations != null && appliedMutations.containsKey(correlationId);
    }
    public byte[] getMutationPayload(String correlationId) {
        return appliedMutations != null ? appliedMutations.get(correlationId) : null;
    }
    public String getPayloadHash(String correlationId) {
        byte[] payload = getMutationPayload(correlationId);
        if (payload == null) return null;
        return MutationLedgerRecord.computePayloadHash(payload);
    }
    public Map<String, byte[]> getAppliedMutations() {
        return appliedMutations != null ? new HashMap<>(appliedMutations) : new HashMap<>();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        HostSecurityRecord that = (HostSecurityRecord) o;
        return schemaVersion == that.schemaVersion &&
               version == that.version &&
               Float.compare(that.trustScore, trustScore) == 0 &&
               Float.compare(that.behaviourScore, behaviourScore) == 0 &&
               Float.compare(that.riskScore, riskScore) == 0 &&
               Objects.equals(mac, that.mac) &&
               Objects.equals(ip, that.ip) &&
               Objects.equals(switchId, that.switchId) &&
               Objects.equals(portNumber, that.portNumber) &&
               currentState == that.currentState &&
               Objects.equals(getAssignedPolicyId(), that.getAssignedPolicyId());
    }

    @Override
    public int hashCode() {
        return Objects.hash(schemaVersion, version, mac, ip, switchId, portNumber, trustScore, behaviourScore, riskScore, currentState, getAssignedPolicyId());
    }
}
