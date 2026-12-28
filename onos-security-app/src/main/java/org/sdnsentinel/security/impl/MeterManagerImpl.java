package org.sdnsentinel.security.impl;

import org.onosproject.core.ApplicationId;
import org.onosproject.core.CoreService;
import org.onosproject.net.DeviceId;
import org.onosproject.net.meter.Band;
import org.onosproject.net.meter.DefaultBand;
import org.onosproject.net.meter.DefaultMeterRequest;
import org.onosproject.net.meter.Meter;
import org.onosproject.net.meter.MeterCellId;
import org.onosproject.net.meter.MeterId;
import org.onosproject.net.meter.MeterRequest;
import org.onosproject.net.meter.MeterService;
import org.onosproject.net.meter.MeterState;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.service.MeterManagerService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Collections;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Stage 5 OSGi component implementing {@link MeterManagerService}.
 * Allocates data plane OpenFlow QoS meters and bands (`LOW`, `MEDIUM`, `HIGH`) to rate-limit or throttle endpoints (`Rule 2`).
 */
@Component(immediate = true, service = MeterManagerService.class)
public class MeterManagerImpl implements MeterManagerService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected MeterService meterService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected CoreService coreService;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile ProtectedAssetsRegistryService protectedAssetsRegistry;

    @Reference(cardinality = ReferenceCardinality.OPTIONAL, policy = org.osgi.service.component.annotations.ReferencePolicy.DYNAMIC)
    protected volatile org.onosproject.net.device.DeviceService deviceService;

    public void setProtectedAssetsRegistry(ProtectedAssetsRegistryService protectedAssetsRegistry) {
        this.protectedAssetsRegistry = protectedAssetsRegistry;
    }

    public void setDeviceService(org.onosproject.net.device.DeviceService deviceService) {
        this.deviceService = deviceService;
    }

    private void assertNotProtectedInfrastructure(HostSecurityRecord host) {
        if (host == null) return;
        String ip = host.getIp() != null ? host.getIp().trim() : "";
        String mac = host.getMac() != null ? host.getMac().trim() : "";
        boolean isProt = org.sdnsentinel.security.SecurityConstants.isProtectedFallbackIdentity(mac, ip)
                || (protectedAssetsRegistry != null && (
                        (!mac.isEmpty() && protectedAssetsRegistry.isProtected(mac, "None"))
                        || (!ip.isEmpty() && !"Unknown".equalsIgnoreCase(ip) && protectedAssetsRegistry.isProtectedIp(ip))
                ));
        if (isProt) {
            throw new SecurityException("ERR_PROTECTED_ASSET: Refusing OpenFlow meter allocation for protected gateway/infrastructure " + host.getMac());
        }
    }

    private ApplicationId appId;
    // R09-03: Key all meter ownership strictly by (deviceId, MAC) rather than MAC alone.
    private final Map<String, Set<String>> activeHostMeters = new ConcurrentHashMap<>();
    private final Map<String, Set<String>> pendingRemovalMeters = new ConcurrentHashMap<>();
    private final Map<String, MeterMeta> activeMeterMeta = new ConcurrentHashMap<>();
    private final Map<String, Long> dirtyDeviceUntilMs = new ConcurrentHashMap<>();
    private final Map<String, String> dirtyDeviceReason = new ConcurrentHashMap<>();
    private final AtomicLong mockMeterIdGen = new AtomicLong(100);
    private static final long METER_DIRTY_COOLDOWN_MS = 60_000L;
    // PG-02 / R09.2-L1: Bound /health/details meterService polling during Atomix stalls.
    static final long DEFAULT_HEALTH_PRUNE_TTL_MS = 5_000L;
    private volatile long healthPruneTtlMs = DEFAULT_HEALTH_PRUNE_TTL_MS;
    private final Map<String, Long> lastIdPruneMonoNs = new ConcurrentHashMap<>();
    private final AtomicBoolean healthPruneInFlight = new AtomicBoolean(false);
    private final AtomicBoolean hasPendingAddCache = new AtomicBoolean(false);
    private final AtomicLong lastPendingAddQueryMonoNs = new AtomicLong(0L);
    private final AtomicBoolean pendingAddQueryInFlight = new AtomicBoolean(false);
    private volatile int cachedPendingAddCount = 0;

    void setHealthPruneTtlMs(long ttlMs) {
        this.healthPruneTtlMs = Math.max(0L, ttlMs);
    }

    private void invalidateHealthCacheForDevice(String normDevId) {
        if (normDevId != null) {
            lastIdPruneMonoNs.remove(normDevId);
        }
        hasPendingAddCache.set(false);
    }

    private static final class MeterMeta {
        final String meterId;
        final String deviceId;
        final String mac;
        final String direction; // "OUT" or "IN"
        final long rateKbps;
        final long burstKbps;
        final boolean burst;
        final Meter.Unit unit;

        MeterMeta(String meterId, String deviceId, String mac, String direction, long rateKbps, long burstKbps, boolean burst, Meter.Unit unit) {
            this.meterId = meterId;
            this.deviceId = deviceId;
            this.mac = mac;
            this.direction = direction;
            this.rateKbps = rateKbps;
            this.burstKbps = burstKbps;
            this.burst = burst;
            this.unit = unit;
        }

        boolean matches(String devId, String normMac, long targetRate, long targetBurst, boolean targetBurstFlag, Meter.Unit targetUnit) {
            return deviceId.equals(devId)
                    && mac.equals(normMac)
                    && rateKbps == targetRate
                    && burstKbps == targetBurst
                    && burst == targetBurstFlag
                    && unit == targetUnit;
        }
    }

    private static String normalizeDeviceId(String deviceId) {
        if (deviceId == null || deviceId.isBlank() || "Unknown".equalsIgnoreCase(deviceId.trim())) {
            return "of:0000000000000001";
        }
        return deviceId.trim();
    }

    private static String hostKey(String deviceId, String mac) {
        String d = normalizeDeviceId(deviceId);
        String m = (mac != null) ? mac.trim().toUpperCase() : "";
        return d + "|" + m;
    }

    private static String metaKey(String deviceId, String meterId) {
        return normalizeDeviceId(deviceId) + "#" + ((meterId != null) ? meterId.trim() : "");
    }

    private static MeterRequest buildSymmetricWithdrawRequest(ApplicationId ownerApp, Meter meter) {
        MeterRequest.Builder builder = DefaultMeterRequest.builder()
                .forDevice(meter.deviceId())
                .fromApp(ownerApp)
                .withUnit(meter.unit())
                .withBands(meter.bands());
        if (meter.isBurst()) {
            builder.burst();
        }
        return builder.remove();
    }

    @Activate
    protected void activate() {
        log.info("Activating MeterManagerImpl (Stage 5 Data Plane Rate-Limiting)...");
        if (coreService != null) {
            appId = coreService.registerApplication(SecurityConstants.APP_ID);
        }
        log.info("MeterManagerImpl activated.");
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating MeterManagerImpl...");
        activeHostMeters.clear();
        pendingRemovalMeters.clear();
        activeMeterMeta.clear();
        dirtyDeviceUntilMs.clear();
        dirtyDeviceReason.clear();
        lastIdPruneMonoNs.clear();
        hasPendingAddCache.set(false);
        cachedPendingAddCount = 0;
        log.info("MeterManagerImpl deactivated.");
    }

    /**
     * Formats an ONOS {@link MeterCellId} canonically in base-10 for {@link MeterId}, avoiding
     * {@code MeterId.toString()} base-16 hex vs base-10 parsing mismatches in flow attachment.
     */
    public static String formatMeterCellId(MeterCellId cellId) {
        if (cellId == null) {
            return null;
        }
        if (cellId instanceof MeterId) {
            return Long.toString(((MeterId) cellId).id());
        }
        return cellId.toString();
    }

    /**
     * Checks whether a {@link MeterCellId} matches an expected ID formatted as either decimal {@code id()}
     * or ONOS {@code MeterCellId.toString()} hex/raw string.
     */
    public static boolean matchesMeterId(MeterCellId cellId, String expectedId) {
        if (cellId == null || expectedId == null) {
            return false;
        }
        String trimmed = expectedId.trim();
        if (cellId.toString().equalsIgnoreCase(trimmed)) {
            return true;
        }
        if (cellId instanceof MeterId) {
            String decimalId = Long.toString(((MeterId) cellId).id());
            if (decimalId.equals(trimmed)) {
                return true;
            }
            if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
                try {
                    return Long.parseLong(trimmed.substring(2), 16) == ((MeterId) cellId).id();
                } catch (NumberFormatException ignored) {
                    return false;
                }
            }
        }
        return false;
    }

    @Override
    public java.util.List<String> createMeters(HostSecurityRecord host, MeterProfile profile, Integer customRateKbps, String transactionId) {
        if (host == null || host.getMac() == null) {
            throw new IllegalArgumentException("Host and MAC address cannot be null");
        }
        assertNotProtectedInfrastructure(host);

        Map<String, String> spec = FlowBuilder.buildMeterSpecification(host, profile);
        String mac = spec.get("mac");
        String normMac = mac.trim().toUpperCase();
        String deviceIdStr = normalizeDeviceId(spec.get("deviceId"));
        String scopedKey = hostKey(deviceIdStr, normMac);

        long rateKbps = customRateKbps != null
                ? customRateKbps
                : Long.parseLong(spec.getOrDefault("rateKbps", String.valueOf(SecurityConstants.RATE_MEDIUM_KBPS)));
        long burstKbps = customRateKbps != null
                ? Math.max(1L, rateKbps / 2L)
                : Long.parseLong(spec.getOrDefault("burstKbps", String.valueOf(SecurityConstants.RATE_MEDIUM_KBPS / 2)));

        DeviceId deviceId = DeviceId.deviceId(deviceIdStr);
        java.util.List<String> meterIds = new java.util.ArrayList<>();

        if (meterService != null && appId != null) {
            // R09-05: Reject new meter allocation while METER_TABLE_DIRTY breaker is open for this device.
            Long dirtyUntil = dirtyDeviceUntilMs.get(deviceIdStr);
            if (dirtyUntil != null) {
                if (System.currentTimeMillis() < dirtyUntil || !clearMeterTableDirtyIfClean(deviceIdStr)) {
                    String reason = dirtyDeviceReason.getOrDefault(deviceIdStr, "unconfirmed pending removal");
                    throw new IllegalStateException("METER_TABLE_DIRTY: Breaker open on " + deviceIdStr + " (" + reason + ")");
                }
            }

            // R09-03: Reuse existing ADDED bidirectional meters when (deviceId, MAC, rate, burst, unit) match.
            java.util.List<String> reusable = findReusableAddedMeters(deviceId, normMac, rateKbps, burstKbps, true, Meter.Unit.KB_PER_SEC);
            if (reusable.size() >= 2) {
                log.info("[R09-03 Meter Reuse] Reusing matching ADDED meters [{}, {}] [tx={}] on {} for MAC {} ({} kbps)",
                        reusable.get(0), reusable.get(1), transactionId, deviceId, normMac, rateKbps);
                return reusable.subList(0, 2);
            }

            // R09-05: Wait for pending removals on (deviceId, MAC). If still stuck, trip METER_TABLE_DIRTY and ABORT.
            awaitPendingRemovalForHost(scopedKey, normMac, deviceId);

            Band band = DefaultBand.builder()
                    .ofType(Band.Type.DROP)
                    .withRate(rateKbps)
                    .burstSize(burstKbps)
                    .build();

            MeterRequest requestOut = DefaultMeterRequest.builder()
                    .forDevice(deviceId)
                    .fromApp(appId)
                    .withUnit(Meter.Unit.KB_PER_SEC)
                    .withBands(Collections.singleton(band))
                    .burst()
                    .add();

            Meter meterOut = meterService.submit(requestOut);

            MeterRequest requestIn = DefaultMeterRequest.builder()
                    .forDevice(deviceId)
                    .fromApp(appId)
                    .withUnit(Meter.Unit.KB_PER_SEC)
                    .withBands(Collections.singleton(band))
                    .burst()
                    .add();

            Meter meterIn = meterService.submit(requestIn);

            if (meterOut != null && meterIn != null) {
                String mIdOut = formatMeterCellId(meterOut.meterCellId());
                String mIdIn = formatMeterCellId(meterIn.meterCellId());
                Set<String> hostSet = activeHostMeters.computeIfAbsent(scopedKey, k -> ConcurrentHashMap.newKeySet());
                hostSet.add(mIdOut);
                hostSet.add(mIdIn);
                activeMeterMeta.put(metaKey(deviceIdStr, mIdOut),
                        new MeterMeta(mIdOut, deviceIdStr, normMac, "OUT", rateKbps, burstKbps, true, Meter.Unit.KB_PER_SEC));
                activeMeterMeta.put(metaKey(deviceIdStr, mIdIn),
                        new MeterMeta(mIdIn, deviceIdStr, normMac, "IN", rateKbps, burstKbps, true, Meter.Unit.KB_PER_SEC));
                // R17: If ONOS reallocated freed meter IDs from a previous host's withdrawn set to this host,
                // those IDs are definitively removed for the previous host and must not trip METER_TABLE_DIRTY.
                clearReallocatedFromOtherPendingRemovals(deviceIdStr, scopedKey, mIdOut, mIdIn);

                log.info("[Stage 5 Enforcement] Submitted bidirectional OpenFlow Meters [Out: {}, In: {}] [tx={}] to switch {} for MAC {}",
                        mIdOut, mIdIn, transactionId, deviceId, normMac);
                invalidateHealthCacheForDevice(deviceIdStr);

                meterIds.add(mIdOut);
                meterIds.add(mIdIn);
                return meterIds;
            }
            throw new RuntimeException("Meter creation failed on data plane");
        }

        // Fallback for offline/test environments
        String mockIdOut = "MTR-" + mockMeterIdGen.getAndIncrement();
        String mockIdIn = "MTR-" + mockMeterIdGen.getAndIncrement();
        Set<String> hostSet = activeHostMeters.computeIfAbsent(scopedKey, k -> ConcurrentHashMap.newKeySet());
        hostSet.add(mockIdOut);
        hostSet.add(mockIdIn);
        activeMeterMeta.put(metaKey(deviceIdStr, mockIdOut),
                new MeterMeta(mockIdOut, deviceIdStr, normMac, "OUT", rateKbps, burstKbps, true, Meter.Unit.KB_PER_SEC));
        activeMeterMeta.put(metaKey(deviceIdStr, mockIdIn),
                new MeterMeta(mockIdIn, deviceIdStr, normMac, "IN", rateKbps, burstKbps, true, Meter.Unit.KB_PER_SEC));

        log.info("[Stage 5 Enforcement] Allocated simulation/test bidirectional Meters [Out: {}, In: {}] [tx={}] for MAC {}",
                mockIdOut, mockIdIn, transactionId, normMac);

        meterIds.add(mockIdOut);
        meterIds.add(mockIdIn);
        return meterIds;
    }

    private boolean bandsMatch(Meter meter, long rateKbps, long burstKbps, boolean burst) {
        if (meter.bands() == null || meter.bands().size() != 1) {
            return false;
        }
        Band b = meter.bands().iterator().next();
        if (b == null || b.type() != Band.Type.DROP) {
            return false;
        }
        if (b.rate() != rateKbps) {
            return false;
        }
        if (burst && b.burst() != burstKbps) {
            return false;
        }
        return true;
    }

    private java.util.List<String> findReusableAddedMeters(
            DeviceId deviceId, String normMac, long rateKbps, long burstKbps, boolean burst, Meter.Unit unit) {
        String devStr = normalizeDeviceId(deviceId.toString());
        String scopedKey = hostKey(devStr, normMac);
        Set<String> tracked = activeHostMeters.get(scopedKey);
        if (tracked == null || tracked.size() < 2) {
            return Collections.emptyList();
        }
        String outId = null;
        String inId = null;
        for (Meter meter : meterService.getMeters(deviceId)) {
            if ((meter.appId() == null || meter.appId().equals(appId)) && meter.state() == MeterState.ADDED) {
                String formatted = formatMeterCellId(meter.meterCellId());
                if (formatted == null) {
                    continue;
                }
                boolean isTracked = tracked.stream().anyMatch(expected -> matchesMeterId(meter.meterCellId(), expected));
                MeterMeta meta = activeMeterMeta.get(metaKey(devStr, formatted));
                // R10-M3: Require matching OUT/IN direction AND verify actual switch meter bands/rate/burst/unit.
                if (isTracked && meta != null && meta.matches(devStr, normMac, rateKbps, burstKbps, burst, unit)
                        && meter.isBurst() == burst && meter.unit() == unit
                        && bandsMatch(meter, rateKbps, burstKbps, burst)) {
                    if ("OUT".equals(meta.direction) && outId == null) {
                        outId = formatted;
                    } else if ("IN".equals(meta.direction) && inId == null) {
                        inId = formatted;
                    }
                }
            }
        }
        if (outId != null && inId != null && !outId.equals(inId)) {
            return java.util.Arrays.asList(outId, inId);
        }
        return Collections.emptyList();
    }

    @Override
    public int removeAllMeters(String mac) {
        if (mac == null) return 0;
        String normMac = mac.trim().toUpperCase();
        String suffix = "|" + normMac;
        int requested = 0;
        for (String scopedKey : new java.util.ArrayList<>(activeHostMeters.keySet())) {
            if (scopedKey.endsWith(suffix)) {
                requested += removeAllMetersForKey(scopedKey, normMac);
            }
        }
        return requested;
    }

    private int removeAllMetersForKey(String scopedKey, String normMac) {
        Set<String> meterIds = activeHostMeters.remove(scopedKey);
        if (meterIds == null || meterIds.isEmpty()) return 0;

        int sep = scopedKey.indexOf('|');
        String devStr = normalizeDeviceId(sep > 0 ? scopedKey.substring(0, sep) : null);
        int submitted = 0;
        if (meterService != null && appId != null) {
            Set<String> pending = pendingRemovalMeters.computeIfAbsent(scopedKey, k -> ConcurrentHashMap.newKeySet());
            for (Meter meter : meterService.getAllMeters()) {
                if ((meter.appId() == null || meter.appId().equals(appId))
                        && meter.deviceId().toString().equals(devStr)
                        && meterIds.stream().anyMatch(expected -> matchesMeterId(meter.meterCellId(), expected))) {
                    String formattedId = formatMeterCellId(meter.meterCellId());
                    if (formattedId != null) {
                        pending.add(formattedId);
                    }
                    MeterRequest withdrawReq = buildSymmetricWithdrawRequest(appId, meter);
                    meterService.withdraw(withdrawReq, meter.meterCellId());
                    submitted++;
                }
            }
            if (pending.isEmpty()) {
                pendingRemovalMeters.remove(scopedKey);
            }
            for (String mId : meterIds) {
                activeMeterMeta.remove(metaKey(devStr, mId));
            }
            invalidateHealthCacheForDevice(devStr);
            log.info("Requested withdrawal of {} rate-limiting meter(s) for MAC {} on {} (pendingConfirm={})",
                    submitted, normMac, devStr, pending.size());
            return submitted;
        }
        for (String mId : meterIds) {
            activeMeterMeta.remove(metaKey(devStr, mId));
        }
        log.info("Removed {} simulation/test rate-limiting meter(s) for MAC {} on {}", meterIds.size(), normMac, devStr);
        return meterIds.size();
    }

    /**
     * R09-05: Bounded wait ensuring withdrawn meters for {@code (deviceId, normMac)} are absent.
     * On timeout, retains unconfirmed IDs, trips {@code METER_TABLE_DIRTY} circuit breaker, and aborts allocation.
     */
    private boolean isReallocatedToAnotherHost(String normDevId, String ownerMac, String formattedMeterId, Meter meter) {
        if (ownerMac == null || ownerMac.isEmpty() || ownerMac.startsWith("ID:")) {
            return false;
        }
        if (meter == null || meter.state() != MeterState.ADDED || formattedMeterId == null) {
            return false;
        }
        MeterMeta meta = activeMeterMeta.get(metaKey(normDevId, formattedMeterId));
        return meta != null && meta.mac != null && !meta.mac.isEmpty() && !ownerMac.equalsIgnoreCase(meta.mac);
    }

    private void clearReallocatedFromOtherPendingRemovals(String normDevId, String currentScopedKey, String... allocatedIds) {
        if (allocatedIds == null || allocatedIds.length == 0) {
            return;
        }
        String prefix = normDevId + "|";
        String idPrefix = prefix + "ID:";
        for (String key : new java.util.ArrayList<>(pendingRemovalMeters.keySet())) {
            if (!key.startsWith(prefix) || key.equals(currentScopedKey) || key.startsWith(idPrefix)) {
                continue;
            }
            Set<String> pending = pendingRemovalMeters.get(key);
            if (pending == null) {
                continue;
            }
            boolean changed = false;
            for (String mId : allocatedIds) {
                if (mId != null && pending.remove(mId)) {
                    changed = true;
                }
            }
            if (pending.isEmpty()) {
                pendingRemovalMeters.remove(key, pending);
            }
            if (changed) {
                log.info("[R17 Meter Ownership] Cleared reallocated meter ID(s) {} from pending removals of {}",
                        java.util.Arrays.toString(allocatedIds), key);
            }
        }
    }

    private void awaitPendingRemovalForHost(String scopedKey, String normMac, DeviceId deviceId) {
        String devStr = normalizeDeviceId(deviceId.toString());
        // R10-H3: Also prune any confirmed-absent "ID:" pending removals on this device.
        pruneConfirmedPendingRemovalsForDevice(devStr, deviceId);
        Set<String> pending = pendingRemovalMeters.get(scopedKey);
        if (pending == null || pending.isEmpty() || meterService == null || appId == null) {
            return;
        }
        for (int attempt = 1; attempt <= SecurityConstants.METER_WITHDRAW_CONFIRM_RETRIES; attempt++) {
            Set<String> stillPresent = new HashSet<>();
            java.util.Collection<Meter> switchMeters = meterService.getMeters(deviceId);
            if (switchMeters != null) {
                for (Meter meter : switchMeters) {
                    // ONOS 2.7 MeterState only defines {PENDING_ADD, ADDED, PENDING_REMOVE}; absent == removed.
                if (meter.state() == null) {
                    continue;
                }
                if ((meter.appId() == null || meter.appId().equals(appId))) {
                    String formatted = formatMeterCellId(meter.meterCellId());
                    if (isReallocatedToAnotherHost(devStr, normMac, formatted, meter)) {
                        continue;
                    }
                    for (String expected : pending) {
                        if (matchesMeterId(meter.meterCellId(), expected)) {
                            stillPresent.add(expected);
                        }
                    }
                }
                }
            }
            pending.retainAll(stillPresent);
            if (pending.isEmpty()) {
                pendingRemovalMeters.remove(scopedKey, pending);
                return;
            }
            if (attempt < SecurityConstants.METER_WITHDRAW_CONFIRM_RETRIES) {
                try {
                    Thread.sleep(SecurityConstants.METER_WITHDRAW_CONFIRM_DELAY_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new IllegalStateException("METER_TABLE_DIRTY: Interrupted awaiting removal of meters " + pending + " for MAC " + normMac, e);
                }
            }
        }
        String reason = "Meters " + pending + " for MAC " + normMac + " still present after bounded withdrawal wait";
        dirtyDeviceUntilMs.put(devStr, System.currentTimeMillis() + METER_DIRTY_COOLDOWN_MS);
        dirtyDeviceReason.put(devStr, reason);
        log.error("[R09-05 METER_TABLE_DIRTY] Aborting new meter allocation on {} — {}", devStr, reason);
        throw new IllegalStateException("METER_TABLE_DIRTY: " + reason);
    }

    /**
     * R10-H3 / R23: Reconciles and removes confirmed-absent/REMOVED entries from pendingRemovalMeters
     * for both {@code <deviceId>|ID:<meterId>} and {@code <deviceId>|<MAC>} key formats.
     * Never clears while the switch is disconnected/unavailable, while {@code getMeters()} returns null,
     * or while a meter remains in PENDING_ADD, ADDED, or PENDING_REMOVE (except meters reallocated ADDED to another host).
     */
    private void pruneConfirmedPendingRemovalsForDevice(String normDevId, DeviceId devId) {
        if (meterService == null || appId == null) {
            return;
        }
        if (deviceService != null && !deviceService.isAvailable(devId)) {
            return;
        }
        java.util.Collection<Meter> switchMeters = meterService.getMeters(devId);
        if (switchMeters == null) {
            return;
        }
        String prefix = normDevId + "|";
        for (String key : new java.util.ArrayList<>(pendingRemovalMeters.keySet())) {
            if (!key.startsWith(prefix)) {
                continue;
            }
            Set<String> pending = pendingRemovalMeters.get(key);
            if (pending == null) {
                continue;
            }
            if (pending.isEmpty()) {
                pendingRemovalMeters.remove(key, pending);
                continue;
            }
            String ownerMac = key.substring(prefix.length());
            Set<String> stillPresent = new HashSet<>();
            for (Meter meter : switchMeters) {
                // ONOS 2.7 MeterState only defines {PENDING_ADD, ADDED, PENDING_REMOVE}; absent == removed.
                if (meter == null || meter.state() == null) {
                    continue;
                }
                if (meter.appId() == null || meter.appId().equals(appId)) {
                    String formatted = formatMeterCellId(meter.meterCellId());
                    if (isReallocatedToAnotherHost(normDevId, ownerMac, formatted, meter)) {
                        continue;
                    }
                    for (String expected : pending) {
                        if (matchesMeterId(meter.meterCellId(), expected)) {
                            stillPresent.add(expected);
                        }
                    }
                }
            }
            pendingRemovalMeters.computeIfPresent(key, (k, cur) -> {
                cur.retainAll(stillPresent);
                return cur.isEmpty() ? null : cur;
            });
        }
    }

    @Override
    public boolean removeMeterById(String meterId, String deviceId) {
        if (meterId == null) return false;
        if (meterService != null && appId != null) {
            String devStr = normalizeDeviceId(deviceId);
            DeviceId devId = DeviceId.deviceId(devStr);
            pruneConfirmedPendingRemovalsForDevice(devStr, devId);
            for (Meter meter : meterService.getMeters(devId)) {
                if (matchesMeterId(meter.meterCellId(), meterId)) {
                    MeterRequest withdrawReq = buildSymmetricWithdrawRequest(appId, meter);
                    meterService.withdraw(withdrawReq, meter.meterCellId());
                    String formatted = formatMeterCellId(meter.meterCellId());
                    if (formatted != null) {
                        // R10-H3: Re-check if meter is already absent/REMOVED; otherwise track under normalized key.
                        String key = hostKey(devStr, "ID:" + formatted);
                        pendingRemovalMeters.computeIfAbsent(key, k -> ConcurrentHashMap.newKeySet()).add(formatted);
                        activeMeterMeta.remove(metaKey(devStr, formatted));
                        pruneConfirmedPendingRemovalsForDevice(devStr, devId);
                    }
                    invalidateHealthCacheForDevice(devStr);
                    return true;
                }
            }
        }
        return false;
    }

    @Override
    public boolean isMeterTableDirty() {
        return !dirtyDeviceUntilMs.isEmpty();
    }

    @Override
    public String getMeterHealthReason() {
        if (dirtyDeviceReason.isEmpty()) {
            return null;
        }
        return String.join("; ", dirtyDeviceReason.values());
    }

    @Override
    public int getPendingRemovalMeterCount() {
        // R10-H3 / PG-02 (R09.2-L1): Throttle read-path pruning with monotonic TTL + single-flight guard
        // so repeated /health/details polls cannot hammer meterService.getMeters() during Atomix stalls.
        // Mutation paths (removeMeterById, awaitPendingRemovalForHost) still prune synchronously and invalidate TTL.
        if (meterService != null && appId != null && healthPruneInFlight.compareAndSet(false, true)) {
            try {
                Set<String> devIds = new HashSet<>();
                for (String key : pendingRemovalMeters.keySet()) {
                    int sep = key.indexOf('|');
                    if (sep > 0 && sep + 1 < key.length()) {
                        devIds.add(key.substring(0, sep));
                    }
                }
                long ttlNs = TimeUnit.MILLISECONDS.toNanos(healthPruneTtlMs);
                long nowNs = System.nanoTime();
                for (String d : devIds) {
                    Long lastNs = lastIdPruneMonoNs.get(d);
                    boolean due = (lastNs == null) || (ttlNs == 0L) || ((nowNs - lastNs) >= ttlNs);
                    if (!due) {
                        continue;
                    }
                    lastIdPruneMonoNs.put(d, nowNs);
                    try {
                        pruneConfirmedPendingRemovalsForDevice(d, DeviceId.deviceId(d));
                    } catch (RuntimeException ex) {
                        // Fail-safe: keep pending entries untouched and hold TTL backoff.
                        log.warn("[R09.2-L1] Throttled pending-removal prune failed on {}: {}", d, ex.getMessage());
                    }
                }
            } finally {
                healthPruneInFlight.set(false);
            }
        }
        int total = 0;
        for (Set<String> s : pendingRemovalMeters.values()) {
            total += s.size();
        }
        return total;
    }

    @Override
    public int getPendingAddMeterCount() {
        if (meterService == null || appId == null) {
            return 0;
        }
        long ttlNs = TimeUnit.MILLISECONDS.toNanos(healthPruneTtlMs);
        long nowNs = System.nanoTime();
        if (hasPendingAddCache.get() && ttlNs > 0L && (nowNs - lastPendingAddQueryMonoNs.get()) < ttlNs) {
            return cachedPendingAddCount;
        }
        if (!pendingAddQueryInFlight.compareAndSet(false, true)) {
            return cachedPendingAddCount;
        }
        try {
            lastPendingAddQueryMonoNs.set(nowNs);
            int count = 0;
            java.util.Collection<Meter> all = meterService.getAllMeters();
            if (all != null) {
                for (Meter meter : all) {
                    if (meter != null && meter.state() == MeterState.PENDING_ADD
                            && (meter.appId() == null || meter.appId().equals(appId))) {
                        count++;
                    }
                }
            }
            cachedPendingAddCount = count;
            hasPendingAddCache.set(true);
            return count;
        } catch (RuntimeException ex) {
            hasPendingAddCache.set(true);
            log.warn("[R09.2-L1] Throttled pending-add meter scan failed: {}", ex.getMessage());
            return cachedPendingAddCount;
        } finally {
            pendingAddQueryInFlight.set(false);
        }
    }

    @Override
    public boolean clearMeterTableDirtyIfClean(String deviceId) {
        // R10-H4: Never NPE on null/blank deviceId; never clear when meterService or switch is unavailable.
        if (deviceId == null || deviceId.isBlank()) {
            return false;
        }
        if (meterService == null || appId == null) {
            return false;
        }
        String normDevId = normalizeDeviceId(deviceId);
        DeviceId devId = DeviceId.deviceId(normDevId);
        if (deviceService != null && !deviceService.isAvailable(devId)) {
            log.debug("[R10-H4] Refusing to clear METER_TABLE_DIRTY on {}: switch unavailable/disconnected", normDevId);
            return false;
        }
        java.util.Collection<Meter> switchMeters = meterService.getMeters(devId);
        if (switchMeters == null) {
            return false;
        }
        String prefix = normDevId + "|";
        for (String scopedKey : new java.util.ArrayList<>(pendingRemovalMeters.keySet())) {
            if (!scopedKey.startsWith(prefix)) {
                continue;
            }
            Set<String> pending = pendingRemovalMeters.get(scopedKey);
            if (pending == null || pending.isEmpty()) {
                pendingRemovalMeters.remove(scopedKey);
                continue;
            }
            String ownerMac = scopedKey.substring(prefix.length());
            for (Meter meter : switchMeters) {
                // R10-H4: REMOVED tombstones do not block reopening the breaker.
                // ONOS 2.7 MeterState only defines {PENDING_ADD, ADDED, PENDING_REMOVE}; absent == removed.
                if (meter.state() == null) {
                    continue;
                }
                if ((meter.appId() == null || meter.appId().equals(appId))) {
                    String formatted = formatMeterCellId(meter.meterCellId());
                    if (isReallocatedToAnotherHost(normDevId, ownerMac, formatted, meter)) {
                        continue;
                    }
                    for (String expected : pending) {
                        if (matchesMeterId(meter.meterCellId(), expected)) {
                            return false;
                        }
                    }
                }
            }
            pendingRemovalMeters.remove(scopedKey);
        }
        dirtyDeviceUntilMs.remove(normDevId);
        dirtyDeviceReason.remove(normDevId);
        invalidateHealthCacheForDevice(normDevId);
        log.info("[R09-05 / R10-H4 METER_TABLE_DIRTY] Verified clean state on {}; circuit breaker reopened.", normDevId);
        return true;
    }

    @Override
    public boolean verifyMetersExist(Set<String> meterIds, String deviceId) {
        if (meterIds == null || meterIds.isEmpty()) return true;
        if (meterService == null || appId == null) return true;

        DeviceId devId = DeviceId.deviceId(deviceId != null && !"Unknown".equals(deviceId) ? deviceId : "of:0000000000000001");
        java.util.List<MeterCellId> activeCellIds = new java.util.ArrayList<>();
        for (Meter meter : meterService.getMeters(devId)) {
            if ((meter.appId() == null || meter.appId().equals(appId))
                    && meter.state() == MeterState.ADDED) {
                activeCellIds.add(meter.meterCellId());
            }
        }
        for (String expected : meterIds) {
            boolean found = activeCellIds.stream().anyMatch(cell -> matchesMeterId(cell, expected));
            if (!found) {
                return false;
            }
        }
        return true;
    }

    // --- Dependency Setters for Unit/Integration Tests ---
    public void setMeterService(MeterService meterService) { this.meterService = meterService; }
    public void setCoreService(CoreService coreService) {
        this.coreService = coreService;
        if (coreService != null) {
            this.appId = coreService.registerApplication(SecurityConstants.APP_ID);
        }
    }
}
