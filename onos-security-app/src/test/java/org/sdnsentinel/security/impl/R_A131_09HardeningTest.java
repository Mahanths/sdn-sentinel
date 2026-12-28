package org.sdnsentinel.security.impl;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.onosproject.core.ApplicationId;
import org.onosproject.core.CoreService;
import org.onosproject.core.DefaultApplicationId;
import org.onosproject.net.DeviceId;
import org.onosproject.net.meter.Band;
import org.onosproject.net.meter.DefaultBand;
import org.onosproject.net.meter.DefaultMeter;
import org.onosproject.net.meter.Meter;
import org.onosproject.net.meter.MeterCellId;
import org.onosproject.net.meter.MeterId;
import org.onosproject.net.meter.MeterRequest;
import org.onosproject.net.meter.MeterService;
import org.onosproject.net.meter.MeterState;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.Versioned;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.rest.SecurityWebResource;
import org.sdnsentinel.security.service.EnforcementCommandBus;
import org.sdnsentinel.security.service.MeterManagerService;
import org.sdnsentinel.security.service.PolicyEngineService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.service.SecurityStoreService.DurableExportSnapshot;
import org.sdnsentinel.security.service.SecurityStoreService.HostHydrationSnapshot;
import org.sdnsentinel.security.util.DurableStateExportUtil;

import javax.ws.rs.core.Response;
import java.lang.reflect.Field;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

public class R_A131_09HardeningTest {

    private static final ApplicationId APP_ID = new DefaultApplicationId(176, SecurityConstants.APP_ID);

    private static HostSecurityRecord sampleHost(String mac, String ip, String deviceId) {
        return new HostSecurityRecord(new org.sdnsentinel.security.model.HostLocationContext(
                HostKey.of(mac, "None"), ip, deviceId, "1", "None", System.currentTimeMillis()));
    }

    private static Meter buildMeter(DeviceId devId, long id, long rate, boolean burst, MeterState state) {
        Band band = DefaultBand.builder().ofType(Band.Type.DROP).withRate(rate).burstSize(Math.max(1L, rate / 2L)).build();
        Meter.Builder b = DefaultMeter.builder()
                .forDevice(devId)
                .fromApp(APP_ID)
                .withId(MeterId.meterId(id))
                .withUnit(Meter.Unit.KB_PER_SEC)
                .withBands(Collections.singleton(band));
        if (burst) {
            b.burst();
        }
        DefaultMeter m = (DefaultMeter) b.build();
        m.setState(state);
        return m;
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testR09_01_faultIsolatedHydrationPreservesValidRecordsAndDiagnosesFailures() throws Exception {
        SecurityStoreImpl store = new SecurityStoreImpl();
        ConsistentMap<HostKey, HostSecurityRecord> mockMap = mock(ConsistentMap.class);
        Set<Map.Entry<HostKey, Versioned<HostSecurityRecord>>> mockSet = mock(Set.class);
        Iterator<Map.Entry<HostKey, Versioned<HostSecurityRecord>>> mockIt = mock(Iterator.class);

        HostSecurityRecord good1 = sampleHost("AA:BB:CC:00:00:01", "10.10.10.101", "of:0000000000000001");
        HostSecurityRecord good2 = sampleHost("AA:BB:CC:00:00:02", "10.10.10.102", "of:0000000000000001");
        Map.Entry<HostKey, Versioned<HostSecurityRecord>> e1 =
                new AbstractMap.SimpleEntry<>(HostKey.of(good1.getMac(), "None"), new Versioned<>(good1, 1L));
        Map.Entry<HostKey, Versioned<HostSecurityRecord>> e2 =
                new AbstractMap.SimpleEntry<>(HostKey.of(good2.getMac(), "None"), new Versioned<>(good2, 2L));

        AtomicInteger step = new AtomicInteger(0);
        when(mockIt.hasNext()).thenAnswer(inv -> step.get() < 4);
        when(mockIt.next()).thenAnswer(inv -> {
            int s = step.getAndIncrement();
            if (s == 0) return e1;
            if (s == 1) throw new RuntimeException("KryoException: Index 104 out of bounds for length 2");
            if (s == 2) return e2;
            throw new RuntimeException("KryoException: second poisoned HostKey");
        });
        when(mockSet.iterator()).thenReturn(mockIt);
        when(mockMap.entrySet()).thenReturn(mockSet);

        Field f = SecurityStoreImpl.class.getDeclaredField("hostMapV2");
        f.setAccessible(true);
        f.set(store, mockMap);

        HostHydrationSnapshot snap = store.getAllHostsForHydration();
        assertFalse(snap.isComplete());
        assertFalse(snap.isStoreUnavailable());
        assertEquals(2, snap.getHosts().size(), "Valid records must still hydrate");
        assertEquals(2, snap.getDecodeFailures().size(), "Each poisoned entry must be diagnosed individually");
        verify(mockMap, never()).remove(any());
        verify(mockMap, never()).clear();
    }

    @Test
    public void testR09_01_hydrationBackoffStopsTight250msLoop() {
        EnforcementCommandBusImpl bus = new EnforcementCommandBusImpl();
        SecurityStoreService mockStore = mock(SecurityStoreService.class);
        AtomicInteger calls = new AtomicInteger(0);
        when(mockStore.isPendingManualIntentStoreReady()).thenReturn(true);
        when(mockStore.getAllPendingManualIntents()).thenReturn(Collections.singletonMap("AA:BB:CC:00:00:09", "{}"));
        when(mockStore.getAllHostsForHydration()).thenAnswer(inv -> {
            calls.incrementAndGet();
            return new HostHydrationSnapshot(
                    Collections.singletonList(sampleHost("AA:BB:CC:00:00:01", "10.10.10.101", "of:0000000000000001")),
                    Collections.singletonList("ENTRY_DECODE_ERROR[idx=1]:KryoException"),
                    false);
        });
        bus.setSecurityStore(mockStore);
        bus.activate();
        try {
            assertFalse(bus.isHydrated(), "Partial hydration must NEVER report hydrated=true");
            assertEquals(1, bus.getHydrationDecodeFailureCount());
            assertNotNull(bus.getHydrationError());
            int afterActivate = calls.get();
            assertEquals(0, bus.retryPendingCommands());
            assertEquals(0, bus.retryPendingCommands());
            assertEquals(afterActivate, calls.get(), "Backoff must suppress immediate retryPendingCommands re-scan");
        } finally {
            bus.deactivate();
        }
    }

    @Test
    public void testR09_02_durableExportChecksumAndMigrationAbort() {
        HostSecurityRecord h = sampleHost("AA:BB:CC:00:00:05", "10.10.10.105", "of:0000000000000001");
        Map<String, String> intents = Collections.singletonMap("AA:BB:CC:00:00:05", "{\"intentType\":\"BLOCK\",\"intentGeneration\":1}");
        String ck = DurableStateExportUtil.computeChecksum(intents, Collections.singletonList(h), Collections.emptyList());
        DurableExportSnapshot good = new DurableExportSnapshot(intents, Collections.singletonList(h), Collections.emptyList(), false, ck, "2026-12-26T00:00:00Z");
        assertTrue(good.isComplete());
        assertTrue(DurableStateExportUtil.verifyExportChecksum(good));
        assertDoesNotThrow(() -> DurableStateExportUtil.assertMigrationSafe(good));

        DurableExportSnapshot partial = new DurableExportSnapshot(intents, Collections.singletonList(h), Collections.singletonList("BAD_KEY"), false,
                DurableStateExportUtil.computeChecksum(intents, Collections.singletonList(h), Collections.singletonList("BAD_KEY")), "2026-12-26T00:00:00Z");
        assertFalse(partial.isComplete());
        assertThrows(IllegalStateException.class, () -> DurableStateExportUtil.assertMigrationSafe(partial));

        DurableExportSnapshot tampered = new DurableExportSnapshot(intents, Collections.singletonList(h), Collections.emptyList(), false, "deadbeef", "2026-12-26T00:00:00Z");
        assertFalse(DurableStateExportUtil.verifyExportChecksum(tampered));
        assertThrows(IllegalStateException.class, () -> DurableStateExportUtil.assertMigrationSafe(tampered));
    }

    @Test
    public void testR09_03_meterReuseBurstSymmetryDeviceIsolationAndGatewayImmunity() {
        MeterManagerImpl mgr = new MeterManagerImpl();
        MeterService mockMeterSvc = mock(MeterService.class);
        CoreService mockCore = mock(CoreService.class);
        when(mockCore.registerApplication(SecurityConstants.APP_ID)).thenReturn(APP_ID);

        Map<String, List<Meter>> byDev = new HashMap<>();
        List<MeterRequest> withdrawnReqs = new ArrayList<>();
        AtomicLong idGen = new AtomicLong(10);

        when(mockMeterSvc.submit(any(MeterRequest.class))).thenAnswer(inv -> {
            MeterRequest req = inv.getArgument(0);
            long id = idGen.getAndIncrement();
            Meter m = buildMeter(req.deviceId(), id, 512, req.isBurst(), MeterState.ADDED);
            byDev.computeIfAbsent(req.deviceId().toString(), k -> new ArrayList<>()).add(m);
            return m;
        });
        when(mockMeterSvc.getMeters(any(DeviceId.class))).thenAnswer(inv ->
                new ArrayList<>(byDev.getOrDefault(inv.getArgument(0).toString(), Collections.emptyList())));
        when(mockMeterSvc.getAllMeters()).thenAnswer(inv -> {
            List<Meter> all = new ArrayList<>();
            byDev.values().forEach(all::addAll);
            return all;
        });
        doAnswer(inv -> {
            withdrawnReqs.add(inv.getArgument(0));
            return null;
        }).when(mockMeterSvc).withdraw(any(MeterRequest.class), any(MeterCellId.class));

        mgr.setCoreService(mockCore);
        mgr.setMeterService(mockMeterSvc);

        // Gateway immunity
        HostSecurityRecord gw = sampleHost("6E:8C:20:2A:6F:11", "10.10.10.1", "of:0000000000000001");
        assertThrows(SecurityException.class, () -> mgr.createMeters(gw, MeterProfile.LOW, 512, "tx-gw"));

        // Create & reuse matching ADDED meters on dev1
        HostSecurityRecord hDev1 = sampleHost("AA:BB:CC:00:00:11", "10.10.10.111", "of:0000000000000001");
        List<String> first = mgr.createMeters(hDev1, MeterProfile.LOW, 512, "tx-1");
        List<String> reused = mgr.createMeters(hDev1, MeterProfile.LOW, 512, "tx-2");
        assertEquals(first, reused, "Identical (deviceId, mac, rate, burst, unit) must reuse ADDED meters");
        verify(mockMeterSvc, times(2)).submit(any(MeterRequest.class));

        // Different switch must NOT reuse dev1's meter IDs
        HostSecurityRecord hDev2 = sampleHost("AA:BB:CC:00:00:11", "10.10.10.111", "of:0000000000000002");
        List<String> dev2Ids = mgr.createMeters(hDev2, MeterProfile.LOW, 512, "tx-3");
        assertNotEquals(first, dev2Ids);
        verify(mockMeterSvc, times(4)).submit(any(MeterRequest.class));

        // Symmetric burst() on withdraw
        int withdrawn = mgr.removeAllMeters("AA:BB:CC:00:00:11");
        assertEquals(4, withdrawn);
        assertEquals(4, withdrawnReqs.size());
        for (MeterRequest wr : withdrawnReqs) {
            assertTrue(wr.isBurst(), "Withdraw request must preserve isBurst()=true symmetrically");
        }
        assertEquals(4, mgr.getPendingRemovalMeterCount(), "Unconfirmed removals must stay tracked");
    }

    @Test
    public void testR09_05_dirtyMeterTableBreakerAbortsAllocationUntilVerifiedClean() {
        MeterManagerImpl mgr = new MeterManagerImpl();
        MeterService mockMeterSvc = mock(MeterService.class);
        CoreService mockCore = mock(CoreService.class);
        when(mockCore.registerApplication(SecurityConstants.APP_ID)).thenReturn(APP_ID);

        DeviceId dev1 = DeviceId.deviceId("of:0000000000000001");
        List<Meter> stuckMeters = new ArrayList<>();
        AtomicLong idGen = new AtomicLong(50);

        when(mockMeterSvc.submit(any(MeterRequest.class))).thenAnswer(inv -> {
            Meter m = buildMeter(dev1, idGen.getAndIncrement(), 512, true, MeterState.PENDING_REMOVE);
            stuckMeters.add(m);
            return m;
        });
        when(mockMeterSvc.getMeters(dev1)).thenAnswer(inv -> new ArrayList<>(stuckMeters));
        when(mockMeterSvc.getAllMeters()).thenAnswer(inv -> new ArrayList<>(stuckMeters));

        mgr.setCoreService(mockCore);
        mgr.setMeterService(mockMeterSvc);

        HostSecurityRecord h = sampleHost("AA:BB:CC:00:00:22", "10.10.10.122", "of:0000000000000001");
        List<String> initial = mgr.createMeters(h, MeterProfile.LOW, 512, "tx-init");
        assertEquals(2, initial.size());
        mgr.removeAllMeters(h.getMac());

        // 5 consecutive allocation attempts must NOT leak more meters — must throw METER_TABLE_DIRTY
        for (int i = 0; i < 5; i++) {
            IllegalStateException ex = assertThrows(IllegalStateException.class,
                    () -> mgr.createMeters(h, MeterProfile.LOW, 512, "tx-retry-" + System.nanoTime()));
            assertTrue(ex.getMessage().contains("METER_TABLE_DIRTY"));
        }
        verify(mockMeterSvc, times(2)).submit(any(MeterRequest.class));
        assertTrue(mgr.isMeterTableDirty());
        assertFalse(mgr.clearMeterTableDirtyIfClean("of:0000000000000001"), "Cannot clear while meters remain");

        // Once meters actually disappear, breaker reopens cleanly
        stuckMeters.clear();
        assertTrue(mgr.clearMeterTableDirtyIfClean("of:0000000000000001"));
        assertFalse(mgr.isMeterTableDirty());
    }

    @Test
    public void testR17_reallocatedMeterIdsDoNotTripDirtyBreakerForPreviousHost() {
        MeterManagerImpl mgr = new MeterManagerImpl();
        MeterService mockMeterSvc = mock(MeterService.class);
        CoreService mockCore = mock(CoreService.class);
        when(mockCore.registerApplication(SecurityConstants.APP_ID)).thenReturn(APP_ID);

        DeviceId dev1 = DeviceId.deviceId("of:0000000000000001");
        List<Meter> liveMeters = new ArrayList<>();
        // Sequence: host A gets [2, 3]; host B gets recycled [2, 3] (ADDED); host A later gets [4, 5]
        long[] ids = {2L, 3L, 2L, 3L, 4L, 5L};
        java.util.concurrent.atomic.AtomicInteger idx = new java.util.concurrent.atomic.AtomicInteger(0);

        when(mockMeterSvc.submit(any(MeterRequest.class))).thenAnswer(inv -> {
            long id = ids[idx.getAndIncrement()];
            Meter m = buildMeter(dev1, id, 512, true, MeterState.ADDED);
            liveMeters.removeIf(existing -> existing.meterCellId().equals(m.meterCellId()));
            liveMeters.add(m);
            return m;
        });
        when(mockMeterSvc.getMeters(dev1)).thenAnswer(inv -> new ArrayList<>(liveMeters));
        when(mockMeterSvc.getAllMeters()).thenAnswer(inv -> new ArrayList<>(liveMeters));

        mgr.setCoreService(mockCore);
        mgr.setMeterService(mockMeterSvc);

        HostSecurityRecord hostA = sampleHost("02:17:17:00:00:F4", "10.10.10.244", "of:0000000000000001");
        HostSecurityRecord hostB = sampleHost("02:17:17:00:00:F1", "10.10.10.241", "of:0000000000000001");

        // Host A allocates [2, 3] and withdraws them (simulating transition to ISOLATE/BLOCK)
        assertEquals(Arrays.asList("2", "3"), mgr.createMeters(hostA, MeterProfile.LOW, 512, "tx-a1"));
        assertEquals(2, mgr.removeAllMeters(hostA.getMac()));
        assertEquals(2, mgr.getPendingRemovalMeterCount());

        // Host B allocates and ONOS recycles freed IDs [2, 3] as ADDED for Host B
        assertEquals(Arrays.asList("2", "3"), mgr.createMeters(hostB, MeterProfile.LOW, 512, "tx-b1"));
        assertEquals(0, mgr.getPendingRemovalMeterCount(),
                "Reallocated ADDED meter IDs owned by host B must clear host A pending removal");

        // Host A later restores to 512 kbps -> MUST allocate [4, 5], NOT trip METER_TABLE_DIRTY!
        assertEquals(Arrays.asList("4", "5"), mgr.createMeters(hostA, MeterProfile.LOW, 512, "tx-a2"));
        assertFalse(mgr.isMeterTableDirty());
    }

    @Test
    public void testR09_08_securityWebResourceReportsDegradedOnHydrationOrDirtyMeter() throws Exception {
        SecurityStoreService store = mock(SecurityStoreService.class);
        ProtectedAssetsRegistryService reg = mock(ProtectedAssetsRegistryService.class);
        when(reg.getRegistryState()).thenReturn(org.sdnsentinel.security.model.RegistryState.READY);
        PolicyEngineService pol = mock(PolicyEngineService.class);
        EnforcementCommandBus bus = mock(EnforcementCommandBus.class);
        MeterManagerService meterMgr = mock(MeterManagerService.class);

        when(bus.isHydrated()).thenReturn(false);
        when(bus.getHydrationDecodeFailureCount()).thenReturn(1);
        when(bus.getHydrationError()).thenReturn("KryoException HostKey");
        when(bus.isMeterDirtyBreakerOpen()).thenReturn(true);
        when(meterMgr.isMeterTableDirty()).thenReturn(true);
        when(meterMgr.getPendingRemovalMeterCount()).thenReturn(4);
        when(meterMgr.getMeterHealthReason()).thenReturn("stuck PENDING_REMOVE");

        SecurityWebResource res = new SecurityWebResource() {
            @Override
            @SuppressWarnings("unchecked")
            public <T> T get(Class<T> serviceClass) {
                if (serviceClass == SecurityStoreService.class) return (T) store;
                if (serviceClass == ProtectedAssetsRegistryService.class) return (T) reg;
                if (serviceClass == PolicyEngineService.class) return (T) pol;
                if (serviceClass == EnforcementCommandBus.class) return (T) bus;
                if (serviceClass == MeterManagerService.class) return (T) meterMgr;
                return null;
            }
        };
        Response r = res.getHealthDetails();
        assertEquals(200, r.getStatus());
        JsonNode json = new ObjectMapper().readTree(r.getEntity().toString());
        assertEquals("DEGRADED", json.get("overall").asText());
        assertEquals("DEGRADED", json.get("storage").asText());
        assertEquals("DEGRADED", json.get("eventBus").asText());
        assertEquals("DIRTY", json.get("meterSubsystem").asText());
        assertEquals(4, json.get("pendingRemovalMeters").asInt());
        assertEquals(1, json.get("hydrationDecodeFailures").asInt());
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testR10_H1_nonAdvancingIteratorBailsOutAndEagerEntrySetFallsBack() throws Exception {
        // Case 1: Non-advancing iterator throws forever -> bails out cleanly after 3 consecutive errors
        SecurityStoreImpl store1 = new SecurityStoreImpl();
        ConsistentMap<HostKey, HostSecurityRecord> stuckMap = mock(ConsistentMap.class);
        Set<Map.Entry<HostKey, Versioned<HostSecurityRecord>>> stuckSet = mock(Set.class);
        Iterator<Map.Entry<HostKey, Versioned<HostSecurityRecord>>> stuckIt = mock(Iterator.class);
        when(stuckIt.hasNext()).thenReturn(true);
        when(stuckIt.next()).thenThrow(new RuntimeException("KryoException: stuck cursor"));
        when(stuckSet.iterator()).thenReturn(stuckIt);
        when(stuckMap.entrySet()).thenReturn(stuckSet);
        when(stuckMap.keySet()).thenReturn(Collections.emptySet());
        Field f = SecurityStoreImpl.class.getDeclaredField("hostMapV2");
        f.setAccessible(true);
        f.set(store1, stuckMap);

        HostHydrationSnapshot stuckSnap = store1.getAllHostsForHydration();
        assertFalse(stuckSnap.isComplete());
        assertTrue(stuckSnap.isStoreUnavailable());
        verify(stuckIt, times(3)).next();
        assertTrue(stuckSnap.getDecodeFailures().stream().anyMatch(s -> s.contains("ITER_BAILOUT_NON_ADVANCING")));

        // Case 2: Eager entrySet() throws RuntimeException -> falls back to per-key scan rescuing valid record
        SecurityStoreImpl store2 = new SecurityStoreImpl();
        ConsistentMap<HostKey, HostSecurityRecord> eagerMap = mock(ConsistentMap.class);
        HostKey goodKey = HostKey.of("AA:BB:CC:00:00:71", "None");
        HostKey badKey = HostKey.of("AA:BB:CC:00:00:72", "None");
        HostSecurityRecord goodRec = sampleHost("AA:BB:CC:00:00:71", "10.10.10.171", "of:0000000000000001");
        when(eagerMap.entrySet()).thenThrow(new RuntimeException("KryoException: eager decode failure"));
        when(eagerMap.keySet()).thenReturn(new java.util.LinkedHashSet<>(Arrays.asList(goodKey, badKey)));
        when(eagerMap.get(goodKey)).thenReturn(new Versioned<>(goodRec, 1L));
        when(eagerMap.get(badKey)).thenThrow(new RuntimeException("KryoException: bad key"));
        f.set(store2, eagerMap);

        HostHydrationSnapshot rescued = store2.getAllHostsForHydration();
        assertFalse(rescued.isComplete());
        assertEquals(1, rescued.getHosts().size(), "Valid record must be rescued via per-key fallback");
        assertTrue(rescued.getDecodeFailures().size() >= 2);
    }

    @Test
    public void testR10_H2_and_M2_negativeNanoTimePartialSkipsCleanupAndRollbackCooldownSeparate() throws Exception {
        EnforcementCommandBusImpl bus = new EnforcementCommandBusImpl();
        SecurityStoreService mockStore = mock(SecurityStoreService.class);
        String mac = "AA:BB:CC:00:00:88";
        when(mockStore.isPendingManualIntentStoreReady()).thenReturn(true);
        when(mockStore.getAllPendingManualIntents()).thenReturn(Collections.singletonMap(
                mac,
                "{\"commandId\":\"cmd-1\",\"intentType\":\"BLOCK\",\"intentGeneration\":5,\"basePolicyVersion\":1}"));
        when(mockStore.getAllHostsForHydration()).thenReturn(new HostHydrationSnapshot(
                Collections.singletonList(sampleHost(mac, "10.10.10.188", "of:0000000000000001")),
                Collections.singletonList("ENTRY_DECODE_ERROR[idx=0]:KryoException"),
                false));
        bus.setSecurityStore(mockStore);
        bus.activate();
        try {
            // Reset invocation count after activate()'s initial hydration scan
            clearInvocations(mockStore);
            // Simulate unhydrated state with nextHydrationAttemptMonoNs = Long.MAX_VALUE and hasHydrationBackoff = false
            Field nextField = EnforcementCommandBusImpl.class.getDeclaredField("nextHydrationAttemptMonoNs");
            nextField.setAccessible(true);
            nextField.setLong(bus, Long.MAX_VALUE);
            Field flagField = EnforcementCommandBusImpl.class.getDeclaredField("hasHydrationBackoff");
            flagField.setAccessible(true);
            ((java.util.concurrent.atomic.AtomicBoolean) flagField.get(bus)).set(false);

            bus.retryPendingCommands();
            verify(mockStore, atLeastOnce()).getAllHostsForHydration();
            assertFalse(bus.isHydrated());
            // R10-M2: Partial hydration MUST NOT remove any pending manual intent
            verify(mockStore, never()).removePendingManualIntentIfMatches(any(), any(), anyLong());

            // R10-M2: ROLLBACK_INCOMPLETE must NOT trip isMeterDirtyBreakerOpen()
            Field rbField = EnforcementCommandBusImpl.class.getDeclaredField("rollbackIncompleteCooldownUntilMs");
            rbField.setAccessible(true);
            ((java.util.concurrent.atomic.AtomicLong) rbField.get(bus)).set(System.currentTimeMillis() + 30_000L);
            assertTrue(bus.isRollbackIncompleteCooldownOpen());
            assertFalse(bus.isMeterDirtyBreakerOpen());
        } finally {
            bus.deactivate();
        }
    }

    @Test
    public void testR10_H3_H4_M3_meterRemovalReconcileDisconnectedGuardAndBandDirectionReuse() {
        MeterManagerImpl mgr = new MeterManagerImpl();
        MeterService mockMeterSvc = mock(MeterService.class);
        CoreService mockCore = mock(CoreService.class);
        org.onosproject.net.device.DeviceService mockDevSvc = mock(org.onosproject.net.device.DeviceService.class);
        when(mockCore.registerApplication(SecurityConstants.APP_ID)).thenReturn(APP_ID);

        DeviceId dev1 = DeviceId.deviceId("of:0000000000000001");
        List<Meter> devMeters = new ArrayList<>();
        AtomicLong idGen = new AtomicLong(200);
        when(mockDevSvc.isAvailable(dev1)).thenReturn(true);
        when(mockMeterSvc.submit(any(MeterRequest.class))).thenAnswer(inv -> {
            MeterRequest req = inv.getArgument(0);
            Band b = req.bands().iterator().next();
            Meter m = buildMeter(req.deviceId(), idGen.getAndIncrement(), b.rate(), req.isBurst(), MeterState.ADDED);
            devMeters.add(m);
            return m;
        });
        when(mockMeterSvc.getMeters(dev1)).thenAnswer(inv -> new ArrayList<>(devMeters));
        when(mockMeterSvc.getAllMeters()).thenAnswer(inv -> new ArrayList<>(devMeters));

        mgr.setCoreService(mockCore);
        mgr.setMeterService(mockMeterSvc);
        mgr.setDeviceService(mockDevSvc);

        // R10-H4: null / blank deviceId must return false (no NPE)
        assertFalse(mgr.clearMeterTableDirtyIfClean(null));
        assertFalse(mgr.clearMeterTableDirtyIfClean("   "));

        // R10-M3: create meters, reverse list order -> reuse returns [OUT, IN] in deterministic order
        HostSecurityRecord h = sampleHost("AA:BB:CC:00:00:33", "10.10.10.133", "of:0000000000000001");
        List<String> created = mgr.createMeters(h, MeterProfile.LOW, 512, "tx-dir-1");
        Collections.reverse(devMeters);
        List<String> reused = mgr.createMeters(h, MeterProfile.LOW, 512, "tx-dir-2");
        assertEquals(created, reused, "Reuse must preserve [OUT, IN] order regardless of getMeters() iteration order");

        // R10-M3: mutate actual switch band rate -> reuse MUST NOT match stale cache
        devMeters.clear();
        devMeters.add(buildMeter(dev1, 200, 9999, true, MeterState.ADDED));
        devMeters.add(buildMeter(dev1, 201, 9999, true, MeterState.ADDED));
        List<String> recreated = mgr.createMeters(h, MeterProfile.LOW, 512, "tx-band-mismatch");
        assertNotEquals(created, recreated);

        // R10-H3 + PG-02 (R09.2-L1): removeMeterById tracks while present; repeated reads within TTL throttle getMeters();
        // after TTL expires (simulated via ttl=0), absent meter auto-prunes ID: pending entry.
        String targetId = recreated.get(0);
        assertTrue(mgr.removeMeterById(targetId, "of:0000000000000001"));
        clearInvocations(mockMeterSvc);
        assertTrue(mgr.getPendingRemovalMeterCount() >= 1);
        devMeters.removeIf(m -> MeterManagerImpl.matchesMeterId(m.meterCellId(), targetId));
        assertTrue(mgr.getPendingRemovalMeterCount() >= 1, "Within TTL window, read poll must stay cached and skip getMeters()");
        verify(mockMeterSvc, times(1)).getMeters(dev1);
        mgr.setHealthPruneTtlMs(0L);
        assertEquals(0, mgr.getPendingRemovalMeterCount(), "Once TTL expires, absent meter must auto-prune ID: pending entry");
        mgr.setHealthPruneTtlMs(MeterManagerImpl.DEFAULT_HEALTH_PRUNE_TTL_MS);

        // R10-H4: disconnected switch MUST refuse clearing dirty flag even with empty meter list
        devMeters.clear();
        when(mockDevSvc.isAvailable(dev1)).thenReturn(false);
        assertFalse(mgr.clearMeterTableDirtyIfClean("of:0000000000000001"));
        when(mockDevSvc.isAvailable(dev1)).thenReturn(true);
        assertTrue(mgr.clearMeterTableDirtyIfClean("of:0000000000000001"));
    }

    @Test
    public void testR10_H5_exportFailsClosedOnUnreadyIntentStoreAndLengthPrefixedChecksum() {
        SecurityStoreImpl store = new SecurityStoreImpl();
        DurableExportSnapshot snap = store.exportDurableState();
        assertTrue(snap.isStoreUnavailable());
        assertFalse(snap.isComplete());
        assertThrows(IllegalStateException.class, () -> DurableStateExportUtil.assertMigrationSafe(snap));

        // Length-prefixed checksum prevents delimiter collision and covers policy/scores
        Map<String, String> m1 = Collections.singletonMap("A|B", "C");
        Map<String, String> m2 = Collections.singletonMap("A", "B=C");
        assertNotEquals(
                DurableStateExportUtil.computeChecksum(m1, Collections.emptyList(), Collections.emptyList()),
                DurableStateExportUtil.computeChecksum(m2, Collections.emptyList(), Collections.emptyList()));

        HostSecurityRecord h1 = sampleHost("AA:BB:CC:00:00:44", "10.10.10.144", "of:0000000000000001").withUpdatedScores(80f, 90f, 10f);
        HostSecurityRecord h2 = sampleHost("AA:BB:CC:00:00:44", "10.10.10.144", "of:0000000000000001").withUpdatedScores(80f, 50f, 40f);
        assertNotEquals(
                DurableStateExportUtil.computeChecksum(Collections.emptyMap(), Collections.singletonList(h1), Collections.emptyList()),
                DurableStateExportUtil.computeChecksum(Collections.emptyMap(), Collections.singletonList(h2), Collections.emptyList()));
    }

    @Test
    public void testR10_M1_securityWebResourceDegradesOnNullMeterMgrErrorAndKeepsDirtyPrecedence() throws Exception {
        SecurityStoreService store = mock(SecurityStoreService.class);
        ProtectedAssetsRegistryService reg = mock(ProtectedAssetsRegistryService.class);
        when(reg.getRegistryState()).thenReturn(org.sdnsentinel.security.model.RegistryState.READY);
        PolicyEngineService pol = mock(PolicyEngineService.class);
        EnforcementCommandBus bus = mock(EnforcementCommandBus.class);
        MeterManagerService meterMgr = mock(MeterManagerService.class);

        // Case 1: bus hydrated=true, hydrationFailures=1, breaker open, meterMgr not dirty + pendingRemoval=2 -> MUST stay DIRTY & serializer DEGRADED
        when(bus.isHydrated()).thenReturn(true);
        when(bus.getHydrationDecodeFailureCount()).thenReturn(1);
        when(bus.isMeterDirtyBreakerOpen()).thenReturn(true);
        when(meterMgr.isMeterTableDirty()).thenReturn(false);
        when(meterMgr.getPendingRemovalMeterCount()).thenReturn(2);
        when(meterMgr.getPendingAddMeterCount()).thenReturn(3);

        SecurityWebResource res = new SecurityWebResource() {
            @Override
            @SuppressWarnings("unchecked")
            public <T> T get(Class<T> serviceClass) {
                if (serviceClass == SecurityStoreService.class) return (T) store;
                if (serviceClass == ProtectedAssetsRegistryService.class) return (T) reg;
                if (serviceClass == PolicyEngineService.class) return (T) pol;
                if (serviceClass == EnforcementCommandBus.class) return (T) bus;
                if (serviceClass == MeterManagerService.class) return (T) meterMgr;
                return null;
            }
        };
        JsonNode j1 = new ObjectMapper().readTree(res.getHealthDetails().getEntity().toString());
        assertEquals("DIRTY", j1.get("meterSubsystem").asText());
        assertEquals("DEGRADED", j1.get("serializer").asText());
        assertEquals(3, j1.get("pendingAddMeters").asInt());

        // Case 2: meterMgr == null & cmdBus throws -> DEGRADED, ERROR/DOWN (never UP!)
        SecurityWebResource errRes = new SecurityWebResource() {
            @Override
            @SuppressWarnings("unchecked")
            public <T> T get(Class<T> serviceClass) {
                if (serviceClass == SecurityStoreService.class) return (T) store;
                if (serviceClass == ProtectedAssetsRegistryService.class) return (T) reg;
                if (serviceClass == PolicyEngineService.class) return (T) pol;
                if (serviceClass == EnforcementCommandBus.class) throw new RuntimeException("OSGi boom");
                return null;
            }
        };
        JsonNode j2 = new ObjectMapper().readTree(errRes.getHealthDetails().getEntity().toString());
        assertEquals("DEGRADED", j2.get("overall").asText());
        assertEquals("ERROR", j2.get("eventBus").asText());
        assertEquals("DOWN", j2.get("meterSubsystem").asText());
        assertFalse(j2.get("rollbackIncompleteCooldownOpen").asBoolean());
    }

    @Test
    @SuppressWarnings("unchecked")
    public void testPG01_R09_2_L3_vlanIdChangesKeyedExportChecksum() throws Exception {
        HostSecurityRecord r1 = sampleHost("AA:BB:CC:00:00:55", "10.10.10.155", "of:0000000000000001");
        HostSecurityRecord r2 = sampleHost("AA:BB:CC:00:00:55", "10.10.10.155", "of:0000000000000001");
        assertEquals(r1, r2, "Records are identical; only HostKey.vlanId differs");

        Map<HostKey, HostSecurityRecord> vlan10 = Collections.singletonMap(HostKey.of("AA:BB:CC:00:00:55", "VLAN-10"), r1);
        Map<HostKey, HostSecurityRecord> vlan20 = Collections.singletonMap(HostKey.of("AA:BB:CC:00:00:55", "VLAN-20"), r2);
        Map<String, String> intents = Collections.emptyMap();

        String ck10 = DurableStateExportUtil.computeKeyedChecksum(intents, vlan10, Collections.emptyList());
        String ck20 = DurableStateExportUtil.computeKeyedChecksum(intents, vlan20, Collections.emptyList());
        assertNotEquals(ck10, ck20, "Two records differing only in HostKey.vlanId MUST produce different checksums");

        DurableExportSnapshot snap10 = new DurableExportSnapshot(
                intents, vlan10, Collections.singletonList(r1), Collections.emptyList(), false, ck10, "2026-12-27T00:00:00Z");
        assertTrue(snap10.hasKeyedHosts());
        assertTrue(DurableStateExportUtil.verifyExportChecksum(snap10));
        assertDoesNotThrow(() -> DurableStateExportUtil.assertMigrationSafe(snap10));

        // Swapping VLAN key while reusing vlan10 checksum must fail verification
        DurableExportSnapshot tamperedVlan = new DurableExportSnapshot(
                intents, vlan20, Collections.singletonList(r2), Collections.emptyList(), false, ck10, "2026-12-27T00:00:00Z");
        assertFalse(DurableStateExportUtil.verifyExportChecksum(tamperedVlan));
        assertThrows(IllegalStateException.class, () -> DurableStateExportUtil.assertMigrationSafe(tamperedVlan));

        // Verify SecurityStoreImpl.exportDurableState() preserves HostKey.vlanId end-to-end
        SecurityStoreImpl store = new SecurityStoreImpl();
        ConsistentMap<HostKey, HostSecurityRecord> mockHostMap = mock(ConsistentMap.class);
        ConsistentMap<String, String> mockIntentMap = mock(ConsistentMap.class);
        org.onosproject.store.service.AtomicCounter mockCounter = mock(org.onosproject.store.service.AtomicCounter.class);
        Map<HostKey, Versioned<HostSecurityRecord>> backing = new java.util.TreeMap<>();
        backing.put(HostKey.of("AA:BB:CC:00:00:55", "VLAN-10"), new Versioned<>(r1, 1L));
        when(mockHostMap.entrySet()).thenReturn(backing.entrySet());
        when(mockIntentMap.asJavaMap()).thenReturn(Collections.emptyMap());
        store.setHostMapV2(mockHostMap);
        store.setPendingIntentMap(mockIntentMap);
        store.setPendingIntentSlotCounter(mockCounter);
        store.setPendingIntentGenCounter(mockCounter);

        DurableExportSnapshot exported10 = store.exportDurableState();
        assertTrue(exported10.isComplete());
        assertTrue(exported10.hasKeyedHosts());
        assertEquals(ck10, exported10.getSha256Checksum());
        assertTrue(DurableStateExportUtil.verifyExportChecksum(exported10));

        backing.clear();
        backing.put(HostKey.of("AA:BB:CC:00:00:55", "VLAN-20"), new Versioned<>(r2, 1L));
        DurableExportSnapshot exported20 = store.exportDurableState();
        assertEquals(ck20, exported20.getSha256Checksum());
        assertNotEquals(exported10.getSha256Checksum(), exported20.getSha256Checksum());
    }

    @Test
    public void testPG02_R09_2_L1_pendingAddAndRemovalPollingThrottledOnRepeatedPolls() {
        MeterManagerImpl mgr = new MeterManagerImpl();
        MeterService mockMeterSvc = mock(MeterService.class);
        CoreService mockCore = mock(CoreService.class);
        when(mockCore.registerApplication(SecurityConstants.APP_ID)).thenReturn(APP_ID);
        DeviceId dev1 = DeviceId.deviceId("of:0000000000000001");
        Meter pendingAdd = buildMeter(dev1, 301, 512, true, MeterState.PENDING_ADD);
        when(mockMeterSvc.getMeters(dev1)).thenReturn(Collections.singletonList(pendingAdd));
        when(mockMeterSvc.getAllMeters()).thenReturn(Collections.singletonList(pendingAdd));
        mgr.setCoreService(mockCore);
        mgr.setMeterService(mockMeterSvc);

        // Simulate 10 rapid /health/details polls for pending-add meters -> only 1 getAllMeters() call
        for (int i = 0; i < 10; i++) {
            assertEquals(1, mgr.getPendingAddMeterCount());
        }
        verify(mockMeterSvc, times(1)).getAllMeters();

        // Fail-safe during Atomix stall exception: keeps pending entry and does not hammer getMeters()
        assertTrue(mgr.removeMeterById("301", "of:0000000000000001"));
        clearInvocations(mockMeterSvc);
        when(mockMeterSvc.getMeters(dev1)).thenThrow(new RuntimeException("Atomix timeout"));
        for (int i = 0; i < 10; i++) {
            assertEquals(1, mgr.getPendingRemovalMeterCount());
        }
        verify(mockMeterSvc, times(1)).getMeters(dev1);
    }

    @Test
    public void testPG02_R09_2_L2_and_healthTruthfulnessFields() throws Exception {
        SecurityStoreService unhealthyStore = mock(
                SecurityStoreService.class,
                withSettings().extraInterfaces(org.sdnsentinel.security.service.HealthService.class));
        org.sdnsentinel.security.service.HealthService hs =
                (org.sdnsentinel.security.service.HealthService) unhealthyStore;
        when(hs.isStorageHealthy()).thenReturn(false);
        when(hs.isSerializerReady()).thenReturn(false);
        when(hs.isClusterReady()).thenReturn(false);

        ProtectedAssetsRegistryService reg = mock(ProtectedAssetsRegistryService.class);
        when(reg.getRegistryState()).thenReturn(org.sdnsentinel.security.model.RegistryState.READY);
        PolicyEngineService pol = mock(PolicyEngineService.class);
        EnforcementCommandBus bus = mock(EnforcementCommandBus.class);
        MeterManagerService meterMgr = mock(MeterManagerService.class);
        org.onosproject.net.device.DeviceService devSvc = mock(org.onosproject.net.device.DeviceService.class);

        when(bus.isHydrated()).thenReturn(true);
        when(bus.isRollbackIncompleteCooldownOpen()).thenReturn(true);
        when(devSvc.getAvailableDeviceCount()).thenReturn(0);
        when(devSvc.getDeviceCount()).thenReturn(0);

        SecurityWebResource res = new SecurityWebResource() {
            @Override
            @SuppressWarnings("unchecked")
            public <T> T get(Class<T> serviceClass) {
                if (serviceClass == SecurityStoreService.class) return (T) unhealthyStore;
                if (serviceClass == ProtectedAssetsRegistryService.class) return (T) reg;
                if (serviceClass == PolicyEngineService.class) return (T) pol;
                if (serviceClass == EnforcementCommandBus.class) return (T) bus;
                if (serviceClass == MeterManagerService.class) return (T) meterMgr;
                if (serviceClass == org.onosproject.net.device.DeviceService.class) return (T) devSvc;
                return null;
            }
        };
        JsonNode json = new ObjectMapper().readTree(res.getHealthDetails().getEntity().toString());
        assertEquals("DEGRADED", json.get("overall").asText());
        assertEquals("DOWN", json.get("storage").asText());
        assertEquals("DEGRADED", json.get("serializer").asText());
        assertEquals("DOWN", json.get("cluster").asText());
        assertTrue(json.get("rollbackIncompleteCooldownOpen").asBoolean());
        assertEquals(0, json.get("availableDevices").asInt());
        assertEquals(0, json.get("totalDevices").asInt());

        // Healthy baseline with 1 device and cooldown closed -> overall UP, cooldown false
        when(hs.isStorageHealthy()).thenReturn(true);
        when(hs.isSerializerReady()).thenReturn(true);
        when(hs.isClusterReady()).thenReturn(true);
        when(bus.isRollbackIncompleteCooldownOpen()).thenReturn(false);
        when(devSvc.getAvailableDeviceCount()).thenReturn(1);
        when(devSvc.getDeviceCount()).thenReturn(1);
        JsonNode okJson = new ObjectMapper().readTree(res.getHealthDetails().getEntity().toString());
        assertEquals("UP", okJson.get("overall").asText());
        assertFalse(okJson.get("rollbackIncompleteCooldownOpen").asBoolean());
        assertEquals(1, okJson.get("availableDevices").asInt());
    }

    @Test
    public void testR23_macKeyPendingRemovalPrunesSafelyWithoutNextAllocation() throws Exception {
        DeviceId dev1 = DeviceId.deviceId("of:0000000000000001");
        String macA = "B2:C2:BB:19:21:DD";
        String macB = "AA:BB:CC:00:00:77";
        MeterManagerImpl mgr = new MeterManagerImpl();
        MeterService mockMeterSvc = mock(MeterService.class);
        CoreService mockCore = mock(CoreService.class);
        org.onosproject.net.device.DeviceService mockDevSvc = mock(org.onosproject.net.device.DeviceService.class);
        when(mockCore.registerApplication(SecurityConstants.APP_ID)).thenReturn(APP_ID);
        when(mockDevSvc.isAvailable(dev1)).thenReturn(true);
        mgr.setCoreService(mockCore);
        mgr.setMeterService(mockMeterSvc);
        mgr.setDeviceService(mockDevSvc);
        mgr.setHealthPruneTtlMs(0L);

        List<Meter> devMeters = new java.util.concurrent.CopyOnWriteArrayList<>();
        AtomicLong nextId = new AtomicLong(1);
        when(mockMeterSvc.getMeters(dev1)).thenAnswer(inv -> new ArrayList<>(devMeters));
        when(mockMeterSvc.getAllMeters()).thenAnswer(inv -> new ArrayList<>(devMeters));
        when(mockMeterSvc.submit(any(MeterRequest.class))).thenAnswer(inv -> {
            MeterRequest req = inv.getArgument(0);
            Meter m = buildMeter(dev1, nextId.getAndIncrement(), 5000, req.isBurst(), MeterState.ADDED);
            devMeters.add(m);
            return m;
        });

        // 1. RATE_LIMIT -> NORMAL (removeAllMetersForKey stores "<dev>|<MAC>")
        HostSecurityRecord hostA = sampleHost(macA, "10.10.10.145", "of:0000000000000001");
        List<String> idsA = mgr.createMeters(hostA, MeterProfile.HIGH, null, "TX-R23-A1");
        assertEquals(2, idsA.size());
        assertEquals(2, mgr.removeAllMeters(macA));

        // 2. While meters remain PENDING_REMOVE, pending count MUST stay 2
        devMeters.clear();
        for (String id : idsA) {
            devMeters.add(buildMeter(dev1, Long.parseLong(id), 5000, true, MeterState.PENDING_REMOVE));
        }
        assertEquals(2, mgr.getPendingRemovalMeterCount());

        // 3. Also retain while PENDING_ADD or ADDED
        devMeters.clear();
        devMeters.add(buildMeter(dev1, Long.parseLong(idsA.get(0)), 5000, true, MeterState.PENDING_ADD));
        devMeters.add(buildMeter(dev1, Long.parseLong(idsA.get(1)), 5000, true, MeterState.ADDED));
        assertEquals(2, mgr.getPendingRemovalMeterCount());

        // 4. Switch unavailable -> fail closed, keep count at 2 even when inventory is empty
        devMeters.clear();
        when(mockDevSvc.isAvailable(dev1)).thenReturn(false);
        assertEquals(2, mgr.getPendingRemovalMeterCount());

        // 5. getMeters() returns null -> fail closed, keep count at 2
        when(mockDevSvc.isAvailable(dev1)).thenReturn(true);
        when(mockMeterSvc.getMeters(dev1)).thenReturn(null);
        assertEquals(2, mgr.getPendingRemovalMeterCount());

        // 6. getMeters() throws RuntimeException -> fail closed, keep count at 2
        when(mockMeterSvc.getMeters(dev1)).thenThrow(new RuntimeException("Atomix read timeout"));
        assertEquals(2, mgr.getPendingRemovalMeterCount());

        // 7. Confirmed absent on available switch -> auto-prunes to 0 WITHOUT any new meter allocation
        doAnswer(inv -> new ArrayList<>(devMeters)).when(mockMeterSvc).getMeters(dev1);
        assertEquals(0, mgr.getPendingRemovalMeterCount());

        // 8. Reallocated meter IDs: Host A pending entry clears once IDs are ADDED to Host B without affecting Host B
        nextId.set(10);
        List<String> idsA2 = mgr.createMeters(hostA, MeterProfile.HIGH, null, "TX-R23-A2");
        assertEquals(2, mgr.removeAllMeters(macA));
        devMeters.clear();
        nextId.set(10); // Force reuse of IDs 10, 11 for Host B
        HostSecurityRecord hostB = sampleHost(macB, "10.10.10.177", "of:0000000000000001");
        List<String> idsB = mgr.createMeters(hostB, MeterProfile.MEDIUM, null, "TX-R23-B1");
        assertEquals(idsA2, idsB);
        // Simulate stale pending entry for Host A alongside active Host B ownership
        java.lang.reflect.Field prField = MeterManagerImpl.class.getDeclaredField("pendingRemovalMeters");
        prField.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, Set<String>> prMap = (Map<String, Set<String>>) prField.get(mgr);
        prMap.computeIfAbsent("of:0000000000000001|" + macA, k -> java.util.concurrent.ConcurrentHashMap.newKeySet()).addAll(idsA2);
        assertEquals(0, mgr.getPendingRemovalMeterCount(),
                "Host A stale pending entry must clear once meter IDs 10/11 are ADDED to Host B");
        assertTrue(mgr.verifyMetersExist(new java.util.HashSet<>(idsB), "of:0000000000000001"),
                "Host B active meter ownership MUST remain intact when Host A stale pending entry clears");

        // 9. TTL throttle applies to MAC-key pruning too (10 rapid polls -> only 1 getMeters call)
        mgr.setHealthPruneTtlMs(MeterManagerImpl.DEFAULT_HEALTH_PRUNE_TTL_MS);
        assertEquals(2, mgr.removeAllMeters(macB));
        devMeters.clear();
        for (String id : idsB) {
            devMeters.add(buildMeter(dev1, Long.parseLong(id), 1000, true, MeterState.PENDING_REMOVE));
        }
        clearInvocations(mockMeterSvc);
        for (int i = 0; i < 10; i++) {
            assertEquals(2, mgr.getPendingRemovalMeterCount());
        }
        verify(mockMeterSvc, times(1)).getMeters(dev1);

        // 10. Concurrent health polling + pruning remains exception-free and converges cleanly to 0
        devMeters.clear();
        mgr.setHealthPruneTtlMs(0L);
        java.util.concurrent.ExecutorService pool = java.util.concurrent.Executors.newFixedThreadPool(4);
        List<java.util.concurrent.Future<Integer>> futures = new ArrayList<>();
        for (int t = 0; t < 16; t++) {
            futures.add(pool.submit(mgr::getPendingRemovalMeterCount));
        }
        pool.shutdown();
        assertTrue(pool.awaitTermination(5, java.util.concurrent.TimeUnit.SECONDS));
        for (java.util.concurrent.Future<Integer> f : futures) {
            int val = f.get();
            assertTrue(val == 0 || val == 2, "Unexpected intermediate count: " + val);
        }
        assertEquals(0, mgr.getPendingRemovalMeterCount());
    }
}
