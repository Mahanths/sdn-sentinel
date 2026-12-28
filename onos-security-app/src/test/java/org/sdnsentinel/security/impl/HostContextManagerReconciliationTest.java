package org.sdnsentinel.security.impl;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.onlab.packet.IpAddress;
import org.onlab.packet.MacAddress;
import org.onlab.packet.VlanId;
import org.onosproject.cfg.ComponentConfigService;
import org.onosproject.cluster.ClusterService;
import org.onosproject.cluster.ControllerNode;
import org.onosproject.cluster.NodeId;
import org.onosproject.net.DefaultHost;
import org.onosproject.net.DeviceId;
import org.onosproject.net.Host;
import org.onosproject.net.HostId;
import org.onosproject.net.HostLocation;
import org.onosproject.net.PortNumber;
import org.onosproject.net.host.HostEvent;
import org.onosproject.net.host.HostListener;
import org.onosproject.net.host.HostService;
import org.onosproject.net.provider.ProviderId;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.DistributedPrimitive;
import org.onosproject.store.service.MapEventListener;
import org.onosproject.store.service.StorageService;
import org.onosproject.store.service.Versioned;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.model.AttackRecord;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.SecurityStoreService;

import java.lang.reflect.Field;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

/**
 * Deterministic unit tests for Work Package 1: Host Discovery Resilience
 * (periodic ONOS host reconciliation, missed HOST_ADDED recovery, state preservation,
 * concurrency safety, and component deactivation).
 */
public class HostContextManagerReconciliationTest {

    private static class InMemoryConsistentMap<K, V> implements ConsistentMap<K, V> {
        private final Map<K, Versioned<V>> store = new ConcurrentHashMap<>();
        private long versionSeq = 1L;

        @Override public int size() { return store.size(); }
        @Override public boolean isEmpty() { return store.isEmpty(); }
        @Override public boolean containsKey(K key) { return store.containsKey(key); }
        @Override public boolean containsValue(V value) { return false; }
        @Override public Versioned<V> get(K key) { return store.get(key); }
        @Override public Versioned<V> getOrDefault(K key, V defaultValue) {
            return store.getOrDefault(key, new Versioned<>(defaultValue, 0L));
        }

        @Override
        public synchronized Versioned<V> computeIfAbsent(K key, Function<? super K, ? extends V> fn) {
            Versioned<V> cur = store.get(key);
            if (cur == null || cur.value() == null) {
                V val = fn.apply(key);
                if (val == null) return null;
                Versioned<V> next = new Versioned<>(val, ++versionSeq);
                store.put(key, next);
                return next;
            }
            return cur;
        }

        @Override
        public synchronized Versioned<V> compute(K key, BiFunction<? super K, ? super V, ? extends V> fn) {
            Versioned<V> cur = store.get(key);
            V nextVal = fn.apply(key, cur != null ? cur.value() : null);
            if (nextVal == null) {
                store.remove(key);
                return null;
            }
            Versioned<V> next = new Versioned<>(nextVal, ++versionSeq);
            store.put(key, next);
            return next;
        }

        @Override
        public synchronized Versioned<V> computeIfPresent(K key, BiFunction<? super K, ? super V, ? extends V> fn) {
            Versioned<V> cur = store.get(key);
            if (cur == null || cur.value() == null) return null;
            V nextVal = fn.apply(key, cur.value());
            if (nextVal == null) {
                store.remove(key);
                return null;
            }
            Versioned<V> next = new Versioned<>(nextVal, ++versionSeq);
            store.put(key, next);
            return next;
        }

        @Override
        public synchronized Versioned<V> computeIf(K key, Predicate<? super V> cond, BiFunction<? super K, ? super V, ? extends V> fn) {
            return compute(key, fn);
        }

        @Override
        public synchronized Versioned<V> put(K key, V value) {
            return store.put(key, new Versioned<>(value, ++versionSeq));
        }

        @Override
        public synchronized Versioned<V> putAndGet(K key, V value) {
            Versioned<V> next = new Versioned<>(value, ++versionSeq);
            store.put(key, next);
            return next;
        }

        @Override
        public synchronized Versioned<V> remove(K key) {
            return store.remove(key);
        }

        @Override public synchronized void clear() { store.clear(); }
        @Override public Set<K> keySet() { return store.keySet(); }
        @Override public Collection<Versioned<V>> values() { return store.values(); }
        @Override public Set<Map.Entry<K, Versioned<V>>> entrySet() { return store.entrySet(); }

        @Override
        public synchronized Versioned<V> putIfAbsent(K key, V value) {
            Versioned<V> cur = store.get(key);
            if (cur == null) {
                store.put(key, new Versioned<>(value, ++versionSeq));
                return null;
            }
            return cur;
        }

        @Override public synchronized boolean remove(K key, V value) { return false; }

        @Override
        public synchronized boolean remove(K key, long version) {
            Versioned<V> cur = store.get(key);
            if (cur != null && cur.version() == version) {
                store.remove(key);
                return true;
            }
            return false;
        }

        @Override
        public synchronized Versioned<V> replace(K key, V value) {
            Versioned<V> cur = store.get(key);
            if (cur != null) {
                store.put(key, new Versioned<>(value, ++versionSeq));
                return cur;
            }
            return null;
        }

        @Override
        public synchronized boolean replace(K key, V oldValue, V newValue) {
            Versioned<V> cur = store.get(key);
            if (cur != null && Objects.equals(cur.value(), oldValue)) {
                store.put(key, new Versioned<>(newValue, ++versionSeq));
                return true;
            }
            return false;
        }

        @Override
        public synchronized boolean replace(K key, long oldVersion, V newValue) {
            Versioned<V> cur = store.get(key);
            if (cur != null && cur.version() == oldVersion) {
                store.put(key, new Versioned<>(newValue, ++versionSeq));
                return true;
            }
            return false;
        }

        @Override
        public Map<K, V> asJavaMap() {
            Map<K, V> map = new HashMap<>();
            store.forEach((k, v) -> {
                if (v != null && v.value() != null) map.put(k, v.value());
            });
            return map;
        }

        @Override public void addListener(MapEventListener<K, V> l, Executor e) {}
        @Override public void addListener(MapEventListener<K, V> l) {}
        @Override public void removeListener(MapEventListener<K, V> l) {}
        @Override public String name() { return "test-host-map"; }
        @Override public DistributedPrimitive.Type primitiveType() { return DistributedPrimitive.Type.CONSISTENT_MAP; }
        @Override public Iterator<Map.Entry<K, Versioned<V>>> iterator() { return store.entrySet().iterator(); }
    }

    private HostContextManager manager;
    private SecurityStoreImpl store;
    private HostService hostService;
    private SecurityService securityService;
    private ComponentConfigService cfgService;
    private StorageService storageService;
    private ClusterService clusterService;
    private List<Host> onosHosts;

    @BeforeEach
    void setUp() {
        onosHosts = new CopyOnWriteArrayList<>();

        hostService = mock(HostService.class);
        when(hostService.getHosts()).thenAnswer(inv -> new ArrayList<>(onosHosts));
        when(hostService.getHost(any(HostId.class))).thenAnswer(inv -> {
            HostId id = inv.getArgument(0);
            if (id == null) return null;
            for (Host h : onosHosts) {
                if (id.equals(h.id())) {
                    return h;
                }
            }
            return null;
        });

        securityService = mock(SecurityService.class);
        cfgService = mock(ComponentConfigService.class);
        storageService = mock(StorageService.class);
        clusterService = mock(ClusterService.class);
        ControllerNode localNode = mock(ControllerNode.class);
        when(localNode.id()).thenReturn(NodeId.nodeId("onos-node-1"));
        when(clusterService.getLocalNode()).thenReturn(localNode);
        when(clusterService.getNodes()).thenReturn(Collections.singleton(localNode));
        when(clusterService.getState(any())).thenReturn(ControllerNode.State.READY);

        store = new SecurityStoreImpl();
        store.setStorageService(storageService);
        store.setClusterService(clusterService);
        store.setHostMapV2(new InMemoryConsistentMap<>());
        store.setPolicyMap(new InMemoryConsistentMap<>());
        store.setAssetMap(new InMemoryConsistentMap<>());
        store.setMetaMap(new InMemoryConsistentMap<>());

        manager = new HostContextManager();
        manager.hostService = hostService;
        manager.securityStoreService = store;
        manager.securityService = securityService;
        manager.cfgService = cfgService;

        manager.activate(null);
    }

    @AfterEach
    void tearDown() {
        if (manager != null && manager.isActive()) {
            manager.deactivate();
        }
    }

    private static Host buildOnosHost(String mac, String ip, String switchId, String port) {
        MacAddress macAddr = MacAddress.valueOf(mac);
        VlanId vlan = VlanId.NONE;
        HostId hostId = HostId.hostId(macAddr, vlan);
        HostLocation loc = new HostLocation(DeviceId.deviceId(switchId), PortNumber.portNumber(port), System.currentTimeMillis());
        Set<IpAddress> ips = ip != null ? Collections.singleton(IpAddress.valueOf(ip)) : Collections.emptySet();
        return new DefaultHost(new ProviderId("of", "org.onosproject.provider.host"), hostId, macAddr, vlan, loc, ips);
    }

    @Test
    void testNormalHostAddedEventRegistersHost() {
        Host phone = buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3");
        onosHosts.add(phone);

        manager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, phone));

        HostSecurityRecord rec = store.getHost(HostKey.of("62:B0:8D:3B:57:B3", "NONE"));
        assertNotNull(rec);
        assertEquals("10.10.10.177", rec.getIp());
        assertEquals("of:0000000000000001", rec.getSwitchId());
        assertEquals("3", rec.getPortNumber());
        verify(securityService, atLeastOnce()).publish(any(SecurityEvent.class));
    }

    @Test
    void testMissedHostAddedEventRecoveredByPeriodicReconciliation() {
        // Phone appears in ONOS /hosts, simulating missed HOST_ADDED event due to Atomix NPE
        Host phone = buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3");
        onosHosts.add(phone);

        // Before periodic reconciliation, SecurityStore does not have it
        HostKey phoneKey = HostKey.of("62:B0:8D:3B:57:B3", "None");
        assertNull(store.getHost(phoneKey));

        // Periodic reconciliation cycle runs
        manager.runPeriodicMaintenance();

        HostSecurityRecord recovered = store.getHost(phoneKey);
        assertNotNull(recovered, "Missing ONOS host must be recovered by periodic reconciliation");
        assertEquals("62:B0:8D:3B:57:B3", recovered.getMac());
        assertEquals("10.10.10.177", recovered.getIp());
        assertEquals("of:0000000000000001", recovered.getSwitchId());
        assertEquals("3", recovered.getPortNumber());
        assertTrue(manager.getTotalRecoveredHosts() >= 1);
    }

    @Test
    void testRepeatedReconciliationIdempotentNoDuplicatesOrSpuriousWrites() {
        Host phone = buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3");
        onosHosts.add(phone);

        manager.reconcileWithOnos("PERIODIC");
        HostKey phoneKey = HostKey.of("62:B0:8D:3B:57:B3", "NONE");
        HostSecurityRecord first = store.getHost(phoneKey);
        assertNotNull(first);
        long v1 = first.getVersion();
        int count1 = store.getHostCount();

        // Repeated reconciliation cycles with no location changes
        manager.reconcileWithOnos("PERIODIC");
        manager.reconcileWithOnos("PERIODIC");

        HostSecurityRecord after = store.getHost(phoneKey);
        assertNotNull(after);
        assertEquals(count1, store.getHostCount(), "No duplicate records allowed");
        assertEquals(v1, after.getVersion(), "Unchanged host must not incur unnecessary ConsistentMap writes");
    }

    @Test
    void testPreservesTrustScoreBlockedIsolatedAndAttackMetadata() {
        Host blockedHost = buildOnosHost("AA:11:22:33:44:01", "10.10.10.50", "of:0000000000000001", "2");
        Host isolatedHost = buildOnosHost("AA:11:22:33:44:02", "10.10.10.51", "of:0000000000000001", "4");

        HostKey blockedKey = HostKey.of("AA:11:22:33:44:01", "NONE");
        HostKey isolatedKey = HostKey.of("AA:11:22:33:44:02", "NONE");

        HostSecurityRecord bRec = new HostSecurityRecord(HostLocationContext.of(blockedKey, "10.10.10.50", "of:0000000000000001", "2"))
                .withUpdatedScores(12.5f, 15.0f, 87.5f)
                .withStateTransition(SecurityState.BLOCKED, null)
                .withAttackRecord(new AttackRecord("SYN_FLOOD", "CRITICAL", "Detected SYN burst", 35.0f, System.currentTimeMillis()));
        store.putHost(blockedKey, bRec);

        HostSecurityRecord iRec = new HostSecurityRecord(HostLocationContext.of(isolatedKey, "10.10.10.51", "of:0000000000000001", "4"))
                .withUpdatedScores(28.0f, 30.0f, 72.0f)
                .withStateTransition(SecurityState.ISOLATED, null)
                .withAttackRecord(new AttackRecord("PORT_SCAN", "HIGH", "Vertical scan", 20.0f, System.currentTimeMillis()));
        store.putHost(isolatedKey, iRec);

        // Put both in ONOS (and move isolatedHost to port 9 to also force an update write!)
        onosHosts.add(blockedHost);
        onosHosts.add(buildOnosHost("AA:11:22:33:44:02", "10.10.10.51", "of:0000000000000001", "9"));

        manager.reconcileWithOnos("PERIODIC");

        HostSecurityRecord bAfter = store.getHost(blockedKey);
        assertNotNull(bAfter);
        assertEquals(SecurityState.BLOCKED, bAfter.getCurrentState());
        assertEquals(12.5f, bAfter.getTrustScore(), 0.001f);
        assertEquals(87.5f, bAfter.getRiskScore(), 0.001f);
        assertEquals(1, bAfter.getHistoricalAttacks().size());
        assertEquals("SYN_FLOOD", bAfter.getHistoricalAttacks().get(0).getAttackType());

        HostSecurityRecord iAfter = store.getHost(isolatedKey);
        assertNotNull(iAfter);
        assertEquals(SecurityState.ISOLATED, iAfter.getCurrentState(), "ISOLATED state must not be overwritten");
        assertEquals(28.0f, iAfter.getTrustScore(), 0.001f);
        assertEquals("9", iAfter.getPortNumber(), "Moved port must still be updated");
        assertEquals(1, iAfter.getHistoricalAttacks().size());
        assertEquals("PORT_SCAN", iAfter.getHistoricalAttacks().get(0).getAttackType());
    }

    @Test
    void testLocationChangesDetectedAndUpdated() {
        Host phoneInitial = buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3");
        onosHosts.add(phoneInitial);
        manager.reconcileWithOnos("PERIODIC");

        HostKey phoneKey = HostKey.of("62:B0:8D:3B:57:B3", "NONE");
        long v1 = store.getHost(phoneKey).getVersion();

        // Phone moves to switch 2, port 7
        onosHosts.clear();
        onosHosts.add(buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000002", "7"));
        manager.reconcileWithOnos("PERIODIC");

        HostSecurityRecord moved = store.getHost(phoneKey);
        assertNotNull(moved);
        assertEquals("of:0000000000000002", moved.getSwitchId());
        assertEquals("7", moved.getPortNumber());
        assertEquals(v1 + 1, moved.getVersion());
    }

    @Test
    void testUnmanagedSubnetRejectedDuringReconciliation() {
        Host unmanaged = buildOnosHost("11:22:33:44:55:66", "192.168.99.42", "of:0000000000000001", "5");
        onosHosts.add(unmanaged);

        manager.reconcileWithOnos("PERIODIC");
        assertNull(store.getHost(HostKey.of("11:22:33:44:55:66", "NONE")));
    }

    @Test
    void testHostRemovedIsNotImmediatelyDeletedFromHistoricalStorage() {
        Host phone = buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3");
        onosHosts.add(phone);
        manager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, phone));

        HostKey phoneKey = HostKey.of("62:B0:8D:3B:57:B3", "NONE");
        assertNotNull(store.getHost(phoneKey));

        // Remove from ONOS and fire HOST_REMOVED
        onosHosts.clear();
        manager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, phone));

        HostSecurityRecord offlineRec = store.getHost(phoneKey);
        assertNotNull(offlineRec);
        assertEquals(SecurityState.OFFLINE, offlineRec.getCurrentState());

        // Run cleanup immediately -> historical OFFLINE record must NOT be deleted before expiration threshold
        manager.cleanupStaleHosts();
        assertNotNull(store.getHost(phoneKey), "Recently removed OFFLINE host must be preserved in historical storage");
    }

    @Test
    void testTemporaryHostServiceFailureDoesNotDeleteRecordsOrKillScheduler() {
        Host phone = buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3");
        onosHosts.add(phone);
        manager.reconcileWithOnos("PERIODIC");
        HostKey phoneKey = HostKey.of("62:B0:8D:3B:57:B3", "NONE");
        assertNotNull(store.getHost(phoneKey));

        // Put another historical OFFLINE host in store
        HostKey oldKey = HostKey.of("CC:BB:AA:11:22:33", "NONE");
        HostSecurityRecord oldOffline = new HostSecurityRecord(HostLocationContext.of(oldKey, "10.10.10.222", "of:1", "1"))
                .withStateTransition(SecurityState.OFFLINE, null);
        store.putHost(oldKey, oldOffline);

        // Simulate temporary ONOS HostService failure
        HostService flakyHostService = mock(HostService.class);
        AtomicBoolean fail = new AtomicBoolean(true);
        when(flakyHostService.getHosts()).thenAnswer(inv -> {
            if (fail.get()) {
                throw new IllegalStateException("Simulated Atomix/ONOS transient timeout");
            }
            return new ArrayList<>(onosHosts);
        });
        when(flakyHostService.getHost(any(HostId.class))).thenAnswer(inv -> {
            if (fail.get()) {
                throw new IllegalStateException("Simulated Atomix/ONOS transient timeout");
            }
            HostId id = inv.getArgument(0);
            if (id == null) return null;
            for (Host h : onosHosts) {
                if (id.equals(h.id())) {
                    return h;
                }
            }
            return null;
        });
        manager.hostService = flakyHostService;

        // Run periodic maintenance during failure
        manager.runPeriodicMaintenance();
        manager.cleanupStaleHosts();

        assertTrue(manager.getReconciliationFailures() >= 1);
        assertNotEquals("NONE", manager.getLastReconciliationError());
        assertTrue(manager.getHealthReport().contains("Failures:"));
        assertNotNull(store.getHost(phoneKey), "Failure must not delete existing records");
        assertNotNull(store.getHost(oldKey), "Failure must not delete OFFLINE records");

        // Now HostService recovers and a second host is discovered without event
        fail.set(false);
        Host secondHost = buildOnosHost("54:B8:02:AC:C4:F7", "10.10.10.181", "of:0000000000000001", "3");
        onosHosts.add(secondHost);

        manager.runPeriodicMaintenance();
        assertNotNull(store.getHost(HostKey.of("54:B8:02:AC:C4:F7", "NONE")),
                "Subsequent periodic cycles must recover after prior failure");
    }

    @Test
    void testConcurrentHostAddedAndPeriodicReconciliation() throws Exception {
        int hostCount = 25;
        List<Host> batch = new ArrayList<>();
        for (int i = 1; i <= hostCount; i++) {
            String mac = String.format("02:AA:BB:CC:DD:%02X", i);
            String ip = "10.10.10." + (100 + i);
            batch.add(buildOnosHost(mac, ip, "of:0000000000000001", "3"));
        }
        onosHosts.addAll(batch);

        ExecutorService pool = Executors.newFixedThreadPool(4);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(4);

        // 2 threads firing HOST_ADDED events
        for (int t = 0; t < 2; t++) {
            pool.submit(() -> {
                try {
                    start.await();
                    for (Host h : batch) {
                        manager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, h));
                    }
                } catch (InterruptedException ignored) {
                } finally {
                    done.countDown();
                }
            });
        }

        // 2 threads running periodic reconciliation concurrently
        for (int t = 0; t < 2; t++) {
            pool.submit(() -> {
                try {
                    start.await();
                    for (int r = 0; r < 5; r++) {
                        manager.reconcileWithOnos("CONCURRENT");
                    }
                } catch (InterruptedException ignored) {
                } finally {
                    done.countDown();
                }
            });
        }

        start.countDown();
        assertTrue(done.await(10, TimeUnit.SECONDS));
        pool.shutdownNow();

        assertEquals(hostCount, store.getHostCount(), "Exactly 25 unique hosts without duplicates");
        for (int i = 1; i <= hostCount; i++) {
            HostKey k = HostKey.of(String.format("02:AA:BB:CC:DD:%02X", i), "NONE");
            assertNotNull(store.getHost(k));
        }
    }

    @Test
    void testWriteBarrierRespectsFailClosedSemantics() {
        Host phone = buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3");
        onosHosts.add(phone);

        assertTrue(store.activateWriteBarrier(100));
        assertTrue(store.isWriteBarrierActive());

        String summary = manager.reconcileWithOnos("PERIODIC");
        assertEquals("DEFERRED_WRITE_BARRIER", summary);
        assertNull(store.getHost(HostKey.of("62:B0:8D:3B:57:B3", "NONE")));

        assertTrue(store.resetWriteBarrier(100));
        manager.reconcileWithOnos("PERIODIC");
        assertNotNull(store.getHost(HostKey.of("62:B0:8D:3B:57:B3", "NONE")));
    }

    @Test
    void testDeactivationStopsSchedulerAndPreventsPostDeactivationAccess() {
        AtomicInteger callsAfterDeactivate = new AtomicInteger(0);
        HostService countingService = mock(HostService.class);
        when(countingService.getHosts()).thenAnswer(inv -> {
            if (!manager.isActive()) {
                callsAfterDeactivate.incrementAndGet();
            }
            return Collections.emptyList();
        });
        manager.hostService = countingService;

        manager.deactivate();

        assertFalse(manager.isActive());
        assertTrue(manager.isSchedulerShutdown(), "Scheduler must be stopped during deactivation");

        assertEquals("SKIPPED_INACTIVE", manager.reconcileWithOnos("POST_DEACTIVATE"));
        manager.runPeriodicMaintenance();
        manager.cleanupStaleHosts();

        assertEquals(0, callsAfterDeactivate.get(), "No service calls allowed after deactivation");
    }

    private static HostSecurityRecord setTimestampsViaReflection(HostSecurityRecord record, long lastSeen, long updatedAt) throws Exception {
        Field lastSeenField = HostSecurityRecord.class.getDeclaredField("lastSeen");
        lastSeenField.setAccessible(true);
        lastSeenField.setLong(record, lastSeen);

        Field updatedAtField = HostSecurityRecord.class.getDeclaredField("updatedAt");
        updatedAtField.setAccessible(true);
        updatedAtField.setLong(record, updatedAt);
        return record;
    }

    @Test
    void testPartialNonNullInventoryDoesNotDeleteOldOfflineRecord() throws Exception {
        long staleTs = System.currentTimeMillis() - (6 * 60 * 1000L);
        HostKey staleOfflineKey = HostKey.of("AA:AA:AA:11:22:33", "NONE");
        HostSecurityRecord staleOffline = setTimestampsViaReflection(
                new HostSecurityRecord(HostLocationContext.of(staleOfflineKey, "10.10.10.90", "of:0000000000000001", "2"))
                        .withStateTransition(SecurityState.OFFLINE, null),
                staleTs, staleTs);
        store.putHost(staleOfflineKey, staleOffline);

        // Partial non-null inventory contains an unrelated host but omits staleOfflineKey
        onosHosts.add(buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3"));

        // Scenario A: storage/cluster unready -> never delete even across repeated passes
        store.setClusterService(null);
        manager.cleanupStaleHosts();
        manager.cleanupStaleHosts();
        manager.cleanupStaleHosts();
        assertNotNull(store.getHost(staleOfflineKey), "Unready cluster must fail closed and preserve old OFFLINE record");

        // Scenario B: cluster/storage ready, single partial observation -> must not delete on first absence
        store.setClusterService(clusterService);
        manager.cleanupStaleHosts();
        assertNotNull(store.getHost(staleOfflineKey), "Single partial non-null inventory pass must not delete old OFFLINE record");
        assertEquals(1, manager.getOfflineAbsenceObservationCountForTest(staleOfflineKey));
    }

    @Test
    void testTwoConsecutiveConfirmedAbsenceObservationsRequiredBeforeDeletion() throws Exception {
        long staleTs = System.currentTimeMillis() - (6 * 60 * 1000L);
        HostKey expiredKey = HostKey.of("BB:BB:BB:11:22:33", "NONE");
        HostSecurityRecord expiredOffline = setTimestampsViaReflection(
                new HostSecurityRecord(HostLocationContext.of(expiredKey, "10.10.10.91", "of:0000000000000001", "2"))
                        .withStateTransition(SecurityState.OFFLINE, null),
                staleTs, staleTs);
        store.putHost(expiredKey, expiredOffline);

        Host otherLiveHost = buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3");
        onosHosts.add(otherLiveHost);

        // Default retention policy preserves durable OFFLINE records even after >5m and >=2 absences
        manager.cleanupStaleHosts();
        manager.cleanupStaleHosts();
        assertNotNull(store.getHost(expiredKey), "Default retention policy must preserve durable OFFLINE record");

        // When explicit retention deletion is enabled, reset observation counter and enforce 2-absence confirmation
        manager.setOfflineRecordDeletionEnabled(true);
        onosHosts.add(buildOnosHost("BB:BB:BB:11:22:33", "10.10.10.91", "of:0000000000000001", "2"));
        manager.cleanupStaleHosts();
        onosHosts.removeIf(h -> "BB:BB:BB:11:22:33".equalsIgnoreCase(h.mac().toString()));

        // Observation 1 (absent): retained
        manager.cleanupStaleHosts();
        assertNotNull(store.getHost(expiredKey), "First absence observation must defer deletion");
        assertEquals(1, manager.getOfflineAbsenceObservationCountForTest(expiredKey));

        // Brief reappearance resets the consecutive absence counter
        Host returningHost = buildOnosHost("BB:BB:BB:11:22:33", "10.10.10.91", "of:0000000000000001", "2");
        onosHosts.add(returningHost);
        manager.cleanupStaleHosts();
        assertNotNull(store.getHost(expiredKey));
        assertEquals(0, manager.getOfflineAbsenceObservationCountForTest(expiredKey));

        // Absent again -> requires 2 fresh consecutive observations
        onosHosts.remove(returningHost);
        manager.cleanupStaleHosts();
        assertNotNull(store.getHost(expiredKey), "Reset counter requires another 1st absence observation before deletion");
        assertEquals(1, manager.getOfflineAbsenceObservationCountForTest(expiredKey));

        // Second consecutive confirmed absence -> deleted under explicit retention policy
        manager.cleanupStaleHosts();
        assertNull(store.getHost(expiredKey), "Expired OFFLINE record should be removed after 2 consecutive confirmed absences when retention deletion is explicitly enabled");
    }

    @Test
    void testZeroTimestampLegacyRecordsReceiveSafeGracePeriod() throws Exception {
        HostKey legacyKey = HostKey.of("CC:CC:CC:99:88:77", "NONE");
        HostSecurityRecord legacyRec = setTimestampsViaReflection(
                new HostSecurityRecord(HostLocationContext.of(legacyKey, "10.10.10.92", "of:0000000000000001", "4"))
                        .withStateTransition(SecurityState.OFFLINE, null),
                0L, 0L);
        store.putHost(legacyKey, legacyRec);

        onosHosts.add(buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3"));

        // Immediate repeated cleanup passes within grace period must preserve zero-timestamp legacy record
        manager.cleanupStaleHosts();
        manager.cleanupStaleHosts();
        manager.cleanupStaleHosts();
        assertNotNull(store.getHost(legacyKey), "Zero-timestamp legacy record must be preserved during grace period");

        // Default retention preserves expired zero-timestamp record unless deletion is explicitly enabled
        long pastGrace = System.currentTimeMillis() - (6 * 60 * 1000L);
        manager.setLegacyZeroTimestampFirstSeenForTest(legacyKey, pastGrace);
        manager.cleanupStaleHosts();
        assertNotNull(store.getHost(legacyKey), "Default retention policy preserves legacy record unless explicitly enabled");

        manager.setOfflineRecordDeletionEnabled(true);
        manager.cleanupStaleHosts();
        assertNull(store.getHost(legacyKey), "Zero-timestamp legacy record should be cleaned once grace period, >=2 confirmations, and explicit retention deletion pass");
    }

    @Test
    void testMissingHostThatDisconnectsBeforeRegistrationIsNotRecreated() {
        Host phone = buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3");
        Host errorHost = buildOnosHost("62:B0:8D:3B:57:B4", "10.10.10.178", "of:0000000000000001", "4");

        HostService racingHostService = mock(HostService.class);
        when(racingHostService.getHosts()).thenReturn(Arrays.asList(phone, errorHost));
        // Simulate phone disconnecting right after getHosts() and errorHost failing lookup
        when(racingHostService.getHost(phone.id())).thenReturn(null);
        when(racingHostService.getHost(errorHost.id())).thenThrow(new IllegalStateException("Simulated ONOS lookup failure"));
        manager.hostService = racingHostService;

        manager.reconcileWithOnos("PERIODIC");

        assertNull(store.getHost(HostKey.of("62:B0:8D:3B:57:B3", "NONE")),
                "Disconnected host must not be created as a new UNKNOWN record");
        assertNull(store.getHost(HostKey.of("62:B0:8D:3B:57:B4", "NONE")),
                "Host failing re-verification lookup must not be created");
        assertEquals(0L, manager.getTotalRecoveredHosts());
        verify(securityService, never()).publish(argThat(evt -> evt != null && evt.type() == SecurityEvent.Type.HOST_DISCOVERED));
    }

    @Test
    void testConcurrentHostRemovedAndReconciliationDoNotLeaveIncorrectActiveRecord() throws Exception {
        // Case 1: Existing host transitions to OFFLINE via HOST_REMOVED while reconciliation runs concurrently
        Host existingHost = buildOnosHost("AA:11:22:33:44:10", "10.10.10.110", "of:0000000000000001", "3");
        HostKey existingKey = HostKey.of("AA:11:22:33:44:10", "NONE");
        HostSecurityRecord monitored = new HostSecurityRecord(HostLocationContext.of(existingKey, "10.10.10.110", "of:0000000000000001", "3"))
                .withStateTransition(SecurityState.MONITORED, null);
        store.putHost(existingKey, monitored);

        // Case 2: Newly seen host disconnects immediately as HOST_REMOVED arrives
        Host transientHost = buildOnosHost("AA:11:22:33:44:11", "10.10.10.111", "of:0000000000000001", "4");
        HostKey transientKey = HostKey.of("AA:11:22:33:44:11", "NONE");

        HostService racingService = mock(HostService.class);
        when(racingService.getHosts()).thenAnswer(inv -> Arrays.asList(existingHost, transientHost));
        // Simulate transientHost already removed from authoritative ONOS lookup
        when(racingService.getHost(transientHost.id())).thenReturn(null);
        when(racingService.getHost(existingHost.id())).thenReturn(null);
        manager.hostService = racingService;

        ExecutorService pool = Executors.newFixedThreadPool(2);
        CountDownLatch start = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(2);

        pool.submit(() -> {
            try {
                start.await();
                manager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, existingHost));
                manager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, transientHost));
            } catch (InterruptedException ignored) {
            } finally {
                done.countDown();
            }
        });

        pool.submit(() -> {
            try {
                start.await();
                for (int i = 0; i < 5; i++) {
                    manager.reconcileWithOnos("CONCURRENT");
                }
            } catch (InterruptedException ignored) {
            } finally {
                done.countDown();
            }
        });

        start.countDown();
        assertTrue(done.await(10, TimeUnit.SECONDS));
        pool.shutdownNow();

        HostSecurityRecord existingAfter = store.getHost(existingKey);
        assertNotNull(existingAfter);
        assertEquals(SecurityState.OFFLINE, existingAfter.getCurrentState(),
                "Existing host removed via HOST_REMOVED must stay OFFLINE");

        HostSecurityRecord transientAfter = store.getHost(transientKey);
        assertTrue(transientAfter == null || transientAfter.getCurrentState() == SecurityState.OFFLINE,
                "Disconnected transient host must never be left in an active state");
    }

    @Test
    void testDeactivationWhileReconciliationIsInProgress() throws Exception {
        SecurityStoreService storeSpy = spy(store);
        manager.securityStoreService = storeSpy;

        Host h1 = buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3");
        Host h2 = buildOnosHost("62:B0:8D:3B:57:B4", "10.10.10.178", "of:0000000000000001", "4");

        CountDownLatch enteredReconcile = new CountDownLatch(1);
        CountDownLatch allowProceed = new CountDownLatch(1);
        CountDownLatch reconcileFinished = new CountDownLatch(1);

        HostService slowHostService = mock(HostService.class);
        when(slowHostService.getHosts()).thenReturn(Arrays.asList(h1, h2));
        when(slowHostService.getHost(h1.id())).thenAnswer(inv -> {
            enteredReconcile.countDown();
            try {
                allowProceed.await(2, TimeUnit.SECONDS);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            return h1;
        });
        when(slowHostService.getHost(h2.id())).thenReturn(h2);
        manager.hostService = slowHostService;

        clearInvocations(storeSpy);
        Future<?> future = manager.submitSchedulerTaskForTest(() -> {
            try {
                manager.reconcileWithOnos("PERIODIC");
            } finally {
                reconcileFinished.countDown();
            }
        });
        assertNotNull(future);

        assertTrue(enteredReconcile.await(5, TimeUnit.SECONDS));
        manager.deactivate();
        allowProceed.countDown();

        assertTrue(reconcileFinished.await(5, TimeUnit.SECONDS));
        assertFalse(manager.isActive());
        assertTrue(manager.isSchedulerShutdown());
        assertTrue(manager.isSchedulerTerminated());
        assertNull(store.getHost(HostKey.of("62:B0:8D:3B:57:B4", "NONE")),
                "Hosts remaining in iteration after deactivation must not be registered");
        verify(storeSpy, never()).getHostCount();
    }

    @Test
    void testInterruptedDeactivationRestoresInterruptFlag() throws Exception {
        CountDownLatch taskStarted = new CountDownLatch(1);
        CountDownLatch releaseTask = new CountDownLatch(1);

        // Keep the single-thread scheduler busy cleanly while deactivation runs
        manager.submitSchedulerTaskForTest(() -> {
            taskStarted.countDown();
            long deadline = System.currentTimeMillis() + 300L;
            while (System.currentTimeMillis() < deadline && releaseTask.getCount() > 0) {
                try {
                    releaseTask.await(50, TimeUnit.MILLISECONDS);
                } catch (InterruptedException ignored) {
                    // Intentionally absorb interrupt briefly to simulate awaiting bounded shutdown
                }
            }
        });
        assertTrue(taskStarted.await(5, TimeUnit.SECONDS));

        Thread caller = Thread.currentThread();
        Thread interrupter = new Thread(() -> {
            try {
                Thread.sleep(60L);
            } catch (InterruptedException ignored) {
            }
            caller.interrupt();
        });

        try {
            interrupter.start();
            manager.deactivate();
            assertTrue(Thread.currentThread().isInterrupted(),
                    "Interrupted deactivation must preserve the thread interrupt flag");
        } finally {
            releaseTask.countDown();
            Thread.interrupted(); // Clear interrupt flag so JUnit teardown stays clean
            interrupter.join(2000L);
        }
    }

    @Test
    void testNoStoreAccessOccursAfterDeactivationCompletes() {
        SecurityStoreService storeSpy = spy(store);
        manager.securityStoreService = storeSpy;

        manager.deactivate();
        clearInvocations(storeSpy, hostService, securityService);

        Host phone = buildOnosHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:0000000000000001", "3");
        assertEquals("SKIPPED_INACTIVE", manager.reconcileWithOnos("POST_DEACTIVATE"));
        manager.runPeriodicMaintenance();
        manager.cleanupStaleHosts();
        manager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, phone));
        assertNull(manager.registerOrUpdateHost("62:B0:8D:3B:57:B3", "10.10.10.177", "of:1", "3"));
        assertNull(manager.getHostByMac("62:B0:8D:3B:57:B3"));
        assertTrue(manager.getTrackedHosts().isEmpty());

        assertFalse(manager.isStorageHealthy());
        assertFalse(manager.isMapsReady());
        assertFalse(manager.isSerializerReady());
        assertFalse(manager.isClusterReady());
        assertEquals(0, manager.getClusterNodeCount());
        assertEquals("INACTIVE", manager.getCurrentNodeId());
        assertEquals("INACTIVE", manager.getLeaderStatus());
        assertTrue(manager.getStorageBackend().contains("INACTIVE"));
        assertTrue(manager.getHealthReport().contains("Active:          false"));

        verifyNoInteractions(storeSpy, hostService, securityService);
    }
}

