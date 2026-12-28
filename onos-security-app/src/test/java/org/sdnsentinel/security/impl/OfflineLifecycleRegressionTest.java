package org.sdnsentinel.security.impl;

import com.fasterxml.jackson.databind.ObjectMapper;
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
import org.onosproject.net.host.HostService;
import org.onosproject.net.provider.ProviderId;
import org.onosproject.store.service.AtomicCounter;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.ConsistentMapBuilder;
import org.onosproject.store.service.DistributedPrimitive;
import org.onosproject.store.service.MapEventListener;
import org.onosproject.store.service.Serializer;
import org.onosproject.store.service.StorageService;
import org.onosproject.store.service.Versioned;
import org.osgi.service.component.ComponentContext;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.impl.policy.AttackSeverityPolicyImpl;
import org.sdnsentinel.security.impl.policy.PredictionEvaluationPolicyImpl;
import org.sdnsentinel.security.impl.policy.TrustRecoveryPolicyImpl;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AttackRecord;
import org.sdnsentinel.security.model.AuditEntry;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.PredictionClaimLease;
import org.sdnsentinel.security.model.PredictionRecord;
import org.sdnsentinel.security.model.PredictionStatus;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.rest.dto.PredictionRequestDto;
import org.sdnsentinel.security.service.AuditService;
import org.sdnsentinel.security.service.EnforcementService;
import org.sdnsentinel.security.service.FlowManagerService;
import org.sdnsentinel.security.service.MeterManagerService;
import org.sdnsentinel.security.service.PredictionHistoryRepository;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.VerificationService;
import org.sdnsentinel.security.service.command.CommandDispatchResult;
import org.sdnsentinel.security.service.command.CommandTimestamps;
import org.sdnsentinel.security.service.command.ManualEnforcementCommand;
import org.sdnsentinel.security.util.HostNormalizer;
import org.sdnsentinel.security.util.SecurityKryoNamespace;

import java.lang.reflect.Field;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/**
 * Activity A Checkpoint 5 regression suite covering LC-01 through LC-10 and Test L
 * using Atomix-fidelity Kryo serialization and versioned ConsistentMap CAS.
 */
public class OfflineLifecycleRegressionTest {

    private static final Serializer KRYO = Serializer.using(SecurityKryoNamespace.INSTANCE);
    private static final ObjectMapper JSON = new ObjectMapper();

    private static final class KryoConsistentMap<K, V> implements ConsistentMap<K, V> {
        private static final class Entry {
            final byte[] bytes;
            final long version;

            Entry(byte[] bytes, long version) {
                this.bytes = bytes;
                this.version = version;
            }
        }

        private final Map<K, Entry> map = new ConcurrentHashMap<>();
        private final AtomicLong seq = new AtomicLong(1L);
        private volatile Runnable beforeGetReturnsHook;

        void setOneShotBeforeGetReturnsHook(Runnable hook) {
            this.beforeGetReturnsHook = hook;
        }

        private Versioned<V> decode(Entry e) {
            return e == null ? null : new Versioned<>(KRYO.decode(e.bytes), e.version);
        }

        @Override public String name() { return "kryo-test-map"; }
        @Override public DistributedPrimitive.Type primitiveType() { return DistributedPrimitive.Type.CONSISTENT_MAP; }
        @Override public int size() { return map.size(); }
        @Override public boolean isEmpty() { return map.isEmpty(); }
        @Override public boolean containsKey(K key) { return map.containsKey(key); }
        @Override public boolean containsValue(V value) { return false; }

        @Override
        public Versioned<V> get(K key) {
            Versioned<V> snap;
            synchronized (this) {
                snap = decode(map.get(key));
            }
            Runnable hook = this.beforeGetReturnsHook;
            if (hook != null) {
                this.beforeGetReturnsHook = null;
                hook.run();
            }
            return snap;
        }

        @Override
        public synchronized Versioned<V> getOrDefault(K key, V defaultValue) {
            Versioned<V> v = decode(map.get(key));
            return v != null ? v : new Versioned<>(defaultValue, 0L);
        }

        @Override
        public synchronized Versioned<V> computeIf(K key, Predicate<? super V> condition,
                                                  BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            Versioned<V> cur = decode(map.get(key));
            V curVal = cur != null ? cur.value() : null;
            if (!condition.test(curVal)) {
                return cur;
            }
            V next = remappingFunction.apply(key, curVal);
            if (next == null) {
                map.remove(key);
                return null;
            }
            Entry updated = new Entry(KRYO.encode(next), seq.getAndIncrement());
            map.put(key, updated);
            return decode(updated);
        }

        @Override
        public synchronized Versioned<V> compute(K key, BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            return computeIf(key, v -> true, remappingFunction);
        }

        @Override
        public synchronized Versioned<V> computeIfAbsent(K key, Function<? super K, ? extends V> mappingFunction) {
            Versioned<V> cur = decode(map.get(key));
            if (cur == null || cur.value() == null) {
                V next = mappingFunction.apply(key);
                if (next != null) {
                    Entry updated = new Entry(KRYO.encode(next), seq.getAndIncrement());
                    map.put(key, updated);
                    return decode(updated);
                }
                return null;
            }
            return cur;
        }

        @Override
        public synchronized Versioned<V> computeIfPresent(K key, BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            Versioned<V> cur = decode(map.get(key));
            if (cur == null || cur.value() == null) {
                return null;
            }
            V next = remappingFunction.apply(key, cur.value());
            if (next == null) {
                map.remove(key);
                return null;
            }
            Entry updated = new Entry(KRYO.encode(next), seq.getAndIncrement());
            map.put(key, updated);
            return decode(updated);
        }

        @Override
        public synchronized Versioned<V> put(K key, V value) {
            return decode(map.put(key, new Entry(KRYO.encode(value), seq.getAndIncrement())));
        }

        @Override
        public synchronized Versioned<V> putAndGet(K key, V value) {
            Entry e = new Entry(KRYO.encode(value), seq.getAndIncrement());
            map.put(key, e);
            return decode(e);
        }

        @Override
        public synchronized Versioned<V> remove(K key) {
            return decode(map.remove(key));
        }

        @Override public synchronized void clear() { map.clear(); }
        @Override public synchronized Set<K> keySet() { return new HashSet<>(map.keySet()); }
        @Override public synchronized Collection<Versioned<V>> values() {
            List<Versioned<V>> out = new ArrayList<>(map.size());
            for (Entry e : map.values()) {
                out.add(decode(e));
            }
            return out;
        }
        @Override public Set<Map.Entry<K, Versioned<V>>> entrySet() { throw new UnsupportedOperationException(); }

        @Override
        public synchronized Versioned<V> putIfAbsent(K key, V value) {
            Entry cur = map.get(key);
            if (cur != null) return decode(cur);
            map.put(key, new Entry(KRYO.encode(value), seq.getAndIncrement()));
            return null;
        }

        @Override
        public synchronized boolean remove(K key, V value) {
            Entry cur = map.get(key);
            if (cur != null && Arrays.equals(cur.bytes, KRYO.encode(value))) {
                map.remove(key);
                return true;
            }
            return false;
        }

        @Override
        public synchronized boolean remove(K key, long version) {
            Entry cur = map.get(key);
            if (cur != null && cur.version == version) {
                map.remove(key);
                return true;
            }
            return false;
        }

        @Override
        public synchronized Versioned<V> replace(K key, V value) {
            Entry cur = map.get(key);
            if (cur != null) {
                map.put(key, new Entry(KRYO.encode(value), seq.getAndIncrement()));
                return decode(cur);
            }
            return null;
        }

        @Override
        public synchronized boolean replace(K key, V oldValue, V newValue) {
            Entry cur = map.get(key);
            if (cur != null && Arrays.equals(cur.bytes, KRYO.encode(oldValue))) {
                map.put(key, new Entry(KRYO.encode(newValue), seq.getAndIncrement()));
                return true;
            }
            return false;
        }

        @Override
        public synchronized boolean replace(K key, long oldVersion, V newValue) {
            Entry cur = map.get(key);
            if (cur != null && cur.version == oldVersion) {
                map.put(key, new Entry(KRYO.encode(newValue), seq.getAndIncrement()));
                return true;
            }
            return false;
        }

        @Override
        public synchronized Map<K, V> asJavaMap() {
            Map<K, V> out = new HashMap<>();
            map.forEach((k, v) -> out.put(k, KRYO.decode(v.bytes)));
            return out;
        }

        @Override public void addListener(MapEventListener<K, V> listener, Executor executor) {}
        @Override public void addListener(MapEventListener<K, V> listener) {}
        @Override public void removeListener(MapEventListener<K, V> listener) {}
        @Override public Iterator<Map.Entry<K, Versioned<V>>> iterator() { throw new UnsupportedOperationException(); }
    }

    private static final class InProcessSecurityService implements SecurityService {
        private final CopyOnWriteArrayList<SecurityListener> listeners = new CopyOnWriteArrayList<>();
        final CopyOnWriteArrayList<SecurityEvent> published = new CopyOnWriteArrayList<>();

        @Override
        public void publish(SecurityEvent event) {
            if (event != null) {
                published.add(event);
                for (SecurityListener l : listeners) {
                    l.event(event);
                }
            }
        }

        @Override public void addListener(SecurityListener listener) { listeners.addIfAbsent(listener); }
        @Override public void removeListener(SecurityListener listener) { listeners.remove(listener); }
        @Override public org.sdnsentinel.security.model.EnforcementResponse submitEnforcement(org.sdnsentinel.security.model.EnforcementRequest request) { return null; }
        @Override public HostSecurityRecord getHostRecord(String mac) { return null; }
        @Override public List<HostSecurityRecord> getAllHostRecords() { return Collections.emptyList(); }
        @Override public boolean clearHostEnforcement(String mac) { return false; }
        @Override public int clearAllEnforcements() { return 0; }
    }

    private static final class SimpleProtectedRegistry implements ProtectedAssetsRegistryService {
        final Set<String> macs = ConcurrentHashMap.newKeySet();
        final Set<String> ips = ConcurrentHashMap.newKeySet();

        @Override public void registerAsset(ProtectedAsset asset) {}
        @Override public boolean removeAsset(String assetId) { return false; }
        @Override public ProtectedAsset getAsset(String assetId) { return null; }
        @Override public ProtectedAsset getAssetByMac(String macAddress, String vlanId) { return null; }
        @Override public boolean isProtected(String mac, String vlanId) { return mac != null && macs.contains(mac.trim().toUpperCase()); }
        @Override public boolean isProtectedIp(String ipAddress) { return ipAddress != null && ips.contains(ipAddress.trim()); }
        @Override public Set<ProtectedAsset> getAssetsByType(org.sdnsentinel.security.model.AssetType type) { return Collections.emptySet(); }
        @Override public Set<ProtectedAsset> getAllAssets() { return Collections.emptySet(); }
        @Override public org.sdnsentinel.security.model.ReloadResult reloadFromConfiguration() {
            return org.sdnsentinel.security.model.ReloadResult.success(0, Collections.emptyList(), 1L);
        }
        @Override public String runAcceptanceTests() { return "OK"; }
        @Override public org.sdnsentinel.security.model.RegistryState getRegistryState() {
            return org.sdnsentinel.security.model.RegistryState.READY;
        }
    }

    private KryoConsistentMap<HostKey, HostSecurityRecord> hostMap;
    private SecurityStoreImpl store;
    private InProcessSecurityService securityService;
    private HostService hostService;
    private HostContextManager hostManager;
    private SimpleProtectedRegistry protectedRegistry;
    private EnforcementCommandBusImpl commandBus;
    private EnforcementServiceImpl enforcementService;
    private AtomicBoolean verifyEnforcementPasses;
    private PolicyEngineImpl policyEngine;
    private TrustManagerImpl trustManager;
    private PredictionHistoryRepositoryImpl predictionRepo;
    private TrustRecoveryPolicyImpl recoveryPolicy;
    private List<Host> liveOnosHosts;
    private AuditServiceImpl auditService;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() throws Exception {
        liveOnosHosts = new CopyOnWriteArrayList<>();
        hostMap = new KryoConsistentMap<>();
        StorageService storageService = mock(StorageService.class);
        when(storageService.consistentMapBuilder()).thenAnswer(inv -> {
            ConsistentMapBuilder<String, String> builder = mock(ConsistentMapBuilder.class);
            when(builder.withName(anyString())).thenReturn(builder);
            when(builder.withSerializer(any())).thenReturn(builder);
            when(builder.build()).thenAnswer(b -> new KryoConsistentMap<String, String>());
            return builder;
        });
        when(storageService.getAtomicCounter(anyString())).thenAnswer(inv -> {
            AtomicLong val = new AtomicLong(0L);
            AtomicCounter counter = mock(AtomicCounter.class);
            when(counter.get()).thenAnswer(c -> val.get());
            when(counter.incrementAndGet()).thenAnswer(c -> val.incrementAndGet());
            when(counter.getAndIncrement()).thenAnswer(c -> val.getAndIncrement());
            when(counter.addAndGet(anyLong())).thenAnswer(c -> val.addAndGet(c.getArgument(0)));
            when(counter.getAndAdd(anyLong())).thenAnswer(c -> val.getAndAdd(c.getArgument(0)));
            when(counter.compareAndSet(anyLong(), anyLong())).thenAnswer(c -> val.compareAndSet(c.getArgument(0), c.getArgument(1)));
            return counter;
        });
        ClusterService clusterService = mock(ClusterService.class);
        ControllerNode localNode = mock(ControllerNode.class);
        when(localNode.id()).thenReturn(NodeId.nodeId("onos-node-1"));
        when(clusterService.getLocalNode()).thenReturn(localNode);
        when(clusterService.getNodes()).thenReturn(Collections.singleton(localNode));
        when(clusterService.getState(any())).thenReturn(ControllerNode.State.READY);

        protectedRegistry = new SimpleProtectedRegistry();
        protectedRegistry.macs.add("6E:8C:20:2A:6F:11");
        protectedRegistry.ips.add("10.10.10.1");

        store = new SecurityStoreImpl();
        store.setStorageService(storageService);
        store.setClusterService(clusterService);
        store.setProtectedAssetsRegistry(protectedRegistry);
        store.setHostMapV2(hostMap);
        store.setHostMapV3(new KryoConsistentMap<>());
        store.setPolicyMap(new KryoConsistentMap<>());
        store.setAssetMap(new KryoConsistentMap<>());
        store.setMetaMap(new KryoConsistentMap<>());

        hostService = mock(HostService.class);
        when(hostService.getHosts()).thenAnswer(inv -> new ArrayList<>(liveOnosHosts));
        when(hostService.getHost(any(HostId.class))).thenAnswer(inv -> {
            HostId id = inv.getArgument(0);
            if (id == null) return null;
            for (Host h : liveOnosHosts) {
                if (id.equals(h.id())) return h;
            }
            return null;
        });
        when(hostService.getHostsByMac(any(MacAddress.class))).thenAnswer(inv -> {
            MacAddress mac = inv.getArgument(0);
            if (mac == null) return Collections.emptySet();
            Set<Host> matches = new LinkedHashSet<>();
            for (Host h : liveOnosHosts) {
                if (mac.equals(h.mac())) matches.add(h);
            }
            return matches;
        });

        securityService = new InProcessSecurityService();
        auditService = new AuditServiceImpl();
        auditService.activate();

        verifyEnforcementPasses = new AtomicBoolean(true);
        enforcementService = new EnforcementServiceImpl();
        enforcementService.securityStoreService = store;
        enforcementService.protectedAssetsRegistry = protectedRegistry;
        enforcementService.setFlowManager(new FlowManagerService() {
            @Override public Set<String> installBlockFlows(HostSecurityRecord h, ActionProfile p, String tx) { return Collections.singleton("F-BLK"); }
            @Override public Set<String> installRateLimitFlows(HostSecurityRecord h, List<String> m, String tx) { return Collections.singleton("F-RL"); }
            @Override public Set<String> installMonitorFlows(HostSecurityRecord h, String tx) { return Collections.singleton("F-MON"); }
            @Override public Set<String> installQuarantineFlows(HostSecurityRecord h, String tx) { return Collections.singleton("F-QUAR"); }
            @Override public int removeAllFlows(String mac, String d) { return 1; }
            @Override public boolean removeFlowById(String id) { return true; }
            @Override public boolean verifyFlowsExist(Set<String> ids) { return verifyEnforcementPasses.get(); }
        });
        enforcementService.setMeterManager(new MeterManagerService() {
            @Override public List<String> createMeters(HostSecurityRecord h, MeterProfile p, Integer kbps, String tx) { return Collections.emptyList(); }
            @Override public int removeAllMeters(String mac) { return 0; }
            @Override public boolean removeMeterById(String id, String dev) { return true; }
            @Override public boolean verifyMetersExist(Set<String> ids, String dev) { return verifyEnforcementPasses.get(); }
        });
        enforcementService.setVerificationService(new VerificationService() {
            @Override public boolean verifyFlows(HostSecurityRecord h, Set<String> ids, ActionProfile p) { return verifyEnforcementPasses.get(); }
            @Override public boolean verifyMeters(HostSecurityRecord h, Set<String> ids, MeterProfile p) { return verifyEnforcementPasses.get(); }
            @Override public boolean verifyNoFlowsExist(String mac, String dev) { return true; }
            @Override public boolean isDeviceReachable(String dev) { return true; }
        });
        enforcementService.bindSecurityService(securityService);
        enforcementService.activate();

        commandBus = new EnforcementCommandBusImpl();
        commandBus.setAuditService(auditService);
        commandBus.setSecurityStore(store);
        commandBus.setProtectedAssetsRegistry(protectedRegistry);
        commandBus.setEnforcementService(enforcementService);
        commandBus.activate();

        recoveryPolicy = new TrustRecoveryPolicyImpl();
        AttackSeverityPolicyImpl sev = new AttackSeverityPolicyImpl();
        PredictionEvaluationPolicyImpl eval = new PredictionEvaluationPolicyImpl();
        Field f = PredictionEvaluationPolicyImpl.class.getDeclaredField("severityPolicy");
        f.setAccessible(true);
        f.set(eval, sev);

        predictionRepo = new PredictionHistoryRepositoryImpl();
        predictionRepo.setStorageService(storageService);
        predictionRepo.setClusterService(clusterService);
        predictionRepo.setSecurityStoreService(store);
        predictionRepo.setStartBackgroundClockTicker(true);
        predictionRepo.activate();

        trustManager = new TrustManagerImpl();
        trustManager.storageService = store;
        trustManager.auditService = auditService;
        trustManager.securityService = securityService;
        trustManager.evaluationPolicy = eval;
        trustManager.recoveryPolicy = recoveryPolicy;
        trustManager.predictionHistoryRepo = predictionRepo;
        trustManager.protectedAssetsRegistry = protectedRegistry;
        trustManager.commandBus = commandBus;
        trustManager.attackSeverityPolicy = sev;
        trustManager.hostService = hostService;

        policyEngine = new PolicyEngineImpl();
        policyEngine.securityStoreService = store;
        policyEngine.securityService = securityService;
        policyEngine.protectedAssetsRegistry = protectedRegistry;
        policyEngine.commandBus = commandBus;
        policyEngine.trustManagerService = trustManager;
        policyEngine.predictionHistoryRepo = trustManager.predictionHistoryRepo;
        policyEngine.activate();

        hostManager = new HostContextManager();
        hostManager.hostService = hostService;
        hostManager.securityStoreService = store;
        hostManager.securityService = securityService;
        hostManager.protectedAssetsRegistry = protectedRegistry;
        hostManager.cfgService = mock(ComponentConfigService.class);
        hostManager.setCommandBus(commandBus);
        hostManager.activate(null);
    }

    @AfterEach
    void tearDown() {
        if (hostManager != null && hostManager.isActive()) hostManager.deactivate();
        if (policyEngine != null) policyEngine.deactivate();
        if (predictionRepo != null) predictionRepo.deactivate();
        if (commandBus != null) commandBus.deactivate();
        if (enforcementService != null) enforcementService.deactivate();
        if (auditService != null) auditService.deactivate();
    }

    private static Host buildHost(String mac, String vlan, String deviceId, String port, String... ips) {
        MacAddress macAddr = MacAddress.valueOf(mac);
        VlanId vlanId = (vlan == null || "NONE".equalsIgnoreCase(vlan)) ? VlanId.NONE : VlanId.vlanId(Short.parseShort(vlan));
        HostId hostId = HostId.hostId(macAddr, vlanId);
        HostLocation loc = new HostLocation(DeviceId.deviceId(deviceId), PortNumber.portNumber(port), System.currentTimeMillis());
        Set<IpAddress> ipSet = new LinkedHashSet<>();
        for (String ip : ips) {
            if (ip != null) ipSet.add(IpAddress.valueOf(ip));
        }
        return new DefaultHost(new ProviderId("of", "org.onosproject.provider.host"), hostId, macAddr, vlanId, loc, ipSet);
    }

    private static void setRecordTimestamps(HostSecurityRecord rec, long lastTrustUpdateMs, long lastAttackMs, long lastSeenMs) throws Exception {
        for (String[] pair : new String[][]{{"lastTrustUpdate", String.valueOf(lastTrustUpdateMs)}, {"lastAttackDetected", String.valueOf(lastAttackMs)}, {"lastSeen", String.valueOf(lastSeenMs)}}) {
            Field fld = HostSecurityRecord.class.getDeclaredField(pair[0]);
            fld.setAccessible(true);
            fld.setLong(rec, Long.parseLong(pair[1]));
        }
    }

    private static byte[] signedMarker(String mac, String predId) throws Exception {
        PredictionClaimLease.DurablePredictionMarker m = new PredictionClaimLease.DurablePredictionMarker(
                mac + "|NONE|" + predId, mac, "NONE", predId, "collector-1", 1L, 1L, "claim-1",
                0, 0.01, 0.0, 45.0f, 45.0f, 1000L, 1L, 1000L);
        return m.encodeSignedBytes(JSON);
    }

    @Test
    void testTestL_HostTrackingSelfTestPasses() {
        String output = hostManager.runHostTrackingTests();
        assertTrue(output.contains("[PASS] Test L (Host Flapping)"), "Expected Test L to pass:\n" + output);
    }

    @Test
    void testLC01_ReconnectPreservesDegradedTrustAndReEnforcesRestriction() throws Exception {
        String mac = "AA:BB:CC:10:00:01";
        HostKey key = HostKey.of(mac, "NONE");
        Host onosHost = buildHost(mac, "NONE", "of:0000000000000001", "2", "10.10.10.81");
        liveOnosHosts.add(onosHost);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, onosHost));

        // Put host into degraded trust=45.0, ISOLATED + POLICY_QUARANTINE with attack history and durable CAS marker
        HostSecurityRecord iso = store.getHost(key)
                .withUpdatedScores(45.0f, 70.0f, 55.0f)
                .withAttackRecord(new AttackRecord("PORT_SCAN", "HIGH", "scan", 20.0f, System.currentTimeMillis() - 120_000L))
                .withFencedPredictionMutation(45.0f, 70.0f, 55.0f, null, false, "pred:" + mac + "|NONE|p-1", signedMarker(mac, "p-1"), 1L, "n1")
                .withPolicyApplied(PolicyCatalog.QUARANTINE_ID, PolicyCatalog.POLICY_QUARANTINE, 2, SecurityState.ISOLATED, null);
        assertTrue(store.putHostIfVersionMatches(key, iso, store.getHost(key).getVersion()));

        long preOfflineLastSeen = store.getHost(key).getLastSeen();
        liveOnosHosts.clear();
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, onosHost));
        assertEquals(SecurityState.OFFLINE, store.getHost(key).getCurrentState());

        Thread.sleep(15);
        liveOnosHosts.add(onosHost);
        securityService.published.clear();
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, onosHost));

        HostSecurityRecord after = store.getHost(key);
        assertNotNull(after);
        assertEquals(SecurityState.ISOLATED, after.getCurrentState(), "Degraded host must resume ISOLATED, not TRUSTED");
        assertEquals(45.0f, after.getTrustScore(), 0.001f, "Reconnect must never restore trust");
        assertEquals(PolicyCatalog.QUARANTINE_ID, after.getAssignedPolicyId());
        assertEquals(1, after.getHistoricalAttacks().size());
        assertTrue(after.hasAppliedMutation("pred:" + mac + "|NONE|p-1"));
        assertTrue(after.getLastSeen() > preOfflineLastSeen);
        assertTrue(securityService.published.stream().anyMatch(e -> e.type() == SecurityEvent.Type.STATE_CHANGED));
    }

    @Test
    void testLC02_IdenticalLocationReconciliationWakesOfflineHost() throws Exception {
        String mac = "54:B8:02:AC:C4:F7";
        HostKey key = HostKey.of(mac, "NONE");
        Host h = buildHost(mac, "NONE", "of:0000000000000001", "1", "10.10.10.181");
        liveOnosHosts.add(h);
        HostSecurityRecord base = new HostSecurityRecord(HostNormalizer.normalize(h))
                .withUpdatedScores(52.0f, 80.0f, 20.0f)
                .withPolicyApplied(PolicyCatalog.RATE_LIMIT_512KBPS_ID, PolicyCatalog.POLICY_RATE_LIMIT_512KBPS, 1, SecurityState.OFFLINE, null);
        setRecordTimestamps(base, System.currentTimeMillis() - 90_000L, 0L, System.currentTimeMillis() - 90_000L);
        store.putHost(key, base);
        long oldLastSeen = store.getHost(key).getLastSeen();

        hostManager.reconcileWithOnos("PERIODIC");

        HostSecurityRecord woken = store.getHost(key);
        assertEquals(SecurityState.RATE_LIMITED, woken.getCurrentState());
        assertEquals(52.0f, woken.getTrustScore(), 0.001f);
        assertEquals(PolicyCatalog.RATE_LIMIT_512KBPS_ID, woken.getAssignedPolicyId());
        assertTrue(woken.getLastSeen() > oldLastSeen);
    }

    @Test
    void testLC03_ExactManualPolicyPreservationAndFailClosedVerification() throws Exception {
        Object[][] cases = {
                {"AA:BB:CC:20:00:01", "10.10.10.111", "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, SecurityState.BLOCKED},
                {"AA:BB:CC:20:00:02", "10.10.10.112", "POLICY_MANUAL_ISOLATE", ActionProfile.QUARANTINE, null, null, SecurityState.ISOLATED},
                {"AA:BB:CC:20:00:03", "10.10.10.113", "POLICY_MANUAL_RATE_750", ActionProfile.RATE_LIMIT_MEDIUM, MeterProfile.MEDIUM, 750, SecurityState.RATE_LIMITED},
                {"AA:BB:CC:20:00:04", "10.10.10.114", "POLICY_MANUAL_ALLOW", ActionProfile.OBSERVATION, null, null, SecurityState.MONITORED}
        };

        for (Object[] c : cases) {
            String mac = (String) c[0];
            String ip = (String) c[1];
            String pid = (String) c[2];
            ActionProfile ap = (ActionProfile) c[3];
            MeterProfile mp = (MeterProfile) c[4];
            Integer rate = (Integer) c[5];
            SecurityState expectedState = (SecurityState) c[6];

            HostKey key = HostKey.of(mac, "NONE");
            Host onosHost = buildHost(mac, "NONE", "of:0000000000000001", "3", ip);
            liveOnosHosts.add(onosHost);
            hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, onosHost));

            store.applyPolicy(new PolicyDecision(mac, "NONE", pid, expectedState, ap, mp,
                    "Manual operator lock", true, System.currentTimeMillis(), rate, null));
            assertTrue(store.getHost(key).hasDurableManualOverride());

            liveOnosHosts.remove(onosHost);
            hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, onosHost));
            assertEquals(SecurityState.OFFLINE, store.getHost(key).getCurrentState());

            liveOnosHosts.add(onosHost);
            hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, onosHost));

            HostSecurityRecord restored = store.getHost(key);
            assertEquals(expectedState, restored.getCurrentState(), "Exact state must match manual policy " + pid);
            assertEquals(pid, restored.getAssignedPolicyId(), "Manual policy ID must not revert to PolicyCatalog default");
            assertTrue(restored.hasDurableManualOverride());
            if (rate != null) {
                assertEquals(rate, HostSecurityRecord.extractCustomRateKbps(restored.getCurrentPolicy()));
                assertEquals(mp, restored.getCurrentPolicy().getMeterProfile());
            }
            assertEquals(0.0, recoveryPolicy.calculateRecovery(restored), 0.0001, "Manual override suppresses recovery");
        }

        // Fail-closed subcase: verification failure on reconnect preserves restriction, sets pending flag, keeps recovery at 0.0
        String fcMac = "AA:BB:CC:20:00:05";
        HostKey fcKey = HostKey.of(fcMac, "NONE");
        Host fcHost = buildHost(fcMac, "NONE", "of:0000000000000001", "4", "10.10.10.115");
        liveOnosHosts.add(fcHost);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, fcHost));
        store.updateTrust(fcKey, 52.0f, 80.0f, 20.0f);
        HostSecurityRecord offlineFc = store.getHost(fcKey)
                .withPolicyApplied(PolicyCatalog.RATE_LIMIT_512KBPS_ID, PolicyCatalog.POLICY_RATE_LIMIT_512KBPS, 1, SecurityState.OFFLINE, null);
        setRecordTimestamps(offlineFc, System.currentTimeMillis() - 180_000L, 0L, System.currentTimeMillis() - 180_000L);
        store.putHost(fcKey, offlineFc);

        verifyEnforcementPasses.set(false);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, fcHost));

        // Async enforcement verification fails & rolls back -> stays RATE_LIMITED + pending verification = true + recovery suppressed
        long deadline = System.currentTimeMillis() + 3000L;
        while (!commandBus.isEnforcementVerificationPending(fcMac) && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertTrue(commandBus.isEnforcementVerificationPending(fcMac), "Failed verification must keep enforcementVerificationPending=true");
        assertEquals(SecurityState.RATE_LIMITED, store.getHost(fcKey).getCurrentState());
        assertEquals(PolicyCatalog.RATE_LIMIT_512KBPS_ID, store.getHost(fcKey).getAssignedPolicyId());

        PredictionRequestDto benign = new PredictionRequestDto();
        benign.setPredictionId("pred-failclosed-1");
        benign.setMac(fcMac);
        benign.setPrediction("BENIGN");
        benign.setPredictedClass(0);
        benign.setConfidence(0.99);
        benign.setFinal(true);
        PredictionRecord rec = new PredictionRecord(benign);
        trustManager.evaluatePredictionAndUpdateTrust(rec);
        assertEquals(0.0f, rec.getTrustRecovery(), 0.0001f, "Unverified enforcement must suppress recovery at 0.0");
        assertEquals(52.0f, store.getHost(fcKey).getTrustScore(), 0.001f);

        // Once verification recovers and re-enforce passes, pending flag clears cleanly
        verifyEnforcementPasses.set(true);
        assertTrue(commandBus.reEnforcePersistedPolicy(store.getHost(fcKey)));
        assertFalse(commandBus.isEnforcementVerificationPending(fcMac));
    }

    @Test
    void testR19_ManualTrustSyncAppliesToOfflineHostWhileAutonomousRemainsSuppressed() {
        String mac = "B2:C2:BB:19:21:DD";
        HostKey key = HostKey.of(mac, "NONE");
        HostSecurityRecord offlineBlocked = new HostSecurityRecord(
                HostLocationContext.of(key, "10.10.10.145", "of:0000000000000001", "5"))
                .withUpdatedScores(0.0f, 5.0f, 95.0f)
                .withPolicyApplied("POLICY_BLOCKED", PolicyCatalog.POLICY_BLOCKED, 1, SecurityState.OFFLINE, null);
        store.putHost(key, offlineBlocked);

        // 1. Autonomous update (targetTrustScore == null) on OFFLINE host MUST remain suppressed
        PolicyDecision autoDec = new PolicyDecision(
                mac, "NONE", PolicyCatalog.DEFAULT_MONITORED_ID, SecurityState.TRUSTED,
                ActionProfile.ALLOW_NORMAL, null, "Autonomous update", false,
                System.currentTimeMillis(), null, null);
        assertFalse(store.applyPolicy(autoDec));
        assertEquals(0.0f, store.getHost(key).getTrustScore(), 0.001f);
        assertEquals(SecurityState.OFFLINE, store.getHost(key).getCurrentState());

        // 2. Authorized manual ALLOW trust-sync (targetTrustScore == 80.0) on OFFLINE host MUST commit trust=80.0
        //    and POLICY_DEFAULT_MONITORED while keeping currentState=OFFLINE until ONOS presence returns
        PolicyDecision manualAllow = new PolicyDecision(
                mac, "NONE", PolicyCatalog.DEFAULT_MONITORED_ID, SecurityState.TRUSTED,
                ActionProfile.ALLOW_NORMAL, null, "Manual enforcement: operator allow", false,
                System.currentTimeMillis(), null, 80.0f);
        assertTrue(store.applyPolicy(manualAllow));
        HostSecurityRecord after = store.getHost(key);
        assertEquals(80.0f, after.getTrustScore(), 0.001f);
        assertEquals(PolicyCatalog.DEFAULT_MONITORED_ID, after.getAssignedPolicyId());
        assertEquals(SecurityState.OFFLINE, after.getCurrentState());
    }

    @Test
    void testLC04_GatewayImmunityAndMultiLocationIdentityFiltering() {
        String gwMac = "6E:8C:20:2A:6F:11";
        HostKey gwKey = HostKey.of(gwMac, "NONE");
        Host gw = buildHost(gwMac, "NONE", "of:0000000000000001", "1", "10.10.10.1");
        liveOnosHosts.add(gw);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, gw));

        store.putHost(gwKey, store.getHost(gwKey).withStateTransition(SecurityState.OFFLINE, null));
        hostManager.reconcileWithOnos("PERIODIC");

        HostSecurityRecord gwAfter = store.getHost(gwKey);
        assertEquals(SecurityState.TRUSTED, gwAfter.getCurrentState());
        assertEquals(PolicyCatalog.INFRA_TRUSTED_ID, gwAfter.getAssignedPolicyId());
        assertEquals(100.0f, gwAfter.getTrustScore(), 0.001f);

        // Multi-location / multi-IP + VLAN isolation:
        // Two live NONE locations exist for same MAC (plus one unmanaged IP location & one separate VLAN=10 location)
        String mac = "AA:BB:CC:30:00:01";
        Host loc1 = buildHost(mac, "NONE", "of:0000000000000001", "2", "0.0.0.0", "10.10.10.150");
        Host loc2 = buildHost(mac, "NONE", "of:0000000000000002", "5", "10.10.10.150");
        Host unmanaged = buildHost(mac, "NONE", "of:0000000000000003", "9", "192.168.99.55");
        Host otherVlan = buildHost(mac, "10", "of:0000000000000004", "1", "10.10.10.200");
        liveOnosHosts.addAll(Arrays.asList(loc1, loc2, unmanaged, otherVlan));

        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, loc1));
        HostSecurityRecord added = store.getHost(HostKey.of(mac, "NONE"));
        assertEquals("10.10.10.150", added.getIp(), "Deterministic IP must prefer usable managed IP over 0.0.0.0");

        // Remove loc1 while loc2 remains live in getHostsByMac -> must NOT transition to OFFLINE!
        liveOnosHosts.remove(loc1);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, loc1));
        HostSecurityRecord afterLoc1Removed = store.getHost(HostKey.of(mac, "NONE"));
        assertNotEquals(SecurityState.OFFLINE, afterLoc1Removed.getCurrentState(),
                "Host must stay online while surviving managed location loc2 exists on same (MAC, VLAN)");
        assertEquals("of:0000000000000002", afterLoc1Removed.getSwitchId());
        assertEquals("5", afterLoc1Removed.getPortNumber());

        // Now remove loc2 as well (only unmanaged & VLAN=10 remain) -> NONE key MUST transition to OFFLINE
        liveOnosHosts.remove(loc2);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, loc2));
        assertEquals(SecurityState.OFFLINE, store.getHost(HostKey.of(mac, "NONE")).getCurrentState());
    }

    @Test
    void testLC05aAnd05b_BidirectionalStaleEventRaceProtection() {
        String mac = "AA:BB:CC:40:00:01";
        HostKey key = HostKey.of(mac, "NONE");
        Host h = buildHost(mac, "NONE", "of:0000000000000001", "3", "10.10.10.177");
        liveOnosHosts.add(h);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, h));

        // LC-05a: HOST_REMOVED runs, then delayed HOST_ADDED executes while HostService reports absent
        liveOnosHosts.remove(h);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, h));
        long offlineLastSeen = store.getHost(key).getLastSeen();
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, h));
        assertEquals(SecurityState.OFFLINE, store.getHost(key).getCurrentState());
        assertEquals(offlineLastSeen, store.getHost(key).getLastSeen());

        // LC-05b: Host reconnects in ONOS HostService; delayed HOST_REMOVED callback runs -> must refuse OFFLINE!
        liveOnosHosts.add(h);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, h));
        assertNotEquals(SecurityState.OFFLINE, store.getHost(key).getCurrentState());

        // Fire stale HOST_REMOVED while h is still live in HostService
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, h));
        assertNotEquals(SecurityState.OFFLINE, store.getHost(key).getCurrentState(),
                "Stale HOST_REMOVED must NOT mark host OFFLINE while HostService confirms live presence");
    }

    @Test
    void testLC06_BenignPredictionWithoutPresenceDoesNotReactivateOrRecover() {
        String mac = "AA:BB:CC:50:00:01";
        HostKey key = HostKey.of(mac, "NONE");
        Host h = buildHost(mac, "NONE", "of:0000000000000001", "2", "10.10.10.182");
        liveOnosHosts.add(h);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, h));
        store.updateTrust(key, 52.0f, 80.0f, 20.0f);

        liveOnosHosts.remove(h);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, h));
        HostSecurityRecord offline = store.getHost(key);
        long preVersion = offline.getVersion();
        long preLastSeen = offline.getLastSeen();

        PredictionRequestDto dto = new PredictionRequestDto();
        dto.setPredictionId("pred-offline-benign-1");
        dto.setMac(mac);
        dto.setPrediction("BENIGN");
        dto.setPredictedClass(0);
        dto.setConfidence(0.99);
        dto.setFinal(true);
        PredictionRecord pRec = new PredictionRecord(dto);
        HostSecurityRecord after = trustManager.evaluatePredictionAndUpdateTrust(pRec);

        assertNotNull(after);
        assertTrue(after.getVersion() > preVersion, "CAS marker commit must still succeed");
        assertEquals(SecurityState.OFFLINE, after.getCurrentState(), "BENIGN prediction must NOT clear OFFLINE");
        assertEquals(52.0f, after.getTrustScore(), 0.001f);
        assertEquals(0.0f, pRec.getTrustRecovery(), 0.0001f);
        assertEquals(preLastSeen, after.getLastSeen(), "No-score BENIGN prediction on OFFLINE must preserve lastSeen");
    }

    @Test
    void testLC07_ReconnectVerifiedEnforcementCooldownAndRecoveryLifecycle() throws Exception {
        String mac = "AA:BB:CC:60:00:01";
        HostKey key = HostKey.of(mac, "NONE");
        Host h = buildHost(mac, "NONE", "of:0000000000000001", "2", "10.10.10.183");
        liveOnosHosts.add(h);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, h));

        long now = System.currentTimeMillis();
        HostSecurityRecord attacked = store.getHost(key)
                .withUpdatedScores(52.0f, 80.0f, 20.0f)
                .withAttackRecord(new AttackRecord("PORT_SCAN", "MEDIUM", "scan", 10.0f, now - 10_000L))
                .withPolicyApplied(PolicyCatalog.RATE_LIMIT_512KBPS_ID, PolicyCatalog.POLICY_RATE_LIMIT_512KBPS, 1, SecurityState.OFFLINE, null);
        store.putHost(key, attacked);

        // Reconnect while inside 60s attack cooldown -> RATE_LIMITED (52.0), recovery suppressed during cooldown
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, h));
        HostSecurityRecord reactivated = store.getHost(key);
        assertEquals(SecurityState.RATE_LIMITED, reactivated.getCurrentState());
        assertEquals(52.0f, reactivated.getTrustScore(), 0.001f);

        PredictionRequestDto insideCooldown = new PredictionRequestDto();
        insideCooldown.setPredictionId("pred-lc07-cd-1");
        insideCooldown.setMac(mac);
        insideCooldown.setPrediction("BENIGN");
        insideCooldown.setPredictedClass(0);
        insideCooldown.setConfidence(0.99);
        insideCooldown.setFinal(true);
        HostSecurityRecord afterCd = trustManager.evaluatePredictionAndUpdateTrust(new PredictionRecord(insideCooldown));
        assertEquals(52.0f, afterCd.getTrustScore(), 0.001f, "Must not recover inside 60s attack cooldown");

        // Advance past 60s cooldown & single recovery interval (+2.0)
        HostSecurityRecord aged = store.getHost(key);
        setRecordTimestamps(aged, now - 75_000L, now - 75_000L, aged.getLastSeen() - 5000L);
        long oldLastSeen = aged.getLastSeen();
        store.putHost(key, aged);

        PredictionRequestDto eligible = new PredictionRequestDto();
        eligible.setPredictionId("pred-lc07-rec-2");
        eligible.setMac(mac);
        eligible.setPrediction("BENIGN");
        eligible.setPredictedClass(0);
        eligible.setConfidence(0.99);
        eligible.setFinal(true);
        PredictionRecord rec2 = new PredictionRecord(eligible);
        HostSecurityRecord recovered = trustManager.evaluatePredictionAndUpdateTrust(rec2);

        assertEquals(54.0f, recovered.getTrustScore(), 0.001f, "Qualifying BENIGN after cooldown & verified enforcement must recover +2.0");
        assertTrue(recovered.getLastSeen() > oldLastSeen);
        assertTrue(recovered.hasAppliedMutation("pred:" + mac + "|NONE|pred-lc07-rec-2"));
    }

    @Test
    void testLC08_DefaultRetentionPreservesOfflineRecordsAndEvidence() throws Exception {
        String mac = "AA:BB:CC:70:00:01";
        HostKey key = HostKey.of(mac, "NONE");
        long stale = System.currentTimeMillis() - (10 * 60 * 1000L);
        HostSecurityRecord rec = new HostSecurityRecord(HostLocationContext.of(key, "10.10.10.199", "of:1", "1"))
                .withUpdatedScores(45.0f, 70.0f, 55.0f)
                .withAttackRecord(new AttackRecord("SYN_FLOOD", "HIGH", "attack", 20.0f, stale))
                .withStateTransition(SecurityState.OFFLINE, null);
        Field uFld = HostSecurityRecord.class.getDeclaredField("updatedAt");
        uFld.setAccessible(true);
        uFld.setLong(rec, stale);
        setRecordTimestamps(rec, stale, stale, stale);
        store.putHost(key, rec);

        // Run >= 3 sweeps (> 5 min offline, absent from HostService)
        hostManager.cleanupStaleHosts();
        hostManager.cleanupStaleHosts();
        hostManager.cleanupStaleHosts();

        HostSecurityRecord preserved = store.getHost(key);
        assertNotNull(preserved, "Durable HostSecurityRecord must be preserved by default");
        assertEquals(1, preserved.getHistoricalAttacks().size());
        assertEquals(45.0f, preserved.getTrustScore(), 0.001f);

        // Even if retention deletion is explicitly enabled, records carrying security evidence MUST stay protected
        hostManager.setOfflineRecordDeletionEnabled(true);
        hostManager.cleanupStaleHosts();
        hostManager.cleanupStaleHosts();
        assertNotNull(store.getHost(key), "Security evidence-bearing record must never be purged even when retention deletion is enabled");
    }

    @Test
    void testLC09_ManualOverrideReconstructionOnRestartAndConcurrentUpdateSafety() throws Exception {
        // Persist 4 manual overrides across different states before simulated restart
        String mBlk = "AA:BB:CC:80:00:01";
        String mRl = "AA:BB:CC:80:00:02";
        String mAllow = "AA:BB:CC:80:00:03";
        String mOff = "AA:BB:CC:80:00:04";

        store.putHost(HostKey.of(mBlk, "NONE"), new HostSecurityRecord(mBlk, "10.10.10.131", System.currentTimeMillis()));
        store.putHost(HostKey.of(mRl, "NONE"), new HostSecurityRecord(mRl, "10.10.10.132", System.currentTimeMillis()));
        store.putHost(HostKey.of(mAllow, "NONE"), new HostSecurityRecord(mAllow, "10.10.10.133", System.currentTimeMillis()));
        store.putHost(HostKey.of(mOff, "NONE"), new HostSecurityRecord(mOff, "10.10.10.134", System.currentTimeMillis()));

        store.applyPolicy(new PolicyDecision(mBlk, "NONE", "POLICY_MANUAL_BLOCK", SecurityState.BLOCKED,
                ActionProfile.HARD_BLOCK, null, "Manual block", true, System.currentTimeMillis(), null, null));
        store.applyPolicy(new PolicyDecision(mRl, "NONE", "POLICY_MANUAL_RATE_800", SecurityState.RATE_LIMITED,
                ActionProfile.RATE_LIMIT_MEDIUM, MeterProfile.MEDIUM, "Manual throttle", true, System.currentTimeMillis(), 800, null));
        store.applyPolicy(new PolicyDecision(mAllow, "NONE", "POLICY_MANUAL_ALLOW", SecurityState.MONITORED,
                ActionProfile.OBSERVATION, null, "Manual allow", true, System.currentTimeMillis(), null, null));
        store.applyPolicy(new PolicyDecision(mOff, "NONE", "POLICY_MANUAL_ISOLATE", SecurityState.ISOLATED,
                ActionProfile.QUARANTINE, null, "Manual isolate", true, System.currentTimeMillis(), null, null));
        store.updateState(HostKey.of(mOff, "NONE"), SecurityState.OFFLINE);

        // Simulate app restart with fresh EnforcementCommandBusImpl
        EnforcementCommandBusImpl restartedBus = new EnforcementCommandBusImpl();
        restartedBus.setAuditService(auditService);
        restartedBus.setProtectedAssetsRegistry(protectedRegistry);
        restartedBus.setEnforcementService(enforcementService);
        restartedBus.setSecurityStore(store);

        // Before activate/hydration completes, PolicyEngine must fail closed (suppress autonomous actions)
        policyEngine.commandBus = restartedBus;
        assertFalse(restartedBus.isHydrated());
        assertFalse(policyEngine.evaluateAndApply(store.getHostByMac(mRl).withUpdatedScores(95.0f, 100.0f, 0.0f)));

        restartedBus.activate();
        try {
            assertTrue(restartedBus.isHydrated());
            assertTrue(restartedBus.hasActiveManualOverride(mBlk));
            assertTrue(restartedBus.hasActiveManualOverride(mRl));
            assertTrue(restartedBus.hasActiveManualOverride(mAllow));
            assertTrue(restartedBus.hasActiveManualOverride(mOff));

            // Concurrent manual update after initial hydration must not be wiped by repeat reconcileOverridesFromStore()
            String mConcurrent = "AA:BB:CC:80:00:05";
            store.putHost(HostKey.of(mConcurrent, "NONE"), new HostSecurityRecord(mConcurrent, "10.10.10.135", System.currentTimeMillis()));
            CommandDispatchResult res = restartedBus.dispatch(new ManualEnforcementCommand(
                    "CMD-CONC-1", "IDEMP-CONC-1", "admin", "INC-9", "Concurrent manual lock",
                    CommandTimestamps.initial(), org.sdnsentinel.security.model.CommandStatus.RECEIVED,
                    mConcurrent, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, 0.0, null));
            assertTrue(res.isAccepted());
            restartedBus.reconcileOverridesFromStore();
            assertTrue(restartedBus.hasActiveManualOverride(mConcurrent));
            assertFalse(policyEngine.evaluateAndApply(store.getHostByMac(mAllow).withUpdatedScores(95.0f, 100.0f, 0.0f)));
        } finally {
            restartedBus.deactivate();
            policyEngine.commandBus = commandBus;
        }
    }

    @Test
    void testLC10_ConcurrentLifecycleEventsAcross1050HostsBoundedLocksNoDeadlocks() throws Exception {
        assertEquals(256, hostManager.getHostLockStripeCountForTest(), "Lock array must stay bounded at 256 stripes");

        ComponentContext ctx = mock(ComponentContext.class);
        Hashtable<String, Object> props = new Hashtable<>();
        props.put("managedNetworks", "10.10.0.0/16,10.0.0.0/24");
        when(ctx.getProperties()).thenReturn(props);
        hostManager.modified(ctx);

        int totalHosts = 1050;
        List<Host> hosts = new ArrayList<>(totalHosts);
        for (int i = 0; i < totalHosts; i++) {
            String mac = String.format("02:AA:%02X:%02X:%02X:%02X", (i >> 24) & 0xFF, (i >> 16) & 0xFF, (i >> 8) & 0xFF, i & 0xFF);
            String ip = String.format("10.10.%d.%d", (i / 250) + 1, (i % 250) + 2);
            hosts.add(buildHost(mac, "NONE", "of:0000000000000001", String.valueOf((i % 48) + 1), ip));
        }

        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();

        // 4 workers churn ADD/UPDATE/REMOVE symmetrically with liveOnosHosts updates
        for (int w = 0; w < 4; w++) {
            final int worker = w;
            futures.add(pool.submit(() -> {
                start.await();
                for (int i = worker; i < totalHosts; i += 4) {
                    Host h = hosts.get(i);
                    liveOnosHosts.add(h);
                    hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, h));
                    if (i % 3 == 0) {
                        liveOnosHosts.remove(h);
                        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, h));
                    }
                }
                return null;
            }));
        }

        // Concurrent reconciliation & cleanup sweeps validating strict lock ordering (maintenanceLock -> single stripe)
        futures.add(pool.submit(() -> {
            start.await();
            for (int r = 0; r < 5; r++) {
                hostManager.reconcileWithOnos("PERIODIC");
                hostManager.cleanupStaleHosts();
            }
            return null;
        }));

        start.countDown();
        for (Future<?> fut : futures) {
            fut.get(30, TimeUnit.SECONDS);
        }
        pool.shutdown();
        assertTrue(pool.awaitTermination(5, TimeUnit.SECONDS));

        // Final reconciliation ensures convergence for all 1,050 HostKeys cleanly
        hostManager.reconcileWithOnos("PERIODIC");
        int stored = 0;
        for (int i = 0; i < totalHosts; i++) {
            Host h = hosts.get(i);
            HostKey k = HostKey.of(h.mac().toString(), "NONE");
            HostSecurityRecord r = store.getHost(k);
            assertNotNull(r, "Durable record must exist (preserved even when OFFLINE) for index " + i);
            if (i % 3 == 0) {
                assertEquals(SecurityState.OFFLINE, r.getCurrentState(), "Removed host " + i + " must remain OFFLINE");
            } else {
                assertNotEquals(SecurityState.OFFLINE, r.getCurrentState(), "Live host " + i + " must be active");
            }
            stored++;
        }
        assertEquals(totalHosts, stored);
        assertEquals(256, hostManager.getHostLockStripeCountForTest());
    }
}
