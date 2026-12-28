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
import org.onosproject.core.ApplicationId;
import org.onosproject.core.CoreService;
import org.onosproject.core.DefaultApplicationId;
import org.onosproject.net.DefaultHost;
import org.onosproject.net.DeviceId;
import org.onosproject.net.Host;
import org.onosproject.net.HostId;
import org.onosproject.net.HostLocation;
import org.onosproject.net.PortNumber;
import org.onosproject.net.flow.DefaultFlowEntry;
import org.onosproject.net.flow.DefaultFlowRule;
import org.onosproject.net.flow.DefaultTrafficSelector;
import org.onosproject.net.flow.DefaultTrafficTreatment;
import org.onosproject.net.flow.FlowEntry;
import org.onosproject.net.flow.FlowId;
import org.onosproject.net.flow.FlowRule;
import org.onosproject.net.flow.FlowRuleService;
import org.onosproject.net.flow.IndexTableId;
import org.onosproject.net.flow.instructions.Instructions;
import org.onosproject.net.host.HostEvent;
import org.onosproject.net.host.HostService;
import org.onosproject.net.meter.Band;
import org.onosproject.net.meter.DefaultBand;
import org.onosproject.net.meter.Meter;
import org.onosproject.net.meter.MeterId;
import org.onosproject.net.meter.MeterService;
import org.onosproject.net.meter.MeterState;
import org.onosproject.net.provider.ProviderId;
import org.onosproject.store.service.AtomicCounter;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.ConsistentMapBuilder;
import org.onosproject.store.service.DistributedPrimitive;
import org.onosproject.store.service.MapEventListener;
import org.onosproject.store.service.Serializer;
import org.onosproject.store.service.StorageService;
import org.onosproject.store.service.Versioned;
import org.sdnsentinel.security.SecurityConstants;
import org.sdnsentinel.security.event.SecurityEvent;
import org.sdnsentinel.security.event.SecurityListener;
import org.sdnsentinel.security.impl.policy.AttackSeverityPolicyImpl;
import org.sdnsentinel.security.impl.policy.PredictionEvaluationPolicyImpl;
import org.sdnsentinel.security.impl.policy.TrustRecoveryPolicyImpl;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AuditType;
import org.sdnsentinel.security.model.CommandAuditRecord;
import org.sdnsentinel.security.model.CommandContext;
import org.sdnsentinel.security.model.CommandStatus;
import org.sdnsentinel.security.model.EnforcementContext;
import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.FailureCategory;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.OperatorRole;
import org.sdnsentinel.security.model.HostStatistics;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.rest.EnforcementCommandResource;
import org.sdnsentinel.security.service.EnforcementCommandBus;
import org.sdnsentinel.security.service.EnforcementService;
import org.sdnsentinel.security.service.FlowManagerService;
import org.sdnsentinel.security.service.MeterManagerService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityService;
import org.sdnsentinel.security.service.VerificationService;
import org.sdnsentinel.security.service.command.CommandDispatchResult;
import org.sdnsentinel.security.service.command.ManualEnforcementCommand;
import org.sdnsentinel.security.util.SecurityKryoNamespace;
import org.sdnsentinel.security.validation.CommandValidator;

import javax.ws.rs.core.Response;
import javax.ws.rs.core.SecurityContext;
import java.io.ByteArrayInputStream;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.security.Principal;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.*;

/**
 * Activity A1 regression suite covering bounded enforcement retries (RT-01..RT-12),
 * unchanged-location reconnect triggers (RC-01..RC-05), and lock-boundary event
 * publication safety (LK-01..LK-06).
 */
public class EnforcementRetryAndLockBoundaryRegressionTest {

    private static final Serializer KRYO = Serializer.using(SecurityKryoNamespace.INSTANCE);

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

        private Versioned<V> decode(Entry e) {
            return e == null ? null : new Versioned<>(KRYO.decode(e.bytes), e.version);
        }

        @Override public String name() { return "kryo-a1-map"; }
        @Override public DistributedPrimitive.Type primitiveType() { return DistributedPrimitive.Type.CONSISTENT_MAP; }
        @Override public int size() { return map.size(); }
        @Override public boolean isEmpty() { return map.isEmpty(); }
        @Override public boolean containsKey(K key) { return map.containsKey(key); }
        @Override public boolean containsValue(V value) { return false; }
        @Override public synchronized Versioned<V> get(K key) { return decode(map.get(key)); }
        @Override public synchronized Versioned<V> getOrDefault(K key, V defaultValue) {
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
            if (cur == null || cur.value() == null) return null;
            V next = remappingFunction.apply(key, cur.value());
            if (next == null) {
                map.remove(key);
                return null;
            }
            Entry updated = new Entry(KRYO.encode(next), seq.getAndIncrement());
            map.put(key, updated);
            return decode(updated);
        }

        @Override public synchronized Versioned<V> put(K key, V value) {
            Entry prev = map.put(key, new Entry(KRYO.encode(value), seq.getAndIncrement()));
            return decode(prev);
        }

        @Override public synchronized Versioned<V> putAndGet(K key, V value) {
            Entry updated = new Entry(KRYO.encode(value), seq.getAndIncrement());
            map.put(key, updated);
            return decode(updated);
        }

        @Override public synchronized Versioned<V> remove(K key) { return decode(map.remove(key)); }
        @Override public synchronized void clear() { map.clear(); }
        @Override public Set<K> keySet() { return new LinkedHashSet<>(map.keySet()); }
        @Override public Collection<Versioned<V>> values() {
            List<Versioned<V>> out = new ArrayList<>();
            map.values().forEach(e -> out.add(decode(e)));
            return out;
        }
        @Override public Set<Map.Entry<K, Versioned<V>>> entrySet() {
            Map<K, Versioned<V>> out = new LinkedHashMap<>();
            map.forEach((k, v) -> out.put(k, decode(v)));
            return out.entrySet();
        }
        @Override public synchronized Versioned<V> putIfAbsent(K key, V value) {
            Entry cur = map.get(key);
            if (cur == null) {
                map.put(key, new Entry(KRYO.encode(value), seq.getAndIncrement()));
                return null;
            }
            return decode(cur);
        }
        @Override public synchronized boolean remove(K key, V value) { return false; }
        @Override public synchronized boolean remove(K key, long version) {
            Entry cur = map.get(key);
            if (cur != null && cur.version == version) {
                map.remove(key);
                return true;
            }
            return false;
        }
        @Override public synchronized Versioned<V> replace(K key, V value) {
            Entry cur = map.get(key);
            if (cur != null) {
                map.put(key, new Entry(KRYO.encode(value), seq.getAndIncrement()));
                return decode(cur);
            }
            return null;
        }
        @Override public synchronized boolean replace(K key, V oldValue, V newValue) { return false; }
        @Override public synchronized boolean replace(K key, long oldVersion, V newValue) {
            Entry cur = map.get(key);
            if (cur != null && cur.version == oldVersion) {
                map.put(key, new Entry(KRYO.encode(newValue), seq.getAndIncrement()));
                return true;
            }
            return false;
        }
        @Override public synchronized Map<K, V> asJavaMap() {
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
        volatile java.util.function.Consumer<SecurityEvent> interceptor;

        @Override
        public void publish(SecurityEvent event) {
            if (event == null) return;
            java.util.function.Consumer<SecurityEvent> hook = interceptor;
            if (hook != null) {
                hook.accept(event);
            }
            published.add(event);
            for (SecurityListener l : listeners) {
                l.event(event);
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

    private SecurityStoreImpl store;
    private InProcessSecurityService securityService;
    private HostService hostService;
    private HostContextManager hostManager;
    private SimpleProtectedRegistry protectedRegistry;
    private EnforcementCommandBusImpl commandBus;
    private EnforcementServiceImpl enforcementService;
    private PolicyEngineImpl policyEngine;
    private TrustRecoveryPolicyImpl recoveryPolicy;
    private AuditServiceImpl auditService;
    private List<Host> liveOnosHosts;

    private final AtomicBoolean deviceReachable = new AtomicBoolean(true);
    private final AtomicBoolean flowVerifyPasses = new AtomicBoolean(true);
    private final AtomicBoolean meterVerifyPasses = new AtomicBoolean(true);
    private final AtomicBoolean flowInstallThrows = new AtomicBoolean(false);
    private volatile String flowInstallErrorReason = "FLOW_INSTALL_TRANSIENT_ERR";
    private final AtomicBoolean createMetersReturnsIds = new AtomicBoolean(false);
    private final AtomicInteger executionCount = new AtomicInteger(0);
    private final AtomicLong fakeClockMs = new AtomicLong(1_000_000L);
    private final AtomicReference<EnforcementContext> capturedSubmittedContext = new AtomicReference<>();
    private final AtomicBoolean armVerifyBlockOnSubmit = new AtomicBoolean(false);
    private volatile CountDownLatch pendingSubmitEnteredLatch;
    private volatile CountDownLatch pendingSubmitReleaseLatch;
    private volatile CountDownLatch transactionDoneLatch;
    private volatile CountDownLatch blockInVerificationLatch;
    private volatile CountDownLatch enteredBlockedVerifyLatch;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() throws Exception {
        liveOnosHosts = new CopyOnWriteArrayList<>();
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
        store.setHostMapV2(new KryoConsistentMap<>());
        store.setHostMapV3(new KryoConsistentMap<>());
        store.setPolicyMap(new KryoConsistentMap<>());
        store.setAssetMap(new KryoConsistentMap<>());
        store.setMetaMap(new KryoConsistentMap<>());
        store.setPendingIntentMap(new KryoConsistentMap<>());
        store.setPendingIntentSlotCounter(storageService.getAtomicCounter("sdn-sentinel-pending-intent-slots-v1"));
        store.setPendingIntentGenCounter(storageService.getAtomicCounter("sdn-sentinel-pending-intent-gen-v1"));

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

        enforcementService = new EnforcementServiceImpl() {
            @Override
            public org.sdnsentinel.security.model.EnforcementResponse executeContext(EnforcementContext context) {
                capturedSubmittedContext.set(context);
                if (armVerifyBlockOnSubmit.compareAndSet(true, false)) {
                    enteredBlockedVerifyLatch = pendingSubmitEnteredLatch;
                    blockInVerificationLatch = pendingSubmitReleaseLatch;
                }
                executionCount.incrementAndGet();
                return super.executeContext(context);
            }
        };
        enforcementService.securityStoreService = store;
        enforcementService.protectedAssetsRegistry = protectedRegistry;
        enforcementService.setFlowManager(new FlowManagerService() {
            @Override
            public Set<String> installBlockFlows(HostSecurityRecord h, ActionProfile p, String tx) {
                if (flowInstallThrows.get()) throw new RuntimeException(flowInstallErrorReason);
                return Collections.singleton("F-BLK");
            }
            @Override
            public Set<String> installRateLimitFlows(HostSecurityRecord h, List<String> m, String tx) {
                if (flowInstallThrows.get()) throw new RuntimeException(flowInstallErrorReason);
                return Collections.singleton("F-RL");
            }
            @Override public Set<String> installMonitorFlows(HostSecurityRecord h, String tx) { return Collections.singleton("F-MON"); }
            @Override public Set<String> installQuarantineFlows(HostSecurityRecord h, String tx) { return Collections.singleton("F-QUAR"); }
            @Override public int removeAllFlows(String mac, String d) { return 1; }
            @Override public boolean removeFlowById(String id) { return true; }
            @Override public boolean verifyFlowsExist(Set<String> ids) { return flowVerifyPasses.get(); }
        });
        enforcementService.setMeterManager(new MeterManagerService() {
            @Override
            public List<String> createMeters(HostSecurityRecord h, MeterProfile p, Integer kbps, String tx) {
                return createMetersReturnsIds.get() ? Collections.singletonList("M-1") : Collections.emptyList();
            }
            @Override public int removeAllMeters(String mac) { return 0; }
            @Override public boolean removeMeterById(String id, String dev) { return true; }
            @Override public boolean verifyMetersExist(Set<String> ids, String dev) { return meterVerifyPasses.get(); }
        });
        enforcementService.setVerificationService(new VerificationService() {
            @Override
            public boolean verifyFlows(HostSecurityRecord h, Set<String> ids, ActionProfile p) {
                CountDownLatch blk = blockInVerificationLatch;
                if (blk != null) {
                    CountDownLatch entered = enteredBlockedVerifyLatch;
                    if (entered != null) entered.countDown();
                    try { blk.await(8, TimeUnit.SECONDS); } catch (InterruptedException ignored) {}
                }
                return flowVerifyPasses.get();
            }
            @Override public boolean verifyMeters(HostSecurityRecord h, Set<String> ids, MeterProfile p) { return meterVerifyPasses.get(); }
            @Override public boolean verifyNoFlowsExist(String mac, String dev) { return true; }
            @Override public boolean isDeviceReachable(String dev) { return deviceReachable.get(); }
        });
        enforcementService.bindSecurityService(securityService);
        enforcementService.activate();

        commandBus = new EnforcementCommandBusImpl();
        commandBus.setClock(fakeClockMs::get);
        commandBus.setJitterSource(() -> 0.0);
        commandBus.setRetryTickIntervalMs(60_000L);
        commandBus.setRetryConfig(1_000L, 4_000L, 3, 1024, 0.0);
        commandBus.setAuditService(auditService);
        commandBus.setSecurityStore(store);
        commandBus.setProtectedAssetsRegistry(protectedRegistry);
        commandBus.setEnforcementService(enforcementService);
        commandBus.activate();
        // Register test latch observer AFTER commandBus.activate() so bus state updates commit first
        enforcementService.registerDetailedTransactionOutcomeListener((ctx, ok, cat, r) -> {
            CountDownLatch l = transactionDoneLatch;
            if (l != null) l.countDown();
        });

        recoveryPolicy = new TrustRecoveryPolicyImpl();
        policyEngine = new PolicyEngineImpl();
        policyEngine.securityStoreService = store;
        policyEngine.securityService = securityService;
        policyEngine.protectedAssetsRegistry = protectedRegistry;
        policyEngine.commandBus = commandBus;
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
        blockInVerificationLatch = null;
        enteredBlockedVerifyLatch = null;
        pendingSubmitEnteredLatch = null;
        pendingSubmitReleaseLatch = null;
        armVerifyBlockOnSubmit.set(false);
        if (hostManager != null && hostManager.isActive()) hostManager.deactivate();
        if (policyEngine != null) policyEngine.deactivate();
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

    private HostSecurityRecord seedHost(String mac, String ip, SecurityState state, String policyId, boolean manualOverride) {
        HostKey key = HostKey.of(mac, "NONE");
        Host h = buildHost(mac, "NONE", "of:0000000000000001", "2", ip);
        liveOnosHosts.add(h);
        HostSecurityRecord rec = new HostSecurityRecord(HostLocationContext.of(key, ip, "of:0000000000000001", "2", "NONE", System.currentTimeMillis()))
                .withUpdatedScores(45.0f, 70.0f, 55.0f);
        store.putHost(key, rec);
        PolicyDecision dec = new PolicyDecision(mac, "NONE", policyId, state,
                state == SecurityState.BLOCKED ? ActionProfile.HARD_BLOCK : ActionProfile.RATE_LIMIT_LOW,
                state == SecurityState.RATE_LIMITED ? MeterProfile.LOW : null,
                manualOverride ? "Manual lock" : "Auto policy",
                manualOverride, System.currentTimeMillis(), state == SecurityState.RATE_LIMITED ? 512 : null, null);
        store.applyPolicy(dec);
        return store.getHost(key);
    }

    private void awaitLatch(CountDownLatch latch) throws InterruptedException {
        assertTrue(latch.await(15, TimeUnit.SECONDS), "Timed out waiting for async enforcement transaction");
    }

    @Test
    void testRT01_TransientFailureEntersRetryProcessing() throws Exception {
        String mac = "AA:BB:CC:90:00:01";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.201", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        deviceReachable.set(false);
        transactionDoneLatch = new CountDownLatch(1);

        assertTrue(commandBus.reEnforcePersistedPolicy(rec));
        awaitLatch(transactionDoneLatch);

        assertTrue(commandBus.isEnforcementVerificationPending(mac));
        EnforcementCommandBus.RetryStateSnapshot snap = commandBus.getRetryStateSnapshot(mac);
        assertNotNull(snap, "Transient device unreachable failure must create RetryEntry");
        assertEquals(1, snap.getRetryCount());
        assertFalse(snap.isExhausted());
        assertTrue(snap.getLastFailureReason().contains("DEVICE_UNREACHABLE"));
    }

    @Test
    void testRT02_ScheduledRetryProcessesEligibleWorkAutomatically() throws Exception {
        EnforcementServiceImpl autoSvc = new EnforcementServiceImpl();
        autoSvc.securityStoreService = store;
        autoSvc.protectedAssetsRegistry = protectedRegistry;
        AtomicBoolean autoVerifyPasses = new AtomicBoolean(false);
        autoSvc.setFlowManager(new FlowManagerService() {
            @Override public Set<String> installBlockFlows(HostSecurityRecord h, ActionProfile p, String tx) { return Collections.singleton("F-AUTO"); }
            @Override public Set<String> installRateLimitFlows(HostSecurityRecord h, List<String> m, String tx) { return Collections.singleton("F-AUTO-RL"); }
            @Override public Set<String> installMonitorFlows(HostSecurityRecord h, String tx) { return Collections.singleton("F-AUTO-MON"); }
            @Override public Set<String> installQuarantineFlows(HostSecurityRecord h, String tx) { return Collections.singleton("F-AUTO-QUAR"); }
            @Override public int removeAllFlows(String mac, String d) { return 1; }
            @Override public boolean removeFlowById(String id) { return true; }
            @Override public boolean verifyFlowsExist(Set<String> ids) { return autoVerifyPasses.get(); }
        });
        autoSvc.setMeterManager(new MeterManagerService() {
            @Override public List<String> createMeters(HostSecurityRecord h, MeterProfile p, Integer kbps, String tx) { return Collections.emptyList(); }
            @Override public int removeAllMeters(String mac) { return 0; }
            @Override public boolean removeMeterById(String id, String dev) { return true; }
            @Override public boolean verifyMetersExist(Set<String> ids, String dev) { return true; }
        });
        autoSvc.setVerificationService(new VerificationService() {
            @Override public boolean verifyFlows(HostSecurityRecord h, Set<String> ids, ActionProfile p) { return autoVerifyPasses.get(); }
            @Override public boolean verifyMeters(HostSecurityRecord h, Set<String> ids, MeterProfile p) { return true; }
            @Override public boolean verifyNoFlowsExist(String mac, String dev) { return true; }
            @Override public boolean isDeviceReachable(String dev) { return true; }
        });
        autoSvc.activate();

        EnforcementCommandBusImpl autoBus = new EnforcementCommandBusImpl();
        autoBus.setRetryTickIntervalMs(25L);
        autoBus.setRetryConfig(20L, 100L, 4, 128, 0.0);
        autoBus.setAuditService(auditService);
        autoBus.setSecurityStore(store);
        autoBus.setProtectedAssetsRegistry(protectedRegistry);
        autoBus.setEnforcementService(autoSvc);
        autoBus.activate();
        CountDownLatch initialDone = new CountDownLatch(1);
        CountDownLatch autoTxDone = new CountDownLatch(1);
        AtomicBoolean watchAutoSuccess = new AtomicBoolean(false);
        autoSvc.registerDetailedTransactionOutcomeListener((ctx, ok, cat, reason) -> {
            if (!ok) {
                initialDone.countDown();
            }
            if (watchAutoSuccess.get() && ok) {
                autoTxDone.countDown();
            }
        });
        try {
            String mac = "AA:BB:CC:90:00:02";
            HostSecurityRecord rec = seedHost(mac, "10.10.10.202", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);

            assertTrue(autoBus.reEnforcePersistedPolicy(rec));
            awaitLatch(initialDone);
            long deadlineInit = System.currentTimeMillis() + 3000L;
            while (!autoBus.isEnforcementVerificationPending(mac) && System.currentTimeMillis() < deadlineInit) {
                Thread.sleep(10);
            }
            assertTrue(autoBus.isEnforcementVerificationPending(mac));

            // Allow verification to succeed so scheduled retry clears pending automatically
            watchAutoSuccess.set(true);
            autoVerifyPasses.set(true);
            assertTrue(autoTxDone.await(5, TimeUnit.SECONDS), "Scheduled retry must fire automatically");

            long deadline = System.currentTimeMillis() + 3000L;
            while ((autoBus.isEnforcementVerificationPending(mac) || autoBus.getActiveRetryQueueSize() > 0)
                    && System.currentTimeMillis() < deadline) {
                Thread.sleep(15);
            }
            assertFalse(autoBus.isEnforcementVerificationPending(mac), "Scheduled retry must clear pending on verified commit");
            assertEquals(0, autoBus.getActiveRetryQueueSize());
        } finally {
            autoBus.deactivate();
            autoSvc.deactivate();
        }
    }

    @Test
    void testRT03_ExponentialBackoffPreventsImmediateRepeatedExecution() throws Exception {
        String mac = "AA:BB:CC:90:00:03";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.203", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        commandBus.setRetryConfig(1_000L, 4_000L, 5, 128, 0.0);
        flowVerifyPasses.set(false);
        flowInstallThrows.set(true);
        transactionDoneLatch = new CountDownLatch(1);

        assertTrue(commandBus.reEnforcePersistedPolicy(rec));
        awaitLatch(transactionDoneLatch);
        int afterInitial = executionCount.get();

        // Not eligible before 1,000ms
        fakeClockMs.addAndGet(999L);
        assertEquals(0, commandBus.retryPendingCommands(), "Backoff must block early retry at +999ms");
        assertEquals(afterInitial, executionCount.get());

        // Attempt 1 eligible at +1,000ms (total +1,000ms) -> fails -> schedules attempt 2 (+2,000ms)
        transactionDoneLatch = new CountDownLatch(1);
        fakeClockMs.addAndGet(1L);
        assertEquals(1, commandBus.retryPendingCommands());
        awaitLatch(transactionDoneLatch);
        assertEquals(2, commandBus.getRetryStateSnapshot(mac).getRetryCount());

        // Not eligible before +2,000ms
        fakeClockMs.addAndGet(1_999L);
        assertEquals(0, commandBus.retryPendingCommands(), "Exponential backoff must block early attempt 2 at +1999ms");

        fakeClockMs.addAndGet(1L);
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(1, commandBus.retryPendingCommands());
        awaitLatch(transactionDoneLatch);
        assertEquals(3, commandBus.getRetryStateSnapshot(mac).getRetryCount());

        // Jitter clamping post-jitter <= maxRetryDelayMs (attempt 2 already scheduled attempt 3 at +4000ms)
        commandBus.setJitterSource(() -> 1.0);
        commandBus.setRetryConfig(1_000L, 2_000L, 6, 128, 0.15);
        long clockAtAttempt3 = fakeClockMs.addAndGet(4_000L);
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(1, commandBus.retryPendingCommands());
        awaitLatch(transactionDoneLatch);
        EnforcementCommandBus.RetryStateSnapshot jitterSnap = commandBus.getRetryStateSnapshot(mac);
        assertTrue(jitterSnap.getNextRetryAtMs() - clockAtAttempt3 <= 2_000L,
                "Delay after jitter must stay capped at <= maxRetryDelayMs");

        // Invalid retry config and non-positive clock rejected fail-closed
        assertThrows(IllegalArgumentException.class, () -> commandBus.setRetryConfig(0L, 1_000L, 3, 10, 0.0));
        assertThrows(IllegalArgumentException.class, () -> commandBus.setRetryConfig(2_000L, 1_000L, 3, 10, 0.0));
        assertThrows(IllegalArgumentException.class, () -> commandBus.setRetryConfig(100L, 1_000L, -1, 10, 0.0));
        assertThrows(IllegalArgumentException.class, () -> commandBus.setRetryConfig(100L, 1_000L, 3, 0, 0.0));
        assertThrows(IllegalArgumentException.class, () -> commandBus.setRetryConfig(100L, 1_000L, 3, 10, 1.1));
        assertThrows(IllegalArgumentException.class, () -> commandBus.setRetryTickIntervalMs(0L));

        EnforcementCommandBusImpl badClockBus = new EnforcementCommandBusImpl();
        badClockBus.setClock(() -> 0L);
        badClockBus.setSecurityStore(store);
        badClockBus.setEnforcementService(enforcementService);
        badClockBus.activate();
        try {
            assertThrows(IllegalStateException.class, () -> badClockBus.reEnforcePersistedPolicy(store.getHost(HostKey.of(mac, "NONE"))));
        } finally {
            badClockBus.deactivate();
        }
    }

    @Test
    void testRT04_MaxAttemptsEnforcedAndStopsAfterExhaustion() throws Exception {
        String mac = "AA:BB:CC:90:00:04";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.204", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        commandBus.setRetryConfig(100L, 400L, 3, 128, 0.0);
        deviceReachable.set(false);

        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.reEnforcePersistedPolicy(rec));
        awaitLatch(transactionDoneLatch);

        for (int attempt = 1; attempt <= 3; attempt++) {
            fakeClockMs.addAndGet(1_000L);
            transactionDoneLatch = new CountDownLatch(1);
            assertEquals(1, commandBus.retryPendingCommands(), "Expected retry attempt " + attempt);
            awaitLatch(transactionDoneLatch);
        }

        EnforcementCommandBus.RetryStateSnapshot exhausted = commandBus.getRetryStateSnapshot(mac);
        assertNotNull(exhausted);
        assertTrue(exhausted.isExhausted(), "After maxRetryAttempts=3 retries, entry must be marked exhausted");
        assertEquals(3, exhausted.getRetryCount());

        fakeClockMs.addAndGet(100_000L);
        assertEquals(0, commandBus.retryPendingCommands(), "Exhausted retry entry must execute zero further auto-retries");
    }

    @Test
    void testRT05_RetryQueueRemainsBoundedUnderBurstFailures() throws Exception {
        int cap = 5;
        commandBus.setRetryConfig(1_000L, 4_000L, 3, cap, 0.0);
        deviceReachable.set(false);

        int threads = 16;
        int totalHosts = 40;
        List<HostSecurityRecord> burstHosts = new ArrayList<>();
        for (int i = 1; i <= totalHosts; i++) {
            String mac = String.format("AA:BB:CC:91:00:%02X", i);
            burstHosts.add(seedHost(mac, "10.10.10." + (10 + i), SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true));
        }
        CountDownLatch allDone = new CountDownLatch(totalHosts);
        enforcementService.registerDetailedTransactionOutcomeListener((ctx, ok, cat, reason) -> allDone.countDown());
        ExecutorService burstPool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            final int tid = t;
            futures.add(burstPool.submit(() -> {
                start.await();
                for (int i = tid; i < totalHosts; i += threads) {
                    assertTrue(commandBus.reEnforcePersistedPolicy(burstHosts.get(i)));
                }
                return null;
            }));
        }
        start.countDown();
        for (Future<?> f : futures) {
            f.get(10, TimeUnit.SECONDS);
        }
        assertTrue(allDone.await(10, TimeUnit.SECONDS), "All concurrent burst failures must finish");
        burstPool.shutdownNow();

        assertEquals(cap, commandBus.getActiveRetryQueueSize(), "Retry registry must remain strictly capped without overshoot");
        assertEquals(cap, commandBus.getReservedRetrySlotCount(), "Reserved capacity slots must match active cap without overshoot");
        for (HostSecurityRecord hr : burstHosts) {
            assertTrue(commandBus.isEnforcementVerificationPending(hr.getMac()), "All overflow/failed hosts keep fail-closed pending=true");
        }
        List<CommandAuditRecord> audits = auditService.getAllAuditRecords();
        assertTrue(audits.stream().anyMatch(a -> "RETRY_CAPACITY_EXHAUSTED".equals(a.getReason())));

        // Recover all queued slots -> frees capacity so an overflow host can now reserve a retry slot cleanly
        deviceReachable.set(true);
        flowVerifyPasses.set(true);
        fakeClockMs.addAndGet(10_000L);
        CountDownLatch recoveredAll = new CountDownLatch(cap);
        enforcementService.registerDetailedTransactionOutcomeListener((ctx, ok, cat, reason) -> {
            if (ok) recoveredAll.countDown();
        });
        assertEquals(cap, commandBus.retryPendingCommands());
        assertTrue(recoveredAll.await(10, TimeUnit.SECONDS));
        assertEquals(0, commandBus.getReservedRetrySlotCount(), "Recovered slots must be released back to capacity pool");

        deviceReachable.set(false);
        String lateMac = String.format("AA:BB:CC:91:00:%02X", totalHosts);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.reEnforcePersistedPolicy(store.getHost(HostKey.of(lateMac, "NONE"))));
        awaitLatch(transactionDoneLatch);
        assertEquals(1, commandBus.getActiveRetryQueueSize(), "Freed capacity must accept new retry entries");
    }

    @Test
    void testRT06_DuplicateRetriesForSameHostAndTransactionDeduplicated() throws Exception {
        String mac = "AA:BB:CC:90:00:06";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.206", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        deviceReachable.set(false);
        transactionDoneLatch = new CountDownLatch(1);

        assertTrue(commandBus.reEnforcePersistedPolicy(rec));
        awaitLatch(transactionDoneLatch);
        assertEquals(1, commandBus.getActiveRetryQueueSize());

        // Re-trigger during active backoff -> deduplicated cleanly
        assertFalse(commandBus.reEnforcePersistedPolicy(rec), "Re-enforce inside active backoff must deduplicate");
        assertEquals(1, commandBus.getActiveRetryQueueSize(), "Queue size must remain 1 per MAC");
    }

    @Test
    void testRT07_AuthoritativeVerificationClearsPendingOnlyAfterFlowAndMeterReadback() throws Exception {
        String mac = "AA:BB:CC:90:00:07";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.207", SecurityState.RATE_LIMITED, PolicyCatalog.RATE_LIMIT_512KBPS_ID, false);
        commandBus.setRetryConfig(100L, 400L, 4, 128, 0.0);
        enforcementService.setMeterPollConfig(10, 50L, 5000L);
        createMetersReturnsIds.set(true);
        flowVerifyPasses.set(true);
        meterVerifyPasses.set(false);

        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.reEnforcePersistedPolicy(rec));
        awaitLatch(transactionDoneLatch);

        // Even though flow install & meter allocation returned, meterVerifyPasses=false must keep pending=true!
        assertTrue(commandBus.isEnforcementVerificationPending(mac),
                "Pending must NOT clear when flow install returns or meter verification fails");

        // Now allow meter readback verification to succeed and run retry
        meterVerifyPasses.set(true);
        fakeClockMs.addAndGet(200L);
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(1, commandBus.retryPendingCommands());
        awaitLatch(transactionDoneLatch);

        assertFalse(commandBus.isEnforcementVerificationPending(mac),
                "Pending must clear once both flow and meter verification pass and commit");

        // Real VerificationServiceImpl checks: exact profile rates (512, 1000, 5000, custom 750),
        // host-bound meter isolation (cross-host same-rate meter rejected), appId ownership, DROP band, KB_PER_SEC, empty ID fail-closed
        CoreService realCore = mock(CoreService.class);
        ApplicationId sentinelAppId = new DefaultApplicationId(77, SecurityConstants.APP_ID);
        ApplicationId foreignAppId = new DefaultApplicationId(99, "org.foreign.app");
        when(realCore.registerApplication(SecurityConstants.APP_ID)).thenReturn(sentinelAppId);
        FlowRuleService realFlowRuleSvc = mock(FlowRuleService.class);
        MeterService realMeterSvc = mock(MeterService.class);

        VerificationServiceImpl realVerifier = new VerificationServiceImpl();
        realVerifier.coreService = realCore;
        realVerifier.flowRuleService = realFlowRuleSvc;
        realVerifier.meterService = realMeterSvc;
        realVerifier.activate();

        DeviceId dev1 = DeviceId.deviceId("of:0000000000000001");
        String macA = "00:11:22:33:44:AA";
        String macB = "00:11:22:33:44:BB";
        HostSecurityRecord hostA = new HostSecurityRecord(HostLocationContext.of(HostKey.of(macA, "NONE"), "10.10.10.51", dev1.toString(), "1"));
        HostSecurityRecord hostB = new HostSecurityRecord(HostLocationContext.of(HostKey.of(macB, "NONE"), "10.10.10.52", dev1.toString(), "2"));

        Meter meterB1000 = mock(Meter.class);
        when(meterB1000.appId()).thenReturn(sentinelAppId);
        when(meterB1000.deviceId()).thenReturn(dev1);
        when(meterB1000.meterCellId()).thenReturn(MeterId.meterId(20L));
        when(meterB1000.state()).thenReturn(MeterState.ADDED);
        when(meterB1000.unit()).thenReturn(Meter.Unit.KB_PER_SEC);
        when(meterB1000.bands()).thenReturn(Collections.singletonList(DefaultBand.builder().ofType(Band.Type.DROP).withRate(1000L).burstSize(500L).build()));

        FlowRule ruleB = DefaultFlowRule.builder()
                .forDevice(dev1)
                .fromApp(sentinelAppId)
                .withSelector(DefaultTrafficSelector.builder().matchEthSrc(MacAddress.valueOf(macB)).build())
                .withTreatment(DefaultTrafficTreatment.builder().meter(MeterId.meterId(20L)).build())
                .withPriority(50000)
                .forTable(0)
                .makePermanent()
                .build();
        FlowEntry entryB = new DefaultFlowEntry(ruleB, FlowEntry.FlowEntryState.ADDED, 0, 0, 0);

        when(realFlowRuleSvc.getFlowEntriesById(sentinelAppId)).thenReturn(Collections.singletonList(entryB));
        when(realMeterSvc.getMeters(dev1)).thenReturn(Collections.singletonList(meterB1000));

        // Fail-closed: empty flow/meter IDs on restrictive profiles fail; hostB's 1000 kbps meter must NEVER satisfy hostA!
        assertFalse(realVerifier.verifyFlows(hostA, Collections.emptySet(), ActionProfile.HARD_BLOCK));
        assertFalse(realVerifier.verifyFlows(hostA, Collections.emptySet(), ActionProfile.RATE_LIMIT_MEDIUM));
        assertFalse(realVerifier.verifyMeters(hostA, Collections.emptySet(), MeterProfile.MEDIUM));
        assertTrue(realVerifier.verifyMeters(hostB, Collections.emptySet(), MeterProfile.MEDIUM));

        assertEquals(0, SecurityConstants.ENFORCEMENT_TABLE_ID, "Configured enforcement table must remain Table 0");

        // Wrong rate, wrong band, wrong unit, wrong appId rejected; exact 512/1000/5000/custom 750 succeed
        Meter meterA512 = mock(Meter.class);
        when(meterA512.appId()).thenReturn(sentinelAppId);
        when(meterA512.deviceId()).thenReturn(dev1);
        when(meterA512.meterCellId()).thenReturn(MeterId.meterId(10L));
        when(meterA512.state()).thenReturn(MeterState.ADDED);
        when(meterA512.unit()).thenReturn(Meter.Unit.KB_PER_SEC);
        when(meterA512.bands()).thenReturn(Collections.singletonList(DefaultBand.builder().ofType(Band.Type.DROP).withRate(512L).burstSize(256L).build()));

        Meter meterA5000 = mock(Meter.class);
        when(meterA5000.appId()).thenReturn(sentinelAppId);
        when(meterA5000.deviceId()).thenReturn(dev1);
        when(meterA5000.meterCellId()).thenReturn(MeterId.meterId(11L));
        when(meterA5000.state()).thenReturn(MeterState.PENDING_ADD);
        when(meterA5000.unit()).thenReturn(Meter.Unit.KB_PER_SEC);
        when(meterA5000.bands()).thenReturn(Collections.singletonList(DefaultBand.builder().ofType(Band.Type.DROP).withRate(5000L).burstSize(2500L).build()));

        Meter meterA750 = mock(Meter.class);
        when(meterA750.appId()).thenReturn(sentinelAppId);
        when(meterA750.deviceId()).thenReturn(dev1);
        when(meterA750.meterCellId()).thenReturn(MeterId.meterId(12L));
        when(meterA750.state()).thenReturn(MeterState.ADDED);
        when(meterA750.unit()).thenReturn(Meter.Unit.KB_PER_SEC);
        when(meterA750.bands()).thenReturn(Collections.singletonList(DefaultBand.builder().ofType(Band.Type.DROP).withRate(750L).burstSize(375L).build()));

        Meter wrongForeignMeter = mock(Meter.class);
        when(wrongForeignMeter.appId()).thenReturn(foreignAppId);
        when(wrongForeignMeter.deviceId()).thenReturn(dev1);
        when(wrongForeignMeter.meterCellId()).thenReturn(MeterId.meterId(13L));
        when(wrongForeignMeter.state()).thenReturn(MeterState.ADDED);
        when(wrongForeignMeter.unit()).thenReturn(Meter.Unit.KB_PER_SEC);
        when(wrongForeignMeter.bands()).thenReturn(Collections.singletonList(DefaultBand.builder().ofType(Band.Type.DROP).withRate(1000L).burstSize(500L).build()));

        Meter wrongUnitMeter = mock(Meter.class);
        when(wrongUnitMeter.appId()).thenReturn(sentinelAppId);
        when(wrongUnitMeter.deviceId()).thenReturn(dev1);
        when(wrongUnitMeter.meterCellId()).thenReturn(MeterId.meterId(14L));
        when(wrongUnitMeter.state()).thenReturn(MeterState.ADDED);
        when(wrongUnitMeter.unit()).thenReturn(Meter.Unit.PKTS_PER_SEC);
        when(wrongUnitMeter.bands()).thenReturn(Collections.singletonList(DefaultBand.builder().ofType(Band.Type.DROP).withRate(1000L).burstSize(500L).build()));

        Band remarkBand = mock(Band.class);
        when(remarkBand.type()).thenReturn(Band.Type.REMARK);
        when(remarkBand.rate()).thenReturn(1000L);
        Meter wrongBandMeter = mock(Meter.class);
        when(wrongBandMeter.appId()).thenReturn(sentinelAppId);
        when(wrongBandMeter.deviceId()).thenReturn(dev1);
        when(wrongBandMeter.meterCellId()).thenReturn(MeterId.meterId(15L));
        when(wrongBandMeter.state()).thenReturn(MeterState.ADDED);
        when(wrongBandMeter.unit()).thenReturn(Meter.Unit.KB_PER_SEC);
        when(wrongBandMeter.bands()).thenReturn(Collections.singletonList(remarkBand));

        when(realMeterSvc.getMeters(dev1)).thenReturn(Arrays.asList(
                meterA512, meterA5000, meterA750, wrongForeignMeter, wrongUnitMeter, wrongBandMeter));

        assertTrue(realVerifier.verifyMeters(hostA, Collections.singleton("10"), MeterProfile.LOW));
        assertFalse(realVerifier.verifyMeters(hostA, Collections.singleton("10"), MeterProfile.MEDIUM));
        // A1.2 GAP-10: PENDING_ADD must NOT be treated as verified; only ADDED passes!
        assertFalse(realVerifier.verifyMeters(hostA, Collections.singleton("11"), MeterProfile.HIGH));
        when(meterA5000.state()).thenReturn(MeterState.ADDED);
        assertTrue(realVerifier.verifyMeters(hostA, Collections.singleton("11"), MeterProfile.HIGH));
        EnforcementContext customCtx = EnforcementContext.create(hostA,
                new PolicyDecision(macA, "NONE", "POL-CUST", SecurityState.RATE_LIMITED,
                        ActionProfile.RATE_LIMIT_LOW, null, "custom", true, 1L, 750, null),
                "CORR-CUST");
        assertTrue(realVerifier.verifyMeters(hostA, Collections.singleton("12"), null, customCtx));
        assertFalse(realVerifier.verifyMeters(hostA, Collections.singleton("13"), MeterProfile.MEDIUM));
        assertFalse(realVerifier.verifyMeters(hostA, Collections.singleton("14"), MeterProfile.MEDIUM));
        assertFalse(realVerifier.verifyMeters(hostA, Collections.singleton("15"), MeterProfile.MEDIUM));
        realVerifier.deactivate();
    }

    @Test
    void testRT08_FailedVerificationRetainsRestrictivePolicyAndPendingState() throws Exception {
        String mac = "AA:BB:CC:90:00:08";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.208", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        flowVerifyPasses.set(false);

        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.reEnforcePersistedPolicy(rec));
        awaitLatch(transactionDoneLatch);

        HostSecurityRecord stored = store.getHost(HostKey.of(mac, "NONE"));
        assertEquals(SecurityState.BLOCKED, stored.getCurrentState(), "Failed verification must retain BLOCKED");
        assertEquals("POLICY_MANUAL_BLOCK", stored.getAssignedPolicyId());
        assertTrue(stored.hasDurableManualOverride());
        assertTrue(commandBus.isEnforcementVerificationPending(mac));
        assertEquals(0.0, recoveryPolicy.calculateRecovery(stored), 0.0001);
    }

    @Test
    void testRT09_RetryLimitExhaustionRetainsRestrictivePolicyAndEmitsAudit() throws Exception {
        String mac = "AA:BB:CC:90:00:09";
        HostKey key = HostKey.of(mac, "NONE");
        HostSecurityRecord rec = seedHost(mac, "10.10.10.209", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        Host hostObj = buildHost(mac, "NONE", "of:0000000000000001", "2", "10.10.10.209");
        commandBus.setRetryConfig(50L, 200L, 2, 128, 0.0);
        flowVerifyPasses.set(false);

        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.reEnforcePersistedPolicy(rec));
        awaitLatch(transactionDoneLatch);

        for (int i = 0; i < 2; i++) {
            fakeClockMs.addAndGet(500L);
            transactionDoneLatch = new CountDownLatch(1);
            assertEquals(1, commandBus.retryPendingCommands());
            awaitLatch(transactionDoneLatch);
        }

        assertTrue(commandBus.getRetryStateSnapshot(mac).isExhausted());
        assertFalse(commandBus.hasActiveScheduledRetry(mac), "Exhausted retry must NOT report as active scheduled retry");
        assertTrue(commandBus.isRetryExhausted(mac));
        assertTrue(commandBus.isEnforcementVerificationPending(mac));
        assertTrue(commandBus.hasActiveManualOverride(mac));
        HostSecurityRecord afterExhaust = store.getHost(key);
        assertEquals(SecurityState.BLOCKED, afterExhaust.getCurrentState());
        assertEquals("POLICY_MANUAL_BLOCK", afterExhaust.getAssignedPolicyId());

        assertTrue(auditService.getAllAuditRecords().stream()
                .anyMatch(a -> "ENFORCEMENT_RETRY_EXHAUSTED".equals(a.getReason())
                        && a.getStatus() == CommandStatus.REJECTED
                        && a.getDetails().contains(mac)),
                "Retry exhaustion must emit CommandStatus.REJECTED audit record");

        // Periodic sweep and metadata telemetry version bumps must NOT reset exhausted entry or spin retries
        int execBeforeSweep = executionCount.get();
        store.updateTrust(key, 40.0f, 70.0f, 60.0f);
        assertFalse(commandBus.reEnforcePersistedPolicy(store.getHost(key), false));
        hostManager.reconcileWithOnos("PERIODIC");
        policyEngine.reconcileAll();
        assertEquals(execBeforeSweep, executionCount.get(), "Periodic sweeps and metadata bumps must not re-dispatch exhausted host");
        assertTrue(commandBus.isRetryExhausted(mac));

        // Genuine reconnection (HOST_REMOVED -> HOST_ADDED) resets exhausted retry state & dispatches async recovery
        liveOnosHosts.remove(hostObj);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, hostObj));
        assertEquals(SecurityState.OFFLINE, store.getHost(key).getCurrentState());

        liveOnosHosts.add(hostObj);
        transactionDoneLatch = new CountDownLatch(1);
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, hostObj));
        awaitLatch(transactionDoneLatch);
        assertFalse(commandBus.isRetryExhausted(mac), "Genuine HOST_ADDED reconnection must reset exhausted retry state");
        assertTrue(commandBus.hasActiveScheduledRetry(mac), "Failed reconnect attempt enters active retry queue");

        // Switch recovers -> scheduled retry succeeds and clears pending cleanly
        flowVerifyPasses.set(true);
        fakeClockMs.addAndGet(500L);
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(1, commandBus.retryPendingCommands());
        awaitLatch(transactionDoneLatch);
        assertFalse(commandBus.isEnforcementVerificationPending(mac));
        assertFalse(commandBus.isRetryExhausted(mac));
    }

    @Test
    void testRT10_StaleRetryCannotClearPendingStateForNewerTransaction() throws Exception {
        // Initial tx (gen=1) fails verification -> retry entry at gen=1
        String mac = "AA:BB:CC:90:00:10";
        seedHost(mac, "10.10.10.210", SecurityState.RATE_LIMITED, "POLICY_MANUAL_RATE_512", true);
        commandBus.setRetryConfig(50L, 200L, 3, 128, 0.0);

        flowVerifyPasses.set(false);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.reEnforcePersistedPolicy(store.getHost(HostKey.of(mac, "NONE"))));
        awaitLatch(transactionDoneLatch);
        assertEquals(1L, commandBus.getRetryStateSnapshot(mac).getTxGeneration());

        // Phase A: Stale gen=1 late COMMIT cannot clear newer pending gen=2 transaction
        CountDownLatch gen1Entered = new CountDownLatch(1);
        CountDownLatch releaseGen1 = new CountDownLatch(1);
        flowVerifyPasses.set(true);
        enteredBlockedVerifyLatch = gen1Entered;
        blockInVerificationLatch = releaseGen1;
        fakeClockMs.addAndGet(100L);
        assertEquals(1, commandBus.retryPendingCommands());

        assertTrue(gen1Entered.await(5, TimeUnit.SECONDS), "gen=1 retry must enter verifyFlows before gen=2 runs");
        String staleGen1ExecId = commandBus.getRetryStateSnapshot(mac).getExecutionId();
        assertTrue(commandBus.hasPendingMutation(staleGen1ExecId), "gen=1 pendingMutation must be present prior to stale return");
        assertTrue(commandBus.hasExecGeneration(staleGen1ExecId), "gen=1 execIdToGeneration must be present prior to stale return");

        enteredBlockedVerifyLatch = null;
        blockInVerificationLatch = null;
        flowVerifyPasses.set(false);
        ManualEnforcementCommand newerBlock = new ManualEnforcementCommand(
                "CMD-NEWER-BLOCK", "IDEMP-NEWER-BLOCK", "admin", "T-10", "Manual override block",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        CommandDispatchResult res = commandBus.dispatch(newerBlock);
        assertTrue(res.isAccepted());
        awaitLatch(transactionDoneLatch);
        assertTrue(commandBus.isEnforcementVerificationPending(mac));
        assertEquals(2L, commandBus.getRetryStateSnapshot(mac).getTxGeneration());

        int auditsBeforeStaleCommit = auditService.getAllAuditRecords().size();
        int slotsBeforeStaleCommit = commandBus.getReservedRetrySlotCount();
        String activePolicyBeforeStaleCommit = commandBus.getActivePolicy(mac);
        int pendingMutationsBeforeStaleCommit = commandBus.getPendingMutationCount();
        int execGensBeforeStaleCommit = commandBus.getExecGenerationCount();

        transactionDoneLatch = new CountDownLatch(1);
        releaseGen1.countDown();
        awaitLatch(transactionDoneLatch);

        // Stale gen=1 callback MUST NOT remove or modify any map/counter before rejecting
        assertTrue(commandBus.hasPendingMutation(staleGen1ExecId),
                "Stale gen=1 commit MUST NOT mutate pendingMutations before staleness check");
        assertTrue(commandBus.hasExecGeneration(staleGen1ExecId),
                "Stale gen=1 commit MUST NOT mutate execIdToGeneration before staleness check");
        assertEquals(pendingMutationsBeforeStaleCommit, commandBus.getPendingMutationCount());
        assertEquals(execGensBeforeStaleCommit, commandBus.getExecGenerationCount());
        assertEquals(auditsBeforeStaleCommit, auditService.getAllAuditRecords().size());
        assertEquals(slotsBeforeStaleCommit, commandBus.getReservedRetrySlotCount());
        assertEquals(activePolicyBeforeStaleCommit, commandBus.getActivePolicy(mac));
        assertNull(commandBus.getInFlightPolicy(mac));
        assertTrue(commandBus.isEnforcementVerificationPending(mac),
                "Stale gen=1 late commit MUST NOT clear newer gen=2 pending verification");
        assertTrue(commandBus.hasActiveManualOverride(mac));
        assertEquals(2L, commandBus.getRetryStateSnapshot(mac).getTxGeneration());

        // Phase B: Stale gen=2 late ROLLBACK cannot corrupt newer gen=3 committed state/generation/retryEntry
        CountDownLatch gen2Entered = new CountDownLatch(1);
        CountDownLatch releaseGen2 = new CountDownLatch(1);
        flowVerifyPasses.set(false);
        enteredBlockedVerifyLatch = gen2Entered;
        blockInVerificationLatch = releaseGen2;
        fakeClockMs.addAndGet(500L);
        assertEquals(1, commandBus.retryPendingCommands());
        assertTrue(gen2Entered.await(5, TimeUnit.SECONDS), "gen=2 retry must enter verifyFlows");
        String staleGen2ExecId = commandBus.getRetryStateSnapshot(mac).getExecutionId();
        assertTrue(commandBus.hasPendingMutation(staleGen2ExecId));
        assertTrue(commandBus.hasExecGeneration(staleGen2ExecId));

        enteredBlockedVerifyLatch = null;
        blockInVerificationLatch = null;
        flowVerifyPasses.set(true);
        ManualEnforcementCommand gen3Isolate = new ManualEnforcementCommand(
                "CMD-GEN3-ISOLATE", "IDEMP-GEN3-ISOLATE", "admin", "T-10B", "Manual override quarantine",
                null, null, mac, "POLICY_MANUAL_ISOLATE", ActionProfile.QUARANTINE, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(gen3Isolate).isAccepted());
        awaitLatch(transactionDoneLatch);
        assertFalse(commandBus.isEnforcementVerificationPending(mac));

        int auditsBeforeStaleRollback = auditService.getAllAuditRecords().size();
        int pendingMutationsBeforeStaleRollback = commandBus.getPendingMutationCount();
        int execGensBeforeStaleRollback = commandBus.getExecGenerationCount();

        // Release stale gen=2 with verification failure -> late rollback occurs, must not touch gen=3 or remove maps!
        flowVerifyPasses.set(false);
        transactionDoneLatch = new CountDownLatch(1);
        releaseGen2.countDown();
        awaitLatch(transactionDoneLatch);

        assertTrue(commandBus.hasPendingMutation(staleGen2ExecId),
                "Stale gen=2 late rollback MUST NOT mutate pendingMutations before staleness check");
        assertTrue(commandBus.hasExecGeneration(staleGen2ExecId),
                "Stale gen=2 late rollback MUST NOT mutate execIdToGeneration before staleness check");
        assertEquals(pendingMutationsBeforeStaleRollback, commandBus.getPendingMutationCount());
        assertEquals(execGensBeforeStaleRollback, commandBus.getExecGenerationCount());
        assertEquals(auditsBeforeStaleRollback, auditService.getAllAuditRecords().size());
        assertEquals(0, commandBus.getReservedRetrySlotCount());
        assertNull(commandBus.getInFlightPolicy(mac));
        assertEquals("POLICY_MANUAL_ISOLATE", commandBus.getActivePolicy(mac));
        assertFalse(commandBus.isEnforcementVerificationPending(mac),
                "Stale gen=2 late rollback MUST NOT re-mark pending after gen=3 committed");
        assertNull(commandBus.getRetryStateSnapshot(mac),
                "Stale gen=2 late rollback MUST NOT recreate retryEntry over gen=3 commit");
        assertEquals("POLICY_MANUAL_ISOLATE", store.getHost(HostKey.of(mac, "NONE")).getAssignedPolicyId());
    }

    @Test
    void testRT11_DeactivationStopsScheduledRetriesCleanly() throws Exception {
        assertTrue(commandBus.isRetrySchedulerRunning());
        String mac = "AA:BB:CC:90:00:11";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.211", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        deviceReachable.set(false);
        transactionDoneLatch = new CountDownLatch(1);
        commandBus.reEnforcePersistedPolicy(rec);
        awaitLatch(transactionDoneLatch);

        int before = executionCount.get();
        commandBus.deactivate();
        assertFalse(commandBus.isRetrySchedulerRunning());
        fakeClockMs.addAndGet(60_000L);
        assertEquals(0, commandBus.retryPendingCommands(), "Deactivated bus must never execute retries");
        assertEquals(before, executionCount.get());
    }

    @Test
    void testRT12_PermanentValidationAndAuthorizationFailuresAreNotRetried() throws Exception {
        String mac = "AA:BB:CC:90:00:12";
        seedHost(mac, "10.10.10.212", SecurityState.MONITORED, PolicyCatalog.DEFAULT_MONITORED_ID, false);

        // Invalid preset rate (ERR_INVALID_RATE) -> REJECTED permanently, zero retries scheduled
        ManualEnforcementCommand badRate = new ManualEnforcementCommand(
                "CMD-BAD-RATE", "IDEMP-BAD-RATE", "admin", "T-12", "Bad rate",
                null, null, mac, "POLICY_MANUAL_RATE_BAD", ActionProfile.RATE_LIMIT_LOW, MeterProfile.LOW, null, 999, Boolean.TRUE);
        CommandDispatchResult rej = commandBus.dispatch(badRate);
        assertEquals(CommandStatus.REJECTED, rej.getStatus());
        assertEquals(0, commandBus.getActiveRetryQueueSize(), "Permanent validation failure must not enter retry queue");

        // Authorization failure via real dispatchWithContext: OPERATOR cannot invoke HARD_BLOCK -> ERR_AUTH_002 + AuditType.AUTHORIZATION_FAILED + 0 retries
        ManualEnforcementCommand unauthBlock = new ManualEnforcementCommand(
                "CMD-OP-HARD-BLOCK", "IDEMP-OP-HB", "op1", "T-12B", "Unauthorized hard block",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        CommandContext opCtx = CommandContext.of("op1", "T-12B", OperatorRole.OPERATOR, "127.0.0.1",
                CommandValidator.computeChecksum(unauthBlock));
        CommandDispatchResult opRej = commandBus.dispatchWithContext(unauthBlock, opCtx);
        assertEquals(CommandStatus.REJECTED, opRej.getStatus());
        assertTrue(opRej.getMessage().contains("ERR_AUTH_002"));
        assertEquals(0, commandBus.getActiveRetryQueueSize());
        assertTrue(auditService.getAllAuditRecords().stream()
                .anyMatch(a -> "CMD-OP-HARD-BLOCK".equals(a.getCommandId()) && a.getAuditType() == AuditType.AUTHORIZATION_FAILED));

        // Placeholder ticket rejected via dispatchWithContext (ERR_AUTH_001) + 0 retries
        ManualEnforcementCommand badTicketCmd = new ManualEnforcementCommand(
                "CMD-AUTO-TICKET", "IDEMP-AUTO-TKT", "admin1", "AUTO-123", "Invalid placeholder ticket",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        CommandContext badTicketCtx = CommandContext.of("admin1", "AUTO-123", OperatorRole.SECURITY_ADMIN, "127.0.0.1",
                CommandValidator.computeChecksum(badTicketCmd));
        CommandDispatchResult ticketRej = commandBus.dispatchWithContext(badTicketCmd, badTicketCtx);
        assertEquals(CommandStatus.REJECTED, ticketRej.getStatus());
        assertTrue(ticketRej.getMessage().contains("ERR_AUTH_001"));
        assertEquals(0, commandBus.getActiveRetryQueueSize());

        // Rollback with permanent reason VALIDATION_FAILED -> must not retry
        EnforcementContext permCtx = EnforcementContext.create(
                store.getHost(HostKey.of(mac, "NONE")),
                new PolicyDecision(mac, "NONE", "POLICY_MANUAL_BLOCK", SecurityState.BLOCKED, ActionProfile.HARD_BLOCK, null, "test", true, 1L),
                "CORR-PERM");
        enforcementService.rollbackContext(permCtx, "VALIDATION_FAILED_PERMANENT");
        assertEquals(0, commandBus.getActiveRetryQueueSize(), "Permanent rollback reason must not be retried");

        // Tampered cryptographic checksum rejected via dispatchWithContext (PERMANENT_CHECKSUM_OR_REPLAY classified + audited + 0 retries)
        int execBeforeTamper = executionCount.get();
        ManualEnforcementCommand checksumCmd = new ManualEnforcementCommand(
                "CMD-BAD-CSUM", "IDEMP-BAD-CSUM", "admin1", "T-12C", "Bad checksum block",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        CommandContext badChecksumCtx = CommandContext.of("admin1", "T-12C", OperatorRole.SECURITY_ADMIN, "127.0.0.1",
                "0000000000000000000000000000000000000000000000000000000000000000");
        CommandDispatchResult csumRej = commandBus.dispatchWithContext(checksumCmd, badChecksumCtx);
        assertEquals(CommandStatus.REJECTED, csumRej.getStatus());
        assertTrue(csumRej.getMessage().contains("ERR_CMD_003"));
        assertTrue(csumRej.getMessage().contains("checksum mismatch"));
        assertEquals(FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY, commandBus.getLastRejectionCategory("CMD-BAD-CSUM"));
        assertTrue(auditService.getAllAuditRecords().stream()
                .anyMatch(a -> "CMD-BAD-CSUM".equals(a.getCommandId())
                        && a.getStatus() == CommandStatus.REJECTED
                        && a.getAuditType() == AuditType.VALIDATION_FAILED
                        && a.getReason().contains("PERMANENT_CHECKSUM_OR_REPLAY")),
                "Tampered checksum rejection must be audited with PERMANENT_CHECKSUM_OR_REPLAY");
        assertEquals(execBeforeTamper, executionCount.get());
        assertEquals(0, commandBus.getActiveRetryQueueSize());
        assertEquals(0, commandBus.getReservedRetrySlotCount());

        // Real REST EnforcementCommandResource handler coverage: OPERATOR HARD_BLOCK (403 ERR_AUTH_002),
        // missing/invalid ticket (403 ERR_AUTH_001), and tampered REST checksum -> zero executions & zero retries
        EnforcementCommandResource restOp = createTestCommandResource("op-rest", OperatorRole.OPERATOR);
        String opHardBlockJson = "{\"commandId\":\"CMD-REST-OP-HB\",\"operator\":\"op-rest\",\"ticket\":\"T-REST-1\"," +
                "\"operatorRole\":\"OPERATOR\",\"actionProfile\":\"HARD_BLOCK\",\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_BLOCK\"}";
        Response restOpResp = restOp.submitManualCommand(new ByteArrayInputStream(opHardBlockJson.getBytes(StandardCharsets.UTF_8)));
        assertEquals(403, restOpResp.getStatus());
        assertTrue(restOpResp.getEntity().toString().contains("ERR_AUTH_002"));
        assertEquals(execBeforeTamper, executionCount.get());
        assertEquals(0, commandBus.getActiveRetryQueueSize());

        EnforcementCommandResource restAdmin = createTestCommandResource("admin-rest", OperatorRole.SECURITY_ADMIN);
        String missingTicketJson = "{\"commandId\":\"CMD-REST-NO-TKT\",\"operator\":\"admin-rest\",\"ticket\":\"\"," +
                "\"operatorRole\":\"SECURITY_ADMIN\",\"actionProfile\":\"HARD_BLOCK\",\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_BLOCK\"}";
        Response missingTicketResp = restAdmin.submitManualCommand(new ByteArrayInputStream(missingTicketJson.getBytes(StandardCharsets.UTF_8)));
        assertEquals(403, missingTicketResp.getStatus());
        assertTrue(missingTicketResp.getEntity().toString().contains("ERR_AUTH_001"));
        assertEquals(execBeforeTamper, executionCount.get());
        assertEquals(0, commandBus.getActiveRetryQueueSize());

        // REST call with valid auth but tampered checksum routes into dispatchWithContext and records PERMANENT_CHECKSUM_OR_REPLAY
        String restTamperJson = "{\"commandId\":\"CMD-REST-TAMPER\",\"idempotencyKey\":\"IDEMP-REST-TAMPER\"," +
                "\"operator\":\"admin-rest\",\"ticket\":\"T-REST-2\",\"operatorRole\":\"SECURITY_ADMIN\"," +
                "\"actionProfile\":\"HARD_BLOCK\",\"hostMac\":\"" + mac + "\",\"policyId\":\"POLICY_MANUAL_BLOCK\"," +
                "\"commandChecksum\":\"tampered-hex-000\"}";
        Response restTamperResp = restAdmin.submitManualCommand(new ByteArrayInputStream(restTamperJson.getBytes(StandardCharsets.UTF_8)));
        assertEquals(409, restTamperResp.getStatus());
        assertEquals(FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY, commandBus.getLastRejectionCategory("CMD-REST-TAMPER"));
        assertEquals(execBeforeTamper, executionCount.get());
        assertEquals(0, commandBus.getActiveRetryQueueSize());

        // Idempotent replay rejection records PERMANENT_CHECKSUM_OR_REPLAY without allocating retry or re-executing
        flowVerifyPasses.set(true);
        ManualEnforcementCommand firstValid = new ManualEnforcementCommand(
                "CMD-REPLAY-1", "IDEMP-REPLAY-KEY", "admin-rest", "T-REST-3", "Valid manual throttle",
                null, null, mac, "POLICY_MANUAL_RATE_512", ActionProfile.RATE_LIMIT_LOW, MeterProfile.LOW, null, 512, Boolean.TRUE);
        CommandContext firstValidCtx = CommandContext.of("admin-rest", "T-REST-3", OperatorRole.SECURITY_ADMIN, "127.0.0.1",
                CommandValidator.computeChecksum(firstValid));
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(CommandStatus.DISPATCHED, commandBus.dispatchWithContext(firstValid, firstValidCtx).getStatus());
        awaitLatch(transactionDoneLatch);
        int execAfterFirst = executionCount.get();

        ManualEnforcementCommand replayCmd = new ManualEnforcementCommand(
                "CMD-REPLAY-2", "IDEMP-REPLAY-KEY", "admin-rest", "T-REST-3", "Replayed manual throttle",
                null, null, mac, "POLICY_MANUAL_RATE_512", ActionProfile.RATE_LIMIT_LOW, MeterProfile.LOW, null, 512, Boolean.TRUE);
        CommandContext replayCtx = CommandContext.of("admin-rest", "T-REST-3", OperatorRole.SECURITY_ADMIN, "127.0.0.1",
                CommandValidator.computeChecksum(replayCmd));
        CommandDispatchResult replayRes = commandBus.dispatchWithContext(replayCmd, replayCtx);
        assertEquals(CommandStatus.DUPLICATE, replayRes.getStatus());
        assertEquals(FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY, commandBus.getLastRejectionCategory("CMD-REPLAY-2"));
        assertTrue(auditService.getAllAuditRecords().stream()
                .anyMatch(a -> "CMD-REPLAY-2".equals(a.getCommandId())
                        && a.getStatus() == CommandStatus.DUPLICATE
                        && a.getReason().contains("PERMANENT_CHECKSUM_OR_REPLAY")),
                "Replay rejection must be classified and audited as PERMANENT_CHECKSUM_OR_REPLAY");
        assertEquals(execAfterFirst, executionCount.get());
        assertEquals(0, commandBus.getActiveRetryQueueSize());

        // Typed FailureCategory ensures transient reason containing "ERR_" substring IS still retried via real bus execution!
        seedHost(mac, "10.10.10.212", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        flowVerifyPasses.set(false);
        flowInstallThrows.set(true);
        flowInstallErrorReason = "SWITCH_ERR_TEMPORARY_BUSY";
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.reEnforcePersistedPolicy(store.getHost(HostKey.of(mac, "NONE"))));
        awaitLatch(transactionDoneLatch);
        assertEquals(1, commandBus.getActiveRetryQueueSize(), "Transient reason containing 'ERR_' substring must still retry");
    }

    @Test
    void testRC01_ReconnectedUnchangedLocationWithPendingVerificationTriggersReEnforce() throws Exception {
        String mac = "AA:BB:CC:90:01:01";
        seedHost(mac, "10.10.10.221", SecurityState.RATE_LIMITED, PolicyCatalog.RATE_LIMIT_512KBPS_ID, false);

        commandBus.setRetryConfig(50L, 100L, 2, 128, 0.0);
        // Cause real failed verification so switch enforcement is genuinely absent and retry entry is in backoff
        flowVerifyPasses.set(false);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.reEnforcePersistedPolicy(store.getHost(HostKey.of(mac, "NONE"))));
        awaitLatch(transactionDoneLatch);
        assertTrue(commandBus.isEnforcementVerificationPending(mac));

        // Exhaust retries so hasActiveScheduledRetry becomes false, simulating post-exhaustion sweep recovery
        for (int i = 0; i < 2; i++) {
            fakeClockMs.addAndGet(500L);
            transactionDoneLatch = new CountDownLatch(1);
            assertEquals(1, commandBus.retryPendingCommands());
            awaitLatch(transactionDoneLatch);
        }
        assertFalse(commandBus.hasActiveScheduledRetry(mac));

        // Switch recovers -> unchanged location periodic reconcile calls reEnforcePersistedPolicy(host, false)
        // which clears pending via preVerified, and clear+pending test on PolicyEngineImpl.reconcileAll()
        flowVerifyPasses.set(true);
        hostManager.reconcileWithOnos("PERIODIC");
        assertFalse(commandBus.isEnforcementVerificationPending(mac),
                "Unchanged-location live host with pending verification must clear pending after recovery");

        // Dispatch a real async re-enforcement where initial verify was pending and awaits transactionDoneLatch
        commandBus.markEnforcementVerificationPending(mac, true);
        policyEngine.reconcileAll();
        assertFalse(commandBus.isEnforcementVerificationPending(mac),
                "PolicyEngineImpl.reconcileAll() must re-verify live host with pending verification");
    }

    @Test
    void testRC02_AbsentHostIsNeverReEnforced() throws Exception {
        String mac = "AA:BB:CC:90:01:02";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.222", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        deviceReachable.set(false);
        transactionDoneLatch = new CountDownLatch(1);
        commandBus.reEnforcePersistedPolicy(rec);
        awaitLatch(transactionDoneLatch);

        // Host goes OFFLINE and leaves ONOS inventory
        Host h = liveOnosHosts.get(0);
        liveOnosHosts.clear();
        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, h));
        assertEquals(SecurityState.OFFLINE, store.getHost(HostKey.of(mac, "NONE")).getCurrentState());

        int execBefore = executionCount.get();
        fakeClockMs.addAndGet(10_000L);
        assertEquals(0, commandBus.retryPendingCommands(), "OFFLINE/absent host must not retry");
        hostManager.reconcileWithOnos("PERIODIC");
        policyEngine.reconcileAll();
        assertEquals(execBefore, executionCount.get(), "Absent host must never trigger switch enforcement");
    }

    @Test
    void testRC03_RepeatedReconciliationDoesNotCreateDuplicateCommands() throws Exception {
        String mac = "AA:BB:CC:90:01:03";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.223", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        commandBus.setRetryConfig(60_000L, 120_000L, 3, 128, 0.0);
        deviceReachable.set(false);
        transactionDoneLatch = new CountDownLatch(1);
        commandBus.reEnforcePersistedPolicy(rec);
        awaitLatch(transactionDoneLatch);

        int before = executionCount.get();
        for (int i = 0; i < 5; i++) {
            hostManager.reconcileWithOnos("PERIODIC");
            policyEngine.reconcileAll();
        }
        assertEquals(before, executionCount.get(), "Repeated reconciliation during scheduled backoff must not duplicate commands");
    }

    @Test
    void testRC04_NewerManualPolicyIsPreservedDuringRetry() throws Exception {
        String mac = "AA:BB:CC:90:01:04";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.224", SecurityState.RATE_LIMITED, PolicyCatalog.RATE_LIMIT_512KBPS_ID, false);
        commandBus.setRetryConfig(100L, 400L, 4, 128, 0.0);
        flowVerifyPasses.set(false);

        transactionDoneLatch = new CountDownLatch(1);
        commandBus.reEnforcePersistedPolicy(rec);
        awaitLatch(transactionDoneLatch);

        // Before retry runs, operator updates persisted policy to POLICY_MANUAL_BLOCK
        store.applyPolicy(new PolicyDecision(mac, "NONE", "POLICY_MANUAL_BLOCK", SecurityState.BLOCKED,
                ActionProfile.HARD_BLOCK, null, "Escalate manual block", true, System.currentTimeMillis(), null, null));

        flowVerifyPasses.set(true);
        fakeClockMs.addAndGet(500L);
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(1, commandBus.retryPendingCommands());
        awaitLatch(transactionDoneLatch);

        HostSecurityRecord after = store.getHost(HostKey.of(mac, "NONE"));
        assertEquals(SecurityState.BLOCKED, after.getCurrentState(), "Retry must honor newer POLICY_MANUAL_BLOCK, not revert to RATE_LIMITED");
        assertEquals("POLICY_MANUAL_BLOCK", after.getAssignedPolicyId());
        assertTrue(after.hasDurableManualOverride());
    }

    @Test
    void testRC05_StartupHydrationMustCompleteBeforeRetryOrReEnforce() throws Exception {
        String mac = "AA:BB:CC:90:01:05";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.225", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);

        // Simulate store throwing during hydration so CommandBus stays unhydrated
        SecurityStoreImpl failingStore = mock(SecurityStoreImpl.class);
        when(failingStore.getAllHosts()).thenThrow(new IllegalStateException("Atomix initializing"));
        commandBus.setSecurityStore(failingStore);
        commandBus.setHydratedForTest(false);
        commandBus.markEnforcementVerificationPending(mac, true);

        int before = executionCount.get();
        assertFalse(commandBus.isHydrated());
        assertFalse(commandBus.reEnforcePersistedPolicy(rec), "Unhydrated CommandBus must fail closed on re-enforce");
        assertEquals(0, commandBus.retryPendingCommands(), "Unhydrated CommandBus must skip retry execution");
        assertEquals(0, policyEngine.reconcileAll(), "PolicyEngine.reconcileAll must skip while CommandBus unhydrated");
        hostManager.reconcileWithOnos("PERIODIC");
        assertEquals(before, executionCount.get(), "Zero enforcement executions permitted before startup hydration");

        // Restore working store -> hydration completes cleanly
        commandBus.setSecurityStore(store);
        commandBus.reconcileOverridesFromStore();
        assertTrue(commandBus.isHydrated());
        assertTrue(commandBus.hasActiveManualOverride(mac));
    }

    @Test
    void testLK01And02_HostRemovedPublicationOccursOutsideStripeAndMaintenanceLocks() throws Exception {
        String mac = "AA:BB:CC:90:02:01";
        HostKey key = HostKey.of(mac, "NONE");
        long staleTs = System.currentTimeMillis() - (6 * 60 * 1000L);
        HostSecurityRecord rec = new HostSecurityRecord(HostLocationContext.of(key, "10.10.10.231", "of:1", "1"))
                .withStateTransition(SecurityState.OFFLINE, null);
        for (String fn : new String[]{"updatedAt", "lastSeen"}) {
            Field f = HostSecurityRecord.class.getDeclaredField(fn);
            f.setAccessible(true);
            f.setLong(rec, staleTs);
        }
        store.putHost(key, rec);

        // Keep one unrelated live host so ONOS HostService inventory is non-empty
        liveOnosHosts.add(buildHost("AA:BB:CC:90:02:99", "NONE", "of:1", "9", "10.10.10.239"));
        hostManager.setOfflineRecordDeletionEnabled(true);

        List<Boolean> stripeHeldDuringPublish = new ArrayList<>();
        List<Boolean> maintHeldDuringPublish = new ArrayList<>();
        List<SecurityEvent.Type> observedTypes = new ArrayList<>();
        securityService.interceptor = ev -> {
            observedTypes.add(ev.type());
            stripeHeldDuringPublish.add(hostManager.isAnyStripeLockHeldByCurrentThread());
            maintHeldDuringPublish.add(hostManager.isMaintenanceLockHeldByCurrentThread());
        };

        hostManager.cleanupStaleHosts();
        hostManager.cleanupStaleHosts();

        assertNull(store.getHost(key), "Expired non-evidence record must be removed after 2 absence observations");
        assertEquals(Collections.singletonList(SecurityEvent.Type.HOST_REMOVED), observedTypes);
        assertEquals(Collections.singletonList(Boolean.FALSE), stripeHeldDuringPublish,
                "LK-01: No stripe lock may be held when publishing HOST_REMOVED");
        assertEquals(Collections.singletonList(Boolean.FALSE), maintHeldDuringPublish,
                "LK-02: maintenanceLock must NOT be held when publishing HOST_REMOVED");

        // Also confirm reconcileWithOnos publishes outside maintenanceLock
        observedTypes.clear();
        stripeHeldDuringPublish.clear();
        maintHeldDuringPublish.clear();
        hostManager.reconcileWithOnos("PERIODIC");
        assertTrue(observedTypes.contains(SecurityEvent.Type.HOST_DISCOVERED));
        assertTrue(maintHeldDuringPublish.stream().noneMatch(Boolean::booleanValue),
                "reconcileWithOnos must release maintenanceLock before publishing events");
    }

    @Test
    void testLK03_ConcurrentHostEventsAndMaintenanceSweepsNoDeadlocks() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch start = new CountDownLatch(1);
        List<Host> hosts = new ArrayList<>();
        for (int i = 0; i < 60; i++) {
            hosts.add(buildHost(String.format("02:BB:CC:00:%02X:%02X", i / 250, (i % 250) + 1),
                    "NONE", "of:0000000000000001", String.valueOf((i % 24) + 1), "10.10.10." + ((i % 200) + 20)));
        }

        // Listener explicitly asserts ZERO locks held by current thread during SecurityEvent delivery!
        AtomicBoolean listenerSawHeldLock = new AtomicBoolean(false);
        securityService.interceptor = ev -> {
            if (hostManager.isMaintenanceLockHeldByCurrentThread() || hostManager.isAnyStripeLockHeldByCurrentThread()) {
                listenerSawHeldLock.set(true);
            }
        };

        List<Future<?>> futures = new ArrayList<>();
        for (int w = 0; w < 4; w++) {
            final int worker = w;
            futures.add(pool.submit(() -> {
                start.await();
                for (int r = 0; r < 3; r++) {
                    for (int i = worker; i < hosts.size(); i += 4) {
                        Host h = hosts.get(i);
                        liveOnosHosts.add(h);
                        hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, h));
                        assertFalse(hostManager.isMaintenanceLockHeldByCurrentThread());
                        assertFalse(hostManager.isAnyStripeLockHeldByCurrentThread());
                        if (i % 2 == 0) {
                            liveOnosHosts.remove(h);
                            hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_REMOVED, h));
                            assertFalse(hostManager.isMaintenanceLockHeldByCurrentThread());
                            assertFalse(hostManager.isAnyStripeLockHeldByCurrentThread());
                        }
                    }
                }
                return null;
            }));
        }
        futures.add(pool.submit(() -> {
            start.await();
            for (int r = 0; r < 6; r++) {
                hostManager.reconcileWithOnos("PERIODIC");
                hostManager.cleanupStaleHosts();
                assertFalse(hostManager.isMaintenanceLockHeldByCurrentThread());
                assertFalse(hostManager.isAnyStripeLockHeldByCurrentThread());
            }
            return null;
        }));

        start.countDown();
        for (Future<?> f : futures) {
            f.get(15, TimeUnit.SECONDS);
        }
        pool.shutdownNow();
        assertFalse(listenerSawHeldLock.get(), "No listener thread may ever observe maintenance or stripe lock held");
        assertFalse(hostManager.isMaintenanceLockHeldByCurrentThread());
        assertFalse(hostManager.isAnyStripeLockHeldByCurrentThread());

        // Final converge sweep aligns SecurityStore with liveOnosHosts
        hostManager.reconcileWithOnos("PERIODIC");
        for (int i = 0; i < hosts.size(); i++) {
            HostKey hk = HostKey.of(hosts.get(i).mac().toString(), "NONE");
            HostSecurityRecord rec = store.getHost(hk);
            assertNotNull(rec);
            if (i % 2 == 0) {
                assertEquals(SecurityState.OFFLINE, rec.getCurrentState());
            } else {
                assertNotEquals(SecurityState.OFFLINE, rec.getCurrentState());
            }
        }
    }

    @Test
    void testLK04_DuplicateHostRemovedEventsPrevented() throws Exception {
        String mac = "AA:BB:CC:90:02:04";
        HostKey key = HostKey.of(mac, "NONE");
        long staleTs = System.currentTimeMillis() - (6 * 60 * 1000L);
        HostSecurityRecord rec = new HostSecurityRecord(HostLocationContext.of(key, "10.10.10.234", "of:1", "1"))
                .withStateTransition(SecurityState.OFFLINE, null);
        for (String fn : new String[]{"updatedAt", "lastSeen"}) {
            Field f = HostSecurityRecord.class.getDeclaredField(fn);
            f.setAccessible(true);
            f.setLong(rec, staleTs);
        }
        store.putHost(key, rec);
        liveOnosHosts.add(buildHost("AA:BB:CC:90:02:98", "NONE", "of:1", "8", "10.10.10.238"));
        hostManager.setOfflineRecordDeletionEnabled(true);

        hostManager.cleanupStaleHosts();
        hostManager.cleanupStaleHosts();
        hostManager.cleanupStaleHosts();

        long removedEvents = securityService.published.stream()
                .filter(e -> e.type() == SecurityEvent.Type.HOST_REMOVED && e.subject() != null && mac.equalsIgnoreCase(e.subject().getMac()))
                .count();
        assertEquals(1L, removedEvents, "Exactly one HOST_REMOVED event may be published per deleted host");
    }

    @Test
    void testLK05_EventPublicationFailureDoesNotLeaveLocksHeld() throws Exception {
        String mac = "AA:BB:CC:90:02:05";
        HostKey key = HostKey.of(mac, "NONE");
        long staleTs = System.currentTimeMillis() - (6 * 60 * 1000L);
        HostSecurityRecord rec = new HostSecurityRecord(HostLocationContext.of(key, "10.10.10.235", "of:1", "1"))
                .withStateTransition(SecurityState.OFFLINE, null);
        for (String fn : new String[]{"updatedAt", "lastSeen"}) {
            Field f = HostSecurityRecord.class.getDeclaredField(fn);
            f.setAccessible(true);
            f.setLong(rec, staleTs);
        }
        store.putHost(key, rec);
        liveOnosHosts.add(buildHost("AA:BB:CC:90:02:97", "NONE", "of:1", "7", "10.10.10.237"));
        hostManager.setOfflineRecordDeletionEnabled(true);

        AtomicInteger publishAttempts = new AtomicInteger(0);
        securityService.interceptor = ev -> {
            publishAttempts.incrementAndGet();
            throw new RuntimeException("SIMULATED_LISTENER_FAILURE");
        };

        assertDoesNotThrow(() -> {
            hostManager.cleanupStaleHosts();
            hostManager.cleanupStaleHosts();
        });
        assertTrue(publishAttempts.get() >= 1);
        assertNull(store.getHost(key), "Store deletion must still succeed even when listener throws RuntimeException");
        assertTrue(hostManager.getEventPublishFailureCount() >= 1L);
        assertTrue(hostManager.getPendingEventResyncSize() >= 1);
        assertFalse(hostManager.isMaintenanceLockHeldByCurrentThread(), "maintenanceLock must not remain held on publish exception");
        assertFalse(hostManager.isAnyStripeLockHeldByCurrentThread(), "stripe lock must not remain held on publish exception");

        // Recover listener -> subsequent reconcileWithOnos flushes pending resync buffer without duplicate drops
        securityService.interceptor = null;
        int publishedBeforeRecovery = securityService.published.size();
        ExecutorService single = Executors.newSingleThreadExecutor();
        Future<String> fut = single.submit(() -> hostManager.reconcileWithOnos("PERIODIC"));
        assertNotNull(fut.get(5, TimeUnit.SECONDS));
        single.shutdownNow();
        assertEquals(0, hostManager.getPendingEventResyncSize(), "Recovered reconcileWithOnos must flush pending resync events");
        assertTrue(securityService.published.size() > publishedBeforeRecovery);
        assertTrue(securityService.published.stream()
                .anyMatch(e -> e.type() == SecurityEvent.Type.HOST_REMOVED && e.subject() != null && mac.equalsIgnoreCase(e.subject().getMac())));

        // Verify JVM Error is NOT swallowed by publishCollectedEvents
        Host hErr = buildHost("AA:BB:CC:90:02:95", "NONE", "of:1", "5", "10.10.10.239");
        liveOnosHosts.add(hErr);
        securityService.interceptor = ev -> {
            throw new AssertionError("FATAL_JVM_ERROR_PROPAGATION");
        };
        assertThrows(AssertionError.class, () ->
                hostManager.getHostListener().event(new HostEvent(HostEvent.Type.HOST_ADDED, hErr)));
    }

    @Test
    void testLK06_OfflineDurableRecordsRemainPreservedByDefault() throws Exception {
        String mac = "AA:BB:CC:90:02:06";
        HostKey key = HostKey.of(mac, "NONE");
        long staleTs = System.currentTimeMillis() - (10 * 60 * 1000L);
        HostSecurityRecord rec = new HostSecurityRecord(HostLocationContext.of(key, "10.10.10.236", "of:1", "1"))
                .withStateTransition(SecurityState.OFFLINE, null);
        for (String fn : new String[]{"updatedAt", "lastSeen"}) {
            Field f = HostSecurityRecord.class.getDeclaredField(fn);
            f.setAccessible(true);
            f.setLong(rec, staleTs);
        }
        store.putHost(key, rec);
        liveOnosHosts.add(buildHost("AA:BB:CC:90:02:96", "NONE", "of:1", "6", "10.10.10.236"));

        hostManager.cleanupStaleHosts();
        hostManager.cleanupStaleHosts();
        hostManager.cleanupStaleHosts();

        assertNotNull(store.getHost(key), "Default offlineRecordDeletionEnabled=false must preserve durable OFFLINE records");
    }

    @Test
    void testRT13_ShutdownDeactivationLifecycleFencingAndEpochIsolation() throws Exception {
        String mac = "AA:BB:CC:90:00:13";
        HostSecurityRecord rec = seedHost(mac, "10.10.10.213", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        commandBus.setRetryConfig(50L, 200L, 3, 128, 0.0);

        // Case A: In-flight pre-deactivate tx cannot mutate post-deactivate bus state AND deactivate() never deadlocks
        CountDownLatch inVerify = new CountDownLatch(1);
        CountDownLatch releaseVerify = new CountDownLatch(1);
        flowVerifyPasses.set(false);
        enteredBlockedVerifyLatch = inVerify;
        blockInVerificationLatch = releaseVerify;
        assertTrue(commandBus.reEnforcePersistedPolicy(rec));
        assertTrue(inVerify.await(5, TimeUnit.SECONDS));

        // Deactivate on main thread while tx callback is still blocked inside verifyFlows -> must return quickly without deadlock!
        long startDeact = System.currentTimeMillis();
        commandBus.deactivate();
        long deactElapsed = System.currentTimeMillis() - startDeact;
        assertTrue(deactElapsed < 4_000L, "deactivate() must not deadlock against running tx callbacks holding/needing readLock");

        enteredBlockedVerifyLatch = null;
        blockInVerificationLatch = null;
        releaseVerify.countDown();
        Thread.sleep(100L);
        assertEquals(0, commandBus.getActiveRetryQueueSize(), "Late pre-deactivate callback must not populate post-deactivate retryEntries");
        assertEquals(0, commandBus.getReservedRetrySlotCount());

        // Case B: Post-deactivate dispatch/submit/reEnforce/retry rejected fail-closed
        assertFalse(commandBus.reEnforcePersistedPolicy(rec));
        assertEquals(0, commandBus.retryPendingCommands());
        ManualEnforcementCommand postCmd = new ManualEnforcementCommand(
                "CMD-POST-DEACT", "IDEMP-POST-DEACT", "admin", "T-13", "Post deactivate",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        assertEquals(CommandStatus.REJECTED, commandBus.dispatch(postCmd).getStatus());

        // Case C: Restart installs fresh epoch container; old state untouched; startup reconciliation detects missing switch enforcement
        flowVerifyPasses.set(false);
        commandBus.activate();
        assertEquals(0, commandBus.getActiveRetryQueueSize());
        assertEquals(0, commandBus.getReservedRetrySlotCount());
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.reEnforcePersistedPolicy(rec));
        awaitLatch(transactionDoneLatch);
        assertTrue(commandBus.isEnforcementVerificationPending(mac), "Startup verification must keep pending=true when switch rules are absent");
    }

    @Test
    void testRT14_FailClosedVerificationWhenDependenciesOrSwitchMissing() {
        String mac = "AA:BB:CC:90:00:14";
        HostSecurityRecord unknownSwitch = new HostSecurityRecord(
                HostLocationContext.of(HostKey.of(mac, "NONE"), "10.10.10.214", "Unknown", "0"))
                .withPolicyApplied("POLICY_MANUAL_BLOCK", null, 1, SecurityState.BLOCKED, null);
        HostSecurityRecord validSwitchRateLimit = new HostSecurityRecord(
                HostLocationContext.of(HostKey.of(mac, "NONE"), "10.10.10.214", "of:0000000000000001", "1"))
                .withPolicyApplied("POLICY_UNKNOWN_RATE", null, 1, SecurityState.RATE_LIMITED, null);

        assertFalse(enforcementService.verifyHostEnforcement(null), "Null host must fail closed");
        assertFalse(enforcementService.verifyHostEnforcement(unknownSwitch), "Unknown switchId must fail closed for restrictive host");
        assertFalse(enforcementService.verifyHostEnforcement(validSwitchRateLimit), "Unknown RATE_LIMITED profile must fail closed instead of assuming LOW");

        EnforcementServiceImpl noVerifierSvc = new EnforcementServiceImpl();
        noVerifierSvc.activate();
        try {
            assertFalse(noVerifierSvc.verifyHostEnforcement(
                    seedHost(mac, "10.10.10.214", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true)),
                    "Missing VerificationService dependency must fail closed");
        } finally {
            noVerifierSvc.deactivate();
        }
    }

    @Test
    void testRC06_PolicyEngineReconcileAllConcurrentWithEvaluateAndApplyPreservesPendingRestrictivePolicy() throws Exception {
        String mac = "AA:BB:CC:90:01:06";
        HostKey key = HostKey.of(mac, "NONE");
        seedHost(mac, "10.10.10.226", SecurityState.RATE_LIMITED, PolicyCatalog.RATE_LIMIT_512KBPS_ID, false);
        // Set high trust score that would otherwise allow evaluateAndApply() to promote back to MONITORED/TRUSTED
        store.updateTrust(key, 95.0f, 95.0f, 5.0f);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(50_000L, 100_000L, 3, 128, 0.0);
        commandBus.markEnforcementVerificationPending(mac, true);

        ExecutorService pool = Executors.newFixedThreadPool(4);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<?>> futures = new ArrayList<>();
        for (int i = 0; i < 2; i++) {
            futures.add(pool.submit(() -> {
                start.await();
                for (int r = 0; r < 10; r++) {
                    policyEngine.reconcileAll();
                }
                return null;
            }));
            futures.add(pool.submit(() -> {
                start.await();
                for (int r = 0; r < 10; r++) {
                    HostSecurityRecord latest = store.getHost(key);
                    if (latest != null) {
                        policyEngine.evaluateAndApply(latest);
                    }
                }
                return null;
            }));
        }
        start.countDown();
        for (Future<?> f : futures) {
            f.get(10, TimeUnit.SECONDS);
        }
        pool.shutdownNow();

        assertTrue(commandBus.isEnforcementVerificationPending(mac));
        HostSecurityRecord finalRec = store.getHost(key);
        assertEquals(SecurityState.RATE_LIMITED, finalRec.getCurrentState(),
                "Concurrent reconcileAll + evaluateAndApply must preserve restrictive RATE_LIMITED while verification is pending");
        assertEquals(PolicyCatalog.RATE_LIMIT_512KBPS_ID, finalRec.getAssignedPolicyId());
    }

    private EnforcementCommandResource createTestCommandResource(String operator, OperatorRole role) throws Exception {
        EnforcementCommandResource res = new EnforcementCommandResource() {
            @Override
            @SuppressWarnings("unchecked")
            public <T> T get(Class<T> serviceClass) {
                if (serviceClass == EnforcementCommandBus.class) {
                    return (T) commandBus;
                }
                return null;
            }
        };
        SecurityContext sc = new SecurityContext() {
            @Override public Principal getUserPrincipal() { return () -> operator; }
            @Override public boolean isUserInRole(String r) { return role.name().equals(r); }
            @Override public boolean isSecure() { return true; }
            @Override public String getAuthenticationScheme() { return "SENTINEL_TEST"; }
        };
        Field f = EnforcementCommandResource.class.getDeclaredField("securityContext");
        f.setAccessible(true);
        f.set(res, sc);
        return res;
    }

    @Test
    void testRT15_ValidateEnforcementDispatchResponsePreventsFalseSuccessAndOrphanedInFlight() throws Exception {
        String mac = "AA:BB:CC:90:00:15";
        HostKey key = HostKey.of(mac, "NONE");
        HostSecurityRecord rec = seedHost(mac, "10.10.10.215", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        commandBus.setRetryConfig(100L, 400L, 4, 5, 0.0);
        flowVerifyPasses.set(false);

        // Case A: EnforcementService already deactivated BEFORE dispatch (dispatch, dispatchContext, reEnforce)
        enforcementService.deactivate();

        ManualEnforcementCommand deactCmd = new ManualEnforcementCommand(
                "CMD-SVC-DEACT", "IDEMP-SVC-DEACT", "admin", "T-15A", "Manual block while service down",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        CommandDispatchResult cmdRes = commandBus.dispatch(deactCmd);
        assertEquals(CommandStatus.REJECTED, cmdRes.getStatus(), "dispatch must NOT report DISPATCHED when EnforcementService is DEACTIVATED");
        assertNull(commandBus.getInFlightPolicy(mac), "Deactivated submission must not leave orphaned in-flight policy");
        assertTrue(commandBus.isEnforcementVerificationPending(mac));
        // A1.1.4.1 R-02 Case 1: rejected new manual command (no prior intent) rolls back durable intent and leaves no retry
        assertFalse(commandBus.hasActiveScheduledRetry(mac), "Rejected manual command with no prior intent must NOT retain an active retry");
        assertNull(store.getPendingManualIntent(mac));

        fakeClockMs.addAndGet(500L);
        assertEquals(0, commandBus.retryPendingCommands(), "retryPendingCommands must treat DEACTIVATED response as unsuccessful");
        assertNull(commandBus.getRetryStateSnapshot(mac));
        assertNull(commandBus.getInFlightPolicy(mac));

        assertFalse(commandBus.reEnforcePersistedPolicy(store.getHost(key)),
                "reEnforcePersistedPolicy must return false when EnforcementService is DEACTIVATED");
        assertNull(commandBus.getInFlightPolicy(mac));

        EnforcementContext directCtx = EnforcementContext.create(
                store.getHost(key),
                new PolicyDecision(mac, "NONE", "POLICY_MANUAL_BLOCK", SecurityState.BLOCKED, ActionProfile.HARD_BLOCK, null, "test", true, 1L),
                "CORR-DIRECT-DEACT");
        assertFalse(commandBus.dispatchContext(directCtx));
        assertNull(commandBus.getInFlightPolicy(mac));
        assertTrue(commandBus.isEnforcementVerificationPending(mac));

        // Case B: EnforcementService deactivated BETWEEN verifyHostEnforcement() preflight and executeContext()
        EnforcementServiceImpl raceSvc = new EnforcementServiceImpl() {
            @Override
            public boolean verifyHostEnforcement(HostSecurityRecord host) {
                boolean res = super.verifyHostEnforcement(host);
                super.deactivate(); // Simulate shutdown landing between preflight verification and handoff
                return res;
            }
        };
        raceSvc.securityStoreService = store;
        raceSvc.protectedAssetsRegistry = protectedRegistry;
        raceSvc.setVerificationService(new VerificationService() {
            @Override public boolean verifyFlows(HostSecurityRecord h, Set<String> ids, ActionProfile p) { return false; }
            @Override public boolean verifyMeters(HostSecurityRecord h, Set<String> ids, MeterProfile p) { return false; }
            @Override public boolean verifyNoFlowsExist(String m, String d) { return true; }
            @Override public boolean isDeviceReachable(String d) { return true; }
        });
        raceSvc.activate();
        try {
            String macRace = "AA:BB:CC:90:00:16";
            HostSecurityRecord recRace = seedHost(macRace, "10.10.10.216", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
            commandBus.setEnforcementService(raceSvc);
            assertFalse(commandBus.reEnforcePersistedPolicy(recRace),
                    "Race deactivation between preflight and executeContext must fail cleanly and return false");
            assertNull(commandBus.getInFlightPolicy(macRace));
            assertTrue(commandBus.isEnforcementVerificationPending(macRace));
            assertTrue(commandBus.hasActiveScheduledRetry(macRace));
        } finally {
            raceSvc.deactivate();
        }

        // Case C: Service explicitly returns FAILED/REJECTED EnforcementResponse -> cleaned up, no false success, keeps pending & retries
        EnforcementService rejectedRespSvc = new EnforcementServiceImpl() {
            @Override
            public EnforcementResponse executeContext(EnforcementContext context) {
                EnforcementResponse rej = new EnforcementResponse();
                rej.setTransactionId(context.getExecutionId());
                rej.setVerification("REJECTED");
                rej.setRollback(false);
                rej.setMessage("Mock service submission rejected");
                return rej;
            }
        };
        String macRej = "AA:BB:CC:90:00:17";
        HostSecurityRecord recRej = seedHost(macRej, "10.10.10.217", SecurityState.RATE_LIMITED, PolicyCatalog.RATE_LIMIT_512KBPS_ID, false);
        commandBus.setEnforcementService(rejectedRespSvc);
        assertFalse(commandBus.reEnforcePersistedPolicy(recRej));
        assertNull(commandBus.getInFlightPolicy(macRej));
        assertTrue(commandBus.isEnforcementVerificationPending(macRej));
        assertTrue(commandBus.hasActiveScheduledRetry(macRej));

        // Case D: Service recovers -> retry succeeds and clears pending, retry entry, and in-flight state
        commandBus.setEnforcementService(enforcementService);
        enforcementService.activate();
        flowVerifyPasses.set(true);
        fakeClockMs.addAndGet(1_000L);
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(3, commandBus.retryPendingCommands(), "All three pending hosts must recover via bounded retries once service recovers");
        // Verify first host (mac) clears pending & retries
        long deadline = System.currentTimeMillis() + 5_000L;
        while ((commandBus.isEnforcementVerificationPending(mac)
                || commandBus.isEnforcementVerificationPending("AA:BB:CC:90:00:16")
                || commandBus.isEnforcementVerificationPending(macRej))
                && System.currentTimeMillis() < deadline) {
            Thread.sleep(20);
        }
        assertFalse(commandBus.isEnforcementVerificationPending(mac));
        assertFalse(commandBus.isEnforcementVerificationPending("AA:BB:CC:90:00:16"));
        assertFalse(commandBus.isEnforcementVerificationPending(macRej));
        assertEquals(0, commandBus.getActiveRetryQueueSize());
        assertEquals(0, commandBus.getReservedRetrySlotCount());
        assertNull(commandBus.getInFlightPolicy(mac));
    }

    @Test
    void testRT16_CallbackLifecycleFencingIsolatesReactivatedEpochState() throws Exception {
        String macOld = "AA:BB:CC:90:00:18";
        String macNew = "AA:BB:CC:90:00:19";
        HostSecurityRecord oldRec = seedHost(macOld, "10.10.10.218", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        commandBus.setRetryConfig(50L, 200L, 3, 5, 0.0);

        long epoch1 = commandBus.getActiveEpoch();
        Object epoch1State = commandBus.getCurrentEpochStateForTest();
        EnforcementServiceImpl.TransactionOutcomeDetailListener epoch1BoundListener =
                commandBus.getBoundOutcomeListenerForCurrentState();
        assertNotNull(epoch1State);
        assertNotNull(epoch1BoundListener);

        // 1. Submit actual epoch1 operation and capture the EXACT submitted EnforcementContext & executionId
        capturedSubmittedContext.set(null);
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        flowVerifyPasses.set(false); // Preflight verifyHostEnforcement returns false so executeContext actually submits
        pendingSubmitEnteredLatch = entered;
        pendingSubmitReleaseLatch = release;
        armVerifyBlockOnSubmit.set(true); // Arms verifyFlows block strictly INSIDE executeContext submission
        assertTrue(commandBus.reEnforcePersistedPolicy(oldRec));
        assertTrue(entered.await(5, TimeUnit.SECONDS), "Submitted epoch1 transaction must enter verifyFlows");

        EnforcementContext actualEpoch1Ctx = capturedSubmittedContext.get();
        assertNotNull(actualEpoch1Ctx, "Must capture the actual EnforcementContext submitted during epoch1");
        String actualEpoch1ExecId = actualEpoch1Ctx.getExecutionId();
        assertNotNull(actualEpoch1ExecId);
        assertFalse(actualEpoch1ExecId.isEmpty());
        assertEquals(macOld, actualEpoch1Ctx.getHost().getMac().trim().toUpperCase());
        assertTrue(commandBus.hasPendingMutation(actualEpoch1ExecId),
                "Captured epoch1 executionId must exist in epoch1 pendingMutations before deactivation");
        assertTrue(commandBus.hasExecGeneration(actualEpoch1ExecId),
                "Captured epoch1 executionId must exist in epoch1 execIdToGeneration before deactivation");

        // 2. Deactivate and reactivate commandBus -> creates epoch2 cleanly
        commandBus.deactivate();
        armVerifyBlockOnSubmit.set(false);
        pendingSubmitEnteredLatch = null;
        pendingSubmitReleaseLatch = null;
        enteredBlockedVerifyLatch = null;
        blockInVerificationLatch = null;
        commandBus.activate();
        long epoch2 = commandBus.getActiveEpoch();
        assertTrue(epoch2 > epoch1, "Reactivation must advance BusEpochState epoch");

        // 3. Populate epoch2 state (active retry slot on macNew + pending/override/policy on macOld & macNew)
        flowVerifyPasses.set(false);
        HostSecurityRecord newEpochRec = seedHost(macNew, "10.10.10.219", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", true);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.reEnforcePersistedPolicy(newEpochRec));
        awaitLatch(transactionDoneLatch);

        // Also seed macOld in epoch2 with distinct new-epoch state
        ManualEnforcementCommand macOldEpoch2Cmd = new ManualEnforcementCommand(
                "CMD-EP2-ISO", "IDEMP-EP2-ISO", "admin", "T-16", "Epoch 2 isolate",
                null, null, macOld, "POLICY_MANUAL_ISOLATE", ActionProfile.QUARANTINE, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(macOldEpoch2Cmd).isAccepted());
        awaitLatch(transactionDoneLatch);

        // Ensure commandBus's post-reactivation listener has completed processing both epoch2 transactions
        long syncDeadline = System.currentTimeMillis() + 3_000L;
        while ((commandBus.getReservedRetrySlotCount() < 2 || commandBus.getPendingMutationCount() > 0)
                && System.currentTimeMillis() < syncDeadline) {
            Thread.sleep(10);
        }
        assertEquals(2, commandBus.getReservedRetrySlotCount());

        int epoch2SlotsBefore = commandBus.getReservedRetrySlotCount();
        int epoch2PendingMutationsBefore = commandBus.getPendingMutationCount();
        int epoch2ExecGensBefore = commandBus.getExecGenerationCount();
        int epoch2RejectionCountBefore = commandBus.getRejectionCategoryCount();
        int epoch2AuditsBefore = auditService.getAllAuditRecords().size();
        String macOldEpoch2Policy = commandBus.getActivePolicy(macOld);
        String macNewEpoch2Policy = commandBus.getActivePolicy(macNew);
        boolean macOldEpoch2Pending = commandBus.isEnforcementVerificationPending(macOld);
        boolean macNewEpoch2Pending = commandBus.isEnforcementVerificationPending(macNew);

        // 4. Release pre-deactivate old transaction thread AND replay the EXACT captured epoch1 context & executionId
        release.countDown();
        epoch1BoundListener.onOutcome(actualEpoch1Ctx, true, null, "LATE_EPOCH1_COMMIT");
        epoch1BoundListener.onOutcome(actualEpoch1Ctx, false, FailureCategory.TRANSIENT_EXECUTION, "LATE_EPOCH1_ROLLBACK");
        Thread.sleep(100L);

        // 5. Verify stale epoch1 callback is isolated onto detached epoch1State with CANCELLED classification
        assertEquals(FailureCategory.CANCELLED,
                commandBus.getRejectionCategoryInStateForTest(epoch1State, actualEpoch1ExecId),
                "Detached epoch1 state must record CANCELLED rejection classification for stale epoch1 callback");
        assertNull(commandBus.getLastRejectionCategory(actualEpoch1ExecId),
                "Reactivated epoch2 rejectionCategories must NOT receive stale epoch1 executionId");
        assertFalse(commandBus.hasPendingMutation(actualEpoch1ExecId));
        assertFalse(commandBus.hasExecGeneration(actualEpoch1ExecId));

        // 6. Assert epoch2's state container maps, counters, pending flags, audits, and overrides remain unchanged
        assertEquals(epoch2, commandBus.getActiveEpoch());
        assertEquals(epoch2SlotsBefore, commandBus.getReservedRetrySlotCount());
        assertEquals(epoch2PendingMutationsBefore, commandBus.getPendingMutationCount());
        assertEquals(epoch2ExecGensBefore, commandBus.getExecGenerationCount());
        assertEquals(epoch2RejectionCountBefore, commandBus.getRejectionCategoryCount());
        assertEquals(epoch2AuditsBefore, auditService.getAllAuditRecords().size());
        assertEquals(macOldEpoch2Policy, commandBus.getActivePolicy(macOld));
        assertEquals(macNewEpoch2Policy, commandBus.getActivePolicy(macNew));
        assertEquals(macOldEpoch2Pending, commandBus.isEnforcementVerificationPending(macOld));
        assertEquals(macNewEpoch2Pending, commandBus.isEnforcementVerificationPending(macNew));
        assertTrue(commandBus.hasActiveManualOverride(macNew));
        assertTrue(commandBus.hasActiveManualOverride(macOld));
    }

    @Test
    void testRT17_RejectionCategoriesBoundedDeterministicEvictionAndConcurrency() throws Exception {
        assertEquals(1024, EnforcementCommandBusImpl.MAX_REJECTION_CATEGORIES);

        // 1. Default capacity 1024: insert up to max, evict exact eldest on max+1, update in-place without extra entry/reorder
        for (int i = 0; i < EnforcementCommandBusImpl.MAX_REJECTION_CATEGORIES; i++) {
            commandBus.recordRejectionCategoryForTest("K-" + i, FailureCategory.PERMANENT_VALIDATION);
        }
        assertEquals(1024, commandBus.getRejectionCategoryCount());
        assertEquals(FailureCategory.PERMANENT_VALIDATION, commandBus.getLastRejectionCategory("K-0"));
        assertEquals(FailureCategory.PERMANENT_VALIDATION, commandBus.getLastRejectionCategory("K-1023"));
        assertEquals(Integer.valueOf(1024), commandBus.getRetainedRejectionCategoryCounts().get(FailureCategory.PERMANENT_VALIDATION));

        commandBus.recordRejectionCategoryForTest("K-1024", FailureCategory.PERMANENT_AUTHORIZATION);
        assertEquals(1024, commandBus.getRejectionCategoryCount());
        assertNull(commandBus.getLastRejectionCategory("K-0"), "Eldest key K-0 must be evicted deterministically (FIFO)");
        assertEquals(FailureCategory.PERMANENT_VALIDATION, commandBus.getLastRejectionCategory("K-1"));
        assertEquals(FailureCategory.PERMANENT_AUTHORIZATION, commandBus.getLastRejectionCategory("K-1024"));
        assertEquals(Integer.valueOf(1023), commandBus.getRetainedRejectionCategoryCounts().get(FailureCategory.PERMANENT_VALIDATION));
        assertEquals(Integer.valueOf(1), commandBus.getRetainedRejectionCategoryCounts().get(FailureCategory.PERMANENT_AUTHORIZATION));

        // Update existing key K-1 in-place: count must stay 1024, K-2 must survive, and next insert must still evict K-1
        commandBus.recordRejectionCategoryForTest("K-1", FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY);
        assertEquals(1024, commandBus.getRejectionCategoryCount());
        assertEquals(FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY, commandBus.getLastRejectionCategory("K-1"));
        assertEquals(FailureCategory.PERMANENT_VALIDATION, commandBus.getLastRejectionCategory("K-2"));
        assertEquals(Integer.valueOf(1022), commandBus.getRetainedRejectionCategoryCounts().get(FailureCategory.PERMANENT_VALIDATION));
        assertEquals(Integer.valueOf(1), commandBus.getRetainedRejectionCategoryCounts().get(FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY));
        assertEquals(Integer.valueOf(1), commandBus.getRetainedRejectionCategoryCounts().get(FailureCategory.PERMANENT_AUTHORIZATION));

        commandBus.recordRejectionCategoryForTest("K-1025", FailureCategory.PERMANENT_AUTHORIZATION);
        assertEquals(1024, commandBus.getRejectionCategoryCount());
        assertNull(commandBus.getLastRejectionCategory("K-1"), "FIFO position of updated K-1 must remain eldest and evict next");
        assertEquals(FailureCategory.PERMANENT_VALIDATION, commandBus.getLastRejectionCategory("K-2"));
        assertEquals(FailureCategory.PERMANENT_AUTHORIZATION, commandBus.getLastRejectionCategory("K-1025"));

        // 2. Repeated deterministic eviction runs across fresh bus instances with cap=5
        for (int run = 0; run < 3; run++) {
            EnforcementCommandBusImpl detBus = new EnforcementCommandBusImpl();
            detBus.setMaxRejectionCategoriesForTest(5);
            for (int i = 0; i < 9; i++) {
                FailureCategory cat = (i % 2 == 0) ? FailureCategory.PERMANENT_VALIDATION : FailureCategory.PERMANENT_AUTHORIZATION;
                detBus.recordRejectionCategoryForTest("D-" + i, cat);
            }
            assertEquals(5, detBus.getRejectionCategoryCount());
            for (int i = 0; i < 4; i++) {
                assertNull(detBus.getLastRejectionCategory("D-" + i));
            }
            for (int i = 4; i < 9; i++) {
                FailureCategory expected = (i % 2 == 0) ? FailureCategory.PERMANENT_VALIDATION : FailureCategory.PERMANENT_AUTHORIZATION;
                assertEquals(expected, detBus.getLastRejectionCategory("D-" + i));
            }
            Map<FailureCategory, Integer> counts = detBus.getRetainedRejectionCategoryCounts();
            assertEquals(Integer.valueOf(3), counts.get(FailureCategory.PERMANENT_VALIDATION));
            assertEquals(Integer.valueOf(2), counts.get(FailureCategory.PERMANENT_AUTHORIZATION));
        }

        // 3. Concurrent inserts & updates under cap=32 never exceed capacity and keep counts consistent
        EnforcementCommandBusImpl concBus = new EnforcementCommandBusImpl();
        int concCap = 32;
        concBus.setMaxRejectionCategoriesForTest(concCap);
        ExecutorService pool = Executors.newFixedThreadPool(16);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger maxObserved = new AtomicInteger(0);
        List<Future<?>> futures = new ArrayList<>();
        for (int t = 0; t < 16; t++) {
            final int tid = t;
            futures.add(pool.submit(() -> {
                start.await();
                for (int i = 0; i < 200; i++) {
                    FailureCategory cat = (i % 3 == 0) ? FailureCategory.PERMANENT_CHECKSUM_OR_REPLAY
                            : (i % 3 == 1 ? FailureCategory.PERMANENT_AUTHORIZATION : FailureCategory.PERMANENT_VALIDATION);
                    concBus.recordRejectionCategoryForTest("T" + tid + "-K" + i, cat);
                    if (i % 2 == 0) {
                        concBus.recordRejectionCategoryForTest("SHARED-" + (i % 16), cat);
                    }
                    int observed = concBus.getRejectionCategoryCount();
                    maxObserved.accumulateAndGet(observed, Math::max);
                    assertTrue(observed <= concCap, "rejectionCategories exceeded cap: " + observed);
                }
                return null;
            }));
        }
        start.countDown();
        for (Future<?> f : futures) {
            f.get(10, TimeUnit.SECONDS);
        }
        pool.shutdownNow();
        assertEquals(concCap, concBus.getRejectionCategoryCount());
        assertTrue(maxObserved.get() <= concCap);
        int sumCounts = concBus.getRetainedRejectionCategoryCounts().values().stream().mapToInt(Integer::intValue).sum();
        assertEquals(concBus.getRejectionCategoryCount(), sumCounts);

        // 4. Audit trail remains completely independent when rejectionCategories evicts old entries
        String mac = "AA:BB:CC:90:00:20";
        seedHost(mac, "10.10.10.220", SecurityState.MONITORED, PolicyCatalog.DEFAULT_MONITORED_ID, false);
        EnforcementCommandBusImpl auditTestBus = new EnforcementCommandBusImpl();
        auditTestBus.setAuditService(auditService);
        auditTestBus.setSecurityStore(store);
        auditTestBus.setProtectedAssetsRegistry(protectedRegistry);
        auditTestBus.setEnforcementService(enforcementService);
        auditTestBus.activate();
        try {
            auditTestBus.setMaxRejectionCategoriesForTest(3);
            int auditsBefore = auditService.getAllAuditRecords().size();
            for (int i = 0; i < 10; i++) {
                ManualEnforcementCommand bad = new ManualEnforcementCommand(
                        "CMD-EVICT-" + i, "IDEMP-EVICT-" + i, "admin1", "T-EV-" + i, "Evict test",
                        null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
                CommandContext badCtx = CommandContext.of("admin1", "T-EV-" + i, OperatorRole.SECURITY_ADMIN, "127.0.0.1",
                        "0000000000000000000000000000000000000000000000000000000000000000");
                assertEquals(CommandStatus.REJECTED, auditTestBus.dispatchWithContext(bad, badCtx).getStatus());
            }
            assertEquals(3, auditTestBus.getRejectionCategoryCount());
            assertEquals(auditsBefore + 10, auditService.getAllAuditRecords().size(),
                    "Evicting rejectionCategories entries MUST NOT discard security audit records");
        } finally {
            auditTestBus.deactivate();
        }
    }

    // ==================== A1.1.4 OB-1 & OB-2 REGRESSION TESTS ====================

    private HostSecurityRecord seedRestrictedHostWithAge(String mac, String ip, SecurityState state,
                                                         String policyId, float trust, long ageMs) {
        boolean manual = policyId != null && policyId.startsWith("POLICY_MANUAL_");
        HostSecurityRecord rec = seedHost(mac, ip, state, policyId, manual).withUpdatedScores(trust, 100.0f, 0.0f);
        long oldTs = System.currentTimeMillis() - ageMs;
        try {
            java.lang.reflect.Field fTrust = HostSecurityRecord.class.getDeclaredField("lastTrustUpdate");
            fTrust.setAccessible(true);
            fTrust.setLong(rec, oldTs);
            java.lang.reflect.Field fCreated = HostSecurityRecord.class.getDeclaredField("createdAt");
            fCreated.setAccessible(true);
            fCreated.setLong(rec, oldTs);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError("Failed to backdate HostSecurityRecord timestamps for test", e);
        }
        store.putHost(HostKey.of(mac, "NONE"), rec);
        return rec;
    }

    private TrustManagerImpl createTrustManagerForTest() {
        TrustManagerImpl tm = new TrustManagerImpl();
        tm.storageService = store;
        tm.auditService = auditService;
        tm.protectedAssetsRegistry = protectedRegistry;
        tm.evaluationPolicy = p -> 0.0;
        tm.recoveryPolicy = new TrustRecoveryPolicyImpl();
        tm.commandBus = commandBus;
        return tm;
    }

    private org.sdnsentinel.security.model.PredictionRecord benignPrediction(String mac, String predId, long seq) {
        org.sdnsentinel.security.rest.dto.PredictionRequestDto dto = new org.sdnsentinel.security.rest.dto.PredictionRequestDto();
        dto.setPredictionId(predId);
        dto.setTimestamp(System.currentTimeMillis());
        dto.setFlowId("FLOW-" + predId);
        dto.setHost("10.10.10.250");
        dto.setMac(mac);
        dto.setVlanId("NONE");
        dto.setModelName("test");
        dto.setModelVersion("v1");
        dto.setFeatureSchema("v1");
        dto.setPredictionSchema("v1");
        dto.setCollectorId("col-1");
        dto.setSequenceNumber(seq);
        dto.setPrediction("BENIGN");
        dto.setPredictedClass(0);
        dto.setConfidence(0.95);
        dto.setAnomalyScore(0.02);
        dto.setOutlier(false);
        dto.setFinal(true);
        return new org.sdnsentinel.security.model.PredictionRecord(dto);
    }

    private void waitForPendingTxSettled(long maxWaitMs) throws Exception {
        long deadline = System.currentTimeMillis() + maxWaitMs;
        while (commandBus.getPendingMutationCount() > 0 && System.currentTimeMillis() < deadline) {
            Thread.sleep(15);
        }
    }

    private void awaitPendingIntentCleared(String mac, long maxWaitMs) throws Exception {
        long deadline = System.currentTimeMillis() + maxWaitMs;
        while (System.currentTimeMillis() < deadline) {
            if (store.getPendingManualIntent(mac) == null && store.getPendingManualIntentSlotCount() == 0L) {
                return;
            }
            Thread.sleep(15);
        }
    }

    @Test
    void testOB1_01_ReinstallSuppressesRecoveryUntilVerified() throws Exception {
        String mac = "AA:BB:CC:B1:00:01";
        seedRestrictedHostWithAge(mac, "10.10.10.151", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);

        commandBus.deactivate();
        commandBus.activate();

        assertTrue(commandBus.isEnforcementVerificationPending(mac),
                "OB-1: Non-manual restricted host MUST be marked enforcementVerificationPending after reactivation");

        TrustManagerImpl tm = createTrustManagerForTest();
        HostSecurityRecord after = tm.evaluatePrediction(benignPrediction(mac, "OB1-01-P1", 1L), true);
        assertNotNull(after);
        assertEquals(50.0f, after.getTrustScore(), 0.001f,
                "OB-1 invariant: verification pending MUST suppress trust recovery (recovery == 0.0)");
    }

    @Test
    void testOB1_02_VerifiedEnforcementClearsStartupPending() throws Exception {
        String mac = "AA:BB:CC:B1:00:02";
        HostSecurityRecord rec = seedRestrictedHostWithAge(mac, "10.10.10.152", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(true);
        flowVerifyPasses.set(true);
        meterVerifyPasses.set(true);

        commandBus.deactivate();
        commandBus.activate();
        assertTrue(commandBus.isEnforcementVerificationPending(mac));

        assertTrue(commandBus.reEnforcePersistedPolicy(rec));
        assertFalse(commandBus.isEnforcementVerificationPending(mac),
                "OB-1: Verified enforcement MUST clear startup pending state");

        TrustManagerImpl tm = createTrustManagerForTest();
        HostSecurityRecord after = tm.evaluatePrediction(benignPrediction(mac, "OB1-02-P1", 1L), true);
        assertNotNull(after);
        assertTrue(after.getTrustScore() > 50.0f,
                "After verified enforcement clears pending and cooldown elapsed, benign traffic may recover trust");
    }

    @Test
    void testOB1_03_UnreachableSwitchKeepsPendingAcrossRepeatedRestarts() throws Exception {
        String macUnreach = "AA:BB:CC:B1:00:03";
        String macOk = "AA:BB:CC:B1:00:04";
        seedRestrictedHostWithAge(macUnreach, "10.10.10.153", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        HostSecurityRecord okRec = seedRestrictedHostWithAge(macOk, "10.10.10.154", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);

        // Two consecutive restarts while unreachable -> stays pending & trust frozen every cycle
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        TrustManagerImpl tm = createTrustManagerForTest();
        for (int cycle = 1; cycle <= 2; cycle++) {
            commandBus.deactivate();
            commandBus.activate();
            assertTrue(commandBus.isEnforcementVerificationPending(macUnreach));
            HostSecurityRecord after = tm.evaluatePrediction(benignPrediction(macUnreach, "OB1-03-C" + cycle, cycle), true);
            assertEquals(50.0f, after.getTrustScore(), 0.001f);
        }

        // Healthy host verified in current epoch stays cleared across same-epoch reconcileOverridesFromStore()
        deviceReachable.set(true);
        flowVerifyPasses.set(true);
        meterVerifyPasses.set(true);
        assertTrue(commandBus.reEnforcePersistedPolicy(okRec));
        assertFalse(commandBus.isEnforcementVerificationPending(macOk));
        commandBus.reconcileOverridesFromStore();
        assertFalse(commandBus.isEnforcementVerificationPending(macOk),
                "Same-epoch reconcileOverridesFromStore must NOT re-set pending for an already-verified host");
    }

    @Test
    void testOB2_01_ManualBlockRetryPreservedAcrossAttemptsAndCommits() throws Exception {
        String mac = "AA:BB:CC:B2:00:01";
        seedRestrictedHostWithAge(mac, "10.10.10.161", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        ManualEnforcementCommand block = new ManualEnforcementCommand(
                "OB2-01-CMD", "OB2-01-IDEMP", "admin", "CHG-1", "Block unreachable host",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(block).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        assertEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(mac),
                "Attempt 1 MUST target POLICY_MANUAL_BLOCK");
        assertTrue(commandBus.getRetryEntryManualFlagForTest(mac));

        // Drive attempts 2 and 3 while still unreachable -> MUST NOT downgrade to POLICY_RATE_LIMIT_512KBPS!
        for (int attempt = 2; attempt <= 3; attempt++) {
            fakeClockMs.addAndGet(100L);
            transactionDoneLatch = new CountDownLatch(1);
            assertEquals(1, commandBus.retryPendingCommands());
            awaitLatch(transactionDoneLatch);
            waitForPendingTxSettled(2_000L);
            assertEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(mac),
                    "Attempt " + attempt + " MUST preserve POLICY_MANUAL_BLOCK (never downgrade to RATE_LIMIT)");
            assertTrue(commandBus.getRetryEntryManualFlagForTest(mac));
        }

        // Switch recovers before next attempt -> commits POLICY_MANUAL_BLOCK with manualOverride=true and cleans intent
        deviceReachable.set(true);
        flowVerifyPasses.set(true);
        fakeClockMs.addAndGet(100L);
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(1, commandBus.retryPendingCommands());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        awaitPendingIntentCleared(mac, 2_000L);

        HostSecurityRecord committed = store.getHostByMac(mac);
        assertEquals("POLICY_MANUAL_BLOCK", committed.getAssignedPolicyId());
        assertTrue(committed.hasDurableManualOverride());
        assertNull(store.getPendingManualIntent(mac), "Durable intent must be cleared after verified commit");
        assertFalse(commandBus.isEnforcementVerificationPending(mac));
    }

    @Test
    void testOB2_02_GenuineNewerStorePolicySupersedesWithoutManualLockLeak() throws Exception {
        String mac = "AA:BB:CC:B2:00:02";
        HostSecurityRecord base = seedRestrictedHostWithAge(mac, "10.10.10.162", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        ManualEnforcementCommand block = new ManualEnforcementCommand(
                "OB2-02-CMD", "OB2-02-IDEMP", "admin", "CHG-2", "Manual block",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(block).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        assertNotNull(store.getPendingManualIntent(mac));

        // Simulate genuine newer non-manual policy committed to SecurityStore (policyVersion + 1)
        Policy newerAuto = new PolicyCatalog().getPolicy(PolicyCatalog.RATE_LIMIT_1MBPS_ID);
        HostSecurityRecord advanced = base.withPolicyApplied(
                newerAuto.getPolicyId(), newerAuto, base.getPolicyVersion() + 1, SecurityState.RATE_LIMITED, null);
        store.putHost(HostKey.of(mac, "NONE"), advanced);

        fakeClockMs.addAndGet(100L);
        transactionDoneLatch = new CountDownLatch(1);
        commandBus.retryPendingCommands();
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        awaitPendingIntentCleared(mac, 2_000L);

        assertEquals(PolicyCatalog.RATE_LIMIT_1MBPS_ID, commandBus.getRetryEntryPolicyIdForTest(mac));
        assertFalse(commandBus.getRetryEntryManualFlagForTest(mac),
                "Newer non-manual policy MUST NOT inherit old manual lock");
        assertNull(store.getPendingManualIntent(mac), "Superseded intent must be conditionally removed");
        assertEquals(0L, store.getPendingManualIntentSlotCount());
    }

    @Test
    void testOB2_03_NewerManualCommandFencesOldRetry() throws Exception {
        String mac = "AA:BB:CC:B2:00:03";
        seedRestrictedHostWithAge(mac, "10.10.10.163", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        ManualEnforcementCommand block = new ManualEnforcementCommand(
                "OB2-03-BLK", "OB2-03-BLK-I", "admin", "CHG-3", "Block",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(block).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        EnforcementContext oldCtx = capturedSubmittedContext.get();
        EnforcementServiceImpl.TransactionOutcomeDetailListener listener =
                commandBus.getBoundOutcomeListenerForCurrentState();

        // Newer authorized manual ISOLATE command supersedes BLOCK
        ManualEnforcementCommand isolate = new ManualEnforcementCommand(
                "OB2-03-ISO", "OB2-03-ISO-I", "admin", "CHG-4", "Isolate",
                null, null, mac, "POLICY_MANUAL_ISOLATE", ActionProfile.QUARANTINE, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(isolate).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        assertEquals("POLICY_MANUAL_ISOLATE", commandBus.getRetryEntryPolicyIdForTest(mac));

        // Replay stale BLOCK callback -> must be fenced and must NOT overwrite ISOLATE
        listener.onOutcome(oldCtx, true, null, "STALE_BLOCK_COMMIT");
        assertEquals("POLICY_MANUAL_ISOLATE", commandBus.getRetryEntryPolicyIdForTest(mac));
        assertTrue(store.getPendingManualIntent(mac).contains("OB2-03-ISO"));
    }

    @Test
    void testOB2_04_ManualIntentSurvivesApplicationRestart() throws Exception {
        String mac = "AA:BB:CC:B2:00:04";
        seedRestrictedHostWithAge(mac, "10.10.10.164", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        ManualEnforcementCommand block = new ManualEnforcementCommand(
                "OB2-04-CMD", "OB2-04-I", "admin", "CHG-5", "Durable block",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(block).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        assertNotNull(store.getPendingManualIntent(mac));

        // Restart commandBus (fresh BusEpochState) while switch still unreachable
        commandBus.deactivate();
        commandBus.activate();

        assertEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(mac),
                "Hydration MUST restore durable POLICY_MANUAL_BLOCK retry instead of downgrading to RATE_LIMIT");
        assertTrue(commandBus.hasActiveManualOverride(mac));
        assertTrue(commandBus.isEnforcementVerificationPending(mac));

        // Switch recovers after restart -> retries and commits POLICY_MANUAL_BLOCK
        deviceReachable.set(true);
        flowVerifyPasses.set(true);
        fakeClockMs.addAndGet(100L);
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(1, commandBus.retryPendingCommands());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        awaitPendingIntentCleared(mac, 2_000L);

        assertEquals("POLICY_MANUAL_BLOCK", store.getHostByMac(mac).getAssignedPolicyId());
        assertNull(store.getPendingManualIntent(mac));
        assertEquals(0L, store.getPendingManualIntentSlotCount());
    }

    @Test
    void testOB2_05_StoreCommitSucceedsButIntentCleanupFailsIdempotentOnRestart() throws Exception {
        String mac = "AA:BB:CC:B2:00:05";
        HostSecurityRecord base = seedRestrictedHostWithAge(mac, "10.10.10.165", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        // Simulate stale intent left behind even though POLICY_MANUAL_BLOCK already committed (policyVersion = 2 > base 1)
        String staleJson = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + mac + "\","
                + "\"commandId\":\"OB2-05-CMD\",\"idempotencyKey\":\"OB2-05-I\",\"intentGeneration\":1,"
                + "\"policyId\":\"POLICY_MANUAL_BLOCK\",\"targetState\":\"BLOCKED\",\"actionProfile\":\"HARD_BLOCK\","
                + "\"basePolicyVersion\":1,\"baseStoreVersion\":1,\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\","
                + "\"createdAtMs\":1000,\"status\":\"PENDING\"}";
        assertTrue(store.putOrReplacePendingManualIntent(mac, staleJson, null, null, 1024).isSuccess());
        Policy blk = new PolicyCatalog().getPolicy("POLICY_MANUAL_BLOCK");
        store.putHost(HostKey.of(mac, "NONE"),
                base.withPolicyApplied("POLICY_MANUAL_BLOCK", blk, 2, SecurityState.BLOCKED, null));

        int execBefore = executionCount.get();
        commandBus.deactivate();
        commandBus.activate();

        assertNull(store.getPendingManualIntent(mac), "COMMITTED_CLEANUP_ONLY must remove stale intent");
        assertEquals(0L, store.getPendingManualIntentSlotCount(), "Slot must be released once on cleanup");
        assertNull(commandBus.getRetryEntryPolicyIdForTest(mac), "Already-committed command MUST NOT re-execute");
        assertEquals(execBefore, executionCount.get());
    }

    @Test
    void testOB2_06_DuplicateManualCommandIsIdempotentBeforeAndAfterRestart() throws Exception {
        String mac = "AA:BB:CC:B2:00:06";
        seedRestrictedHostWithAge(mac, "10.10.10.166", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);

        ManualEnforcementCommand cmd = new ManualEnforcementCommand(
                "OB2-06-CMD", "OB2-06-IDEMP", "admin", "CHG-6", "Dup test",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(cmd).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        // Duplicate before restart
        assertEquals(CommandStatus.DUPLICATE, commandBus.dispatch(cmd).getStatus());
        assertEquals(1L, store.getPendingManualIntentSlotCount());

        // Duplicate after restart (idempotencyCache cleared, durable intent catches duplicate!)
        commandBus.deactivate();
        commandBus.activate();
        assertEquals(CommandStatus.DUPLICATE, commandBus.dispatch(cmd).getStatus());
        assertEquals(1L, store.getPendingManualIntentSlotCount());
    }

    @Test
    void testOB2_07_NewerIntentFencesOlderAndConditionalCleanupSafe() throws Exception {
        String mac = "AA:BB:CC:B2:00:07";
        seedRestrictedHostWithAge(mac, "10.10.10.167", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);

        ManualEnforcementCommand cmd1 = new ManualEnforcementCommand(
                "OB2-07-C1", "OB2-07-I1", "admin", "CHG-7", "Block",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(cmd1).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        String gen1Json = store.getPendingManualIntent(mac);
        long gen1 = new com.fasterxml.jackson.databind.ObjectMapper().readTree(gen1Json).get("intentGeneration").asLong();

        ManualEnforcementCommand cmd2 = new ManualEnforcementCommand(
                "OB2-07-C2", "OB2-07-I2", "admin", "CHG-8", "Isolate",
                null, null, mac, "POLICY_MANUAL_ISOLATE", ActionProfile.QUARANTINE, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(cmd2).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        // Conditional cleanup for stale gen1 MUST fail and leave gen2 intact
        assertFalse(store.removePendingManualIntentIfMatches(mac, "OB2-07-C1", gen1));
        assertNotNull(store.getPendingManualIntent(mac));
        assertTrue(store.getPendingManualIntent(mac).contains("OB2-07-C2"));
        assertEquals(1L, store.getPendingManualIntentSlotCount());
    }

    @Test
    void testOB2_08_BoundedCapacityRejectsNewMacsWithoutEvicting() throws Exception {
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setMaxPendingManualIntentsForTest(5);

        for (int i = 0; i < 5; i++) {
            String mac = String.format("AA:BB:CC:B2:08:%02X", i);
            seedRestrictedHostWithAge(mac, "10.10.10." + (180 + i), SecurityState.RATE_LIMITED,
                    PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
            ManualEnforcementCommand cmd = new ManualEnforcementCommand(
                    "OB2-08-C" + i, "OB2-08-I" + i, "admin", "CHG-8-" + i, "Cap fill",
                    null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
            transactionDoneLatch = new CountDownLatch(1);
            assertTrue(commandBus.dispatch(cmd).isAccepted());
            awaitLatch(transactionDoneLatch);
            waitForPendingTxSettled(2_000L);
        }
        assertEquals(5, store.getAllPendingManualIntents().size());
        assertEquals(5L, store.getPendingManualIntentSlotCount());

        // 6th new MAC rejected fail-closed; none evicted
        String extraMac = "AA:BB:CC:B2:08:FF";
        seedRestrictedHostWithAge(extraMac, "10.10.10.199", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        ManualEnforcementCommand overflow = new ManualEnforcementCommand(
                "OB2-08-OVF", "OB2-08-OVF-I", "admin", "CHG-8-X", "Overflow",
                null, null, extraMac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        CommandDispatchResult ovfRes = commandBus.dispatch(overflow);
        assertEquals(CommandStatus.REJECTED, ovfRes.getStatus());
        assertTrue(ovfRes.getMessage().contains("ERR_PENDING_INTENT_CAPACITY"));
        assertEquals(5, store.getAllPendingManualIntents().size());
        assertNull(store.getPendingManualIntent(extraMac));

        // Updating an EXISTING MAC at capacity MUST still succeed without consuming a new slot
        String existingMac = "AA:BB:CC:B2:08:00";
        ManualEnforcementCommand update = new ManualEnforcementCommand(
                "OB2-08-UPD", "OB2-08-UPD-I", "admin", "CHG-8-U", "Update existing",
                null, null, existingMac, "POLICY_MANUAL_ISOLATE", ActionProfile.QUARANTINE, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(update).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        assertEquals(5L, store.getPendingManualIntentSlotCount());
        assertTrue(store.getPendingManualIntent(existingMac).contains("OB2-08-UPD"));
    }

    @Test
    void testOB2_09_AtomixUnavailableDuringIntentPersistenceFailsClosed() throws Exception {
        String mac = "AA:BB:CC:B2:09:01";
        seedRestrictedHostWithAge(mac, "10.10.10.171", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        AtomicCounter failingCounter = mock(AtomicCounter.class);
        when(failingCounter.get()).thenThrow(new RuntimeException("Atomix unavailable"));
        store.setPendingIntentSlotCounter(failingCounter);

        ManualEnforcementCommand cmd = new ManualEnforcementCommand(
                "OB2-09-CMD", "OB2-09-I", "admin", "CHG-9", "Unavailable test",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        CommandDispatchResult res = commandBus.dispatch(cmd);
        assertEquals(CommandStatus.REJECTED, res.getStatus());
        assertTrue(res.getMessage().contains("ERR_PENDING_INTENT_STORE_UNAVAILABLE"));
        assertNull(commandBus.getRetryEntryPolicyIdForTest(mac));
        assertNull(store.getPendingManualIntent(mac));
    }

    @Test
    void testOB2_10_ReleaseAcceptedWhileSwitchUnreachablePersistsDurableRelease() throws Exception {
        String mac = "AA:BB:CC:B2:10:01";
        seedRestrictedHostWithAge(mac, "10.10.10.172", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", 40.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        ManualEnforcementCommand rel = new ManualEnforcementCommand(
                "OB2-10-REL", "OB2-10-REL-I", "admin", "CHG-10", "Release while down",
                null, null, mac, "POLICY_MANUAL_RELEASE", ActionProfile.ALLOW_NORMAL, null, null, null, Boolean.FALSE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(rel).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        assertEquals("RELEASE", commandBus.getPendingIntentRefTypeForTest(mac));
        assertEquals("RELEASE", commandBus.getRetryEntryIntentTypeForTest(mac));
        assertTrue(store.getPendingManualIntent(mac).contains("\"intentType\":\"RELEASE\""));
        assertTrue(commandBus.isEnforcementVerificationPending(mac),
                "Unresolved RELEASE must keep verificationPending=true (recovery == 0.0)");
    }

    @Test
    void testOB2_11_RestartBeforeReleaseSucceedsDoesNotResurrectBlock() throws Exception {
        String mac = "AA:BB:CC:B2:11:01";
        seedRestrictedHostWithAge(mac, "10.10.10.173", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", 40.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        ManualEnforcementCommand rel = new ManualEnforcementCommand(
                "OB2-11-REL", "OB2-11-REL-I", "admin", "CHG-11", "Release pre-restart",
                null, null, mac, "POLICY_MANUAL_RELEASE", ActionProfile.ALLOW_NORMAL, null, null, null, Boolean.FALSE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(rel).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        // Restart while SecurityStore STILL holds POLICY_MANUAL_BLOCK
        commandBus.deactivate();
        commandBus.activate();

        assertEquals("RELEASE", commandBus.getPendingIntentRefTypeForTest(mac),
                "Restart hydration MUST honor durable RELEASE and NOT resurrect BLOCK");
        assertEquals("RELEASE", commandBus.getRetryEntryIntentTypeForTest(mac));
        assertFalse(commandBus.hasActiveManualOverride(mac));
        assertTrue(commandBus.isEnforcementVerificationPending(mac));

        // OB-1 invariant still holds until RELEASE commits
        TrustManagerImpl tm = createTrustManagerForTest();
        HostSecurityRecord after = tm.evaluatePrediction(benignPrediction(mac, "OB2-11-P1", 1L), true);
        assertEquals(40.0f, after.getTrustScore(), 0.001f);
    }

    @Test
    void testOB2_12_SuccessfulReleaseAfterRestartCommitsAndIsIdempotent() throws Exception {
        String mac = "AA:BB:CC:B2:12:01";
        seedRestrictedHostWithAge(mac, "10.10.10.174", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", 40.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        ManualEnforcementCommand rel = new ManualEnforcementCommand(
                "OB2-12-REL", "OB2-12-REL-I", "admin", "CHG-12", "Release then restart",
                null, null, mac, "POLICY_MANUAL_RELEASE", ActionProfile.ALLOW_NORMAL, null, null, null, Boolean.FALSE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(rel).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        commandBus.deactivate();
        commandBus.activate();

        // Switch recovers -> RELEASE commits
        deviceReachable.set(true);
        flowVerifyPasses.set(true);
        fakeClockMs.addAndGet(100L);
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(1, commandBus.retryPendingCommands());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        awaitPendingIntentCleared(mac, 2_000L);

        HostSecurityRecord released = store.getHostByMac(mac);
        assertFalse(released.hasDurableManualOverride(), "RELEASE must clear durable manual override");
        assertNull(store.getPendingManualIntent(mac), "RELEASE intent must be cleaned after commit");
        assertEquals(0L, store.getPendingManualIntentSlotCount());

        // Another restart must remain clean and idempotent
        commandBus.deactivate();
        commandBus.activate();
        assertFalse(store.getHostByMac(mac).hasDurableManualOverride());
        assertNull(commandBus.getPendingIntentRefTypeForTest(mac));
    }

    @Test
    void testOB2_13_StaleBlockCallbackAfterReleaseIsFenced() throws Exception {
        String mac = "AA:BB:CC:B2:13:01";
        seedRestrictedHostWithAge(mac, "10.10.10.175", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        ManualEnforcementCommand blk = new ManualEnforcementCommand(
                "OB2-13-BLK", "OB2-13-BLK-I", "admin", "CHG-13B", "Block",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(blk).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        EnforcementContext staleBlockCtx = capturedSubmittedContext.get();
        EnforcementServiceImpl.TransactionOutcomeDetailListener listener =
                commandBus.getBoundOutcomeListenerForCurrentState();

        ManualEnforcementCommand rel = new ManualEnforcementCommand(
                "OB2-13-REL", "OB2-13-REL-I", "admin", "CHG-13R", "Release",
                null, null, mac, "POLICY_MANUAL_RELEASE", ActionProfile.ALLOW_NORMAL, null, null, null, Boolean.FALSE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(rel).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        // Replay stale BLOCK commit & rollback callbacks -> MUST be fenced
        listener.onOutcome(staleBlockCtx, true, null, "STALE_BLOCK_COMMIT");
        listener.onOutcome(staleBlockCtx, false, FailureCategory.TRANSIENT_DEVICE, "STALE_BLOCK_ROLLBACK");
        assertEquals("RELEASE", commandBus.getPendingIntentRefTypeForTest(mac));
        assertEquals("RELEASE", commandBus.getRetryEntryIntentTypeForTest(mac));
        assertTrue(store.getPendingManualIntent(mac).contains("OB2-13-REL"));
    }

    @Test
    void testOB2_14_NewerManualCommandSupersedesPendingRelease() throws Exception {
        String mac = "AA:BB:CC:B2:14:01";
        seedRestrictedHostWithAge(mac, "10.10.10.176", SecurityState.BLOCKED, "POLICY_MANUAL_BLOCK", 40.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        ManualEnforcementCommand rel = new ManualEnforcementCommand(
                "OB2-14-REL", "OB2-14-REL-I", "admin", "CHG-14R", "Release",
                null, null, mac, "POLICY_MANUAL_RELEASE", ActionProfile.ALLOW_NORMAL, null, null, null, Boolean.FALSE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(rel).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        assertEquals("RELEASE", commandBus.getPendingIntentRefTypeForTest(mac));

        // Newer authorized POLICY_MANUAL_ISOLATE supersedes pending RELEASE
        ManualEnforcementCommand iso = new ManualEnforcementCommand(
                "OB2-14-ISO", "OB2-14-ISO-I", "admin", "CHG-14I", "Isolate",
                null, null, mac, "POLICY_MANUAL_ISOLATE", ActionProfile.QUARANTINE, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(iso).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        assertEquals("ENFORCE", commandBus.getPendingIntentRefTypeForTest(mac));
        assertEquals("POLICY_MANUAL_ISOLATE", commandBus.getRetryEntryPolicyIdForTest(mac));
        assertTrue(store.getPendingManualIntent(mac).contains("OB2-14-ISO"));
        assertEquals(1L, store.getPendingManualIntentSlotCount());
    }

    @Test
    void testOB2_15_UnrelatedHostVersionBumpPreservesPendingIntent() throws Exception {
        String mac = "AA:BB:CC:B2:15:01";
        seedRestrictedHostWithAge(mac, "10.10.10.177", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        ManualEnforcementCommand blk = new ManualEnforcementCommand(
                "OB2-15-BLK", "OB2-15-BLK-I", "admin", "CHG-15", "Block",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(blk).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        // Apply multiple unrelated HostSecurityRecord.version mutations (score + location) — policyVersion unchanged!
        HostSecurityRecord cur = store.getHostByMac(mac);
        HostSecurityRecord bumped = cur.withUpdatedScores(48.0f, 95.0f, 5.0f)
                .withUpdatedLocation("10.10.10.177", "of:0000000000000001", "2");
        assertTrue(bumped.getVersion() > cur.getVersion());
        assertEquals(cur.getPolicyVersion(), bumped.getPolicyVersion());
        store.putHost(HostKey.of(mac, "NONE"), bumped);

        // Retry keeps POLICY_MANUAL_BLOCK
        fakeClockMs.addAndGet(100L);
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(1, commandBus.retryPendingCommands());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        assertEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(mac));

        // Restart hydration ALSO classifies STILL_VALID_PENDING and keeps POLICY_MANUAL_BLOCK
        commandBus.deactivate();
        commandBus.activate();
        assertEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(mac));
        assertNotNull(store.getPendingManualIntent(mac));
    }

    @Test
    void testOB2_16_ConcurrentGlobalCapacityEnforcedAtCapMinusOne() throws Exception {
        int cap = 16;
        // Pre-fill cap - 1 distinct MACs
        for (int i = 0; i < cap - 1; i++) {
            String mac = String.format("AA:BB:CC:B2:16:%02X", i);
            String json = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + mac + "\","
                    + "\"commandId\":\"PRE-" + i + "\",\"intentGeneration\":" + (i + 1) + ","
                    + "\"policyId\":\"POLICY_MANUAL_BLOCK\",\"basePolicyVersion\":1,\"baseStoreVersion\":1,"
                    + "\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\",\"status\":\"PENDING\"}";
            assertTrue(store.putOrReplacePendingManualIntent(mac, json, null, null, cap).isSuccess());
        }
        assertEquals(cap - 1, store.getAllPendingManualIntents().size());
        assertEquals((long) (cap - 1), store.getPendingManualIntentSlotCount());

        // 16 concurrent threads race to insert 16 DISTINCT new MACs for the final single slot
        ExecutorService pool = Executors.newFixedThreadPool(16);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger succeeded = new AtomicInteger(0);
        AtomicInteger capRejected = new AtomicInteger(0);
        List<Future<?>> futures = new ArrayList<>();
        try {
            for (int t = 0; t < 16; t++) {
                final int tid = t;
                futures.add(pool.submit(() -> {
                    start.await();
                    String mac = String.format("AA:BB:CC:B2:17:%02X", tid);
                    String json = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + mac + "\","
                            + "\"commandId\":\"RACE-" + tid + "\",\"intentGeneration\":" + (100 + tid) + ","
                            + "\"policyId\":\"POLICY_MANUAL_BLOCK\",\"basePolicyVersion\":1,\"baseStoreVersion\":1,"
                            + "\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\",\"status\":\"PENDING\"}";
                    SecurityStoreService.PendingIntentWriteResult r =
                            store.putOrReplacePendingManualIntent(mac, json, null, null, cap);
                    if (r.isSuccess()) {
                        succeeded.incrementAndGet();
                    } else if (r.getStatus() == SecurityStoreService.PendingIntentWriteStatus.CAPACITY_EXHAUSTED) {
                        capRejected.incrementAndGet();
                    }
                    assertTrue(store.getAllPendingManualIntents().size() <= cap,
                            "PendingIntentCount must NEVER exceed cap");
                    return null;
                }));
            }
            start.countDown();
            for (Future<?> f : futures) {
                f.get(10, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals(1, succeeded.get(), "Exactly 1 concurrent new MAC may win the final slot");
        assertEquals(15, capRejected.get(), "Remaining 15 concurrent new MACs must fail closed with CAPACITY_EXHAUSTED");
        assertEquals(cap, store.getAllPendingManualIntents().size());
        assertEquals((long) cap, store.getPendingManualIntentSlotCount());
    }

    // ==================== A1.1.4.1 Corrective Hardening Regression Tests (R01-01, R02-01..05, R06-01..04) ====================

    private static AtomicCounter createMockAtomicCounter(AtomicLong backing) {
        AtomicCounter counter = mock(AtomicCounter.class);
        when(counter.get()).thenAnswer(c -> backing.get());
        when(counter.incrementAndGet()).thenAnswer(c -> backing.incrementAndGet());
        when(counter.getAndIncrement()).thenAnswer(c -> backing.getAndIncrement());
        when(counter.addAndGet(anyLong())).thenAnswer(c -> backing.addAndGet(c.getArgument(0)));
        when(counter.getAndAdd(anyLong())).thenAnswer(c -> backing.getAndAdd(c.getArgument(0)));
        when(counter.compareAndSet(anyLong(), anyLong())).thenAnswer(c -> backing.compareAndSet(c.getArgument(0), c.getArgument(1)));
        doAnswer(c -> {
            backing.set(c.getArgument(0));
            return null;
        }).when(counter).set(anyLong());
        return counter;
    }

    @SuppressWarnings("unchecked")
    private static ConsistentMap<String, String> proxyConsistentMap(
            ConsistentMap<String, String> delegate,
            java.util.function.BiFunction<java.lang.reflect.Method, Object[], Object> interceptor) {
        return (ConsistentMap<String, String>) java.lang.reflect.Proxy.newProxyInstance(
                ConsistentMap.class.getClassLoader(),
                new Class<?>[]{ConsistentMap.class},
                (proxy, method, args) -> interceptor.apply(method, args));
    }

    private static Object invokeQuietly(ConsistentMap<String, String> delegate, java.lang.reflect.Method m, Object[] args) {
        try {
            return m.invoke(delegate, args);
        } catch (java.lang.reflect.InvocationTargetException ite) {
            Throwable cause = ite.getCause();
            if (cause instanceof RuntimeException) {
                throw (RuntimeException) cause;
            }
            throw new RuntimeException(cause);
        } catch (Exception ex) {
            throw new RuntimeException(ex);
        }
    }

    private EnforcementServiceImpl createSwitchableRejectingService(
            AtomicBoolean rejectNext,
            AtomicReference<EnforcementContext> capturedCtx,
            AtomicReference<String> lastDispatchedPolicy,
            AtomicReference<CountDownLatch> dispatchLatch) {
        return new EnforcementServiceImpl() {
            @Override
            public org.sdnsentinel.security.model.EnforcementResponse executeContext(EnforcementContext context) {
                capturedCtx.set(context);
                if (context != null && context.getDecision() != null) {
                    lastDispatchedPolicy.set(context.getDecision().getPolicyId());
                }
                CountDownLatch l = dispatchLatch.get();
                if (l != null) {
                    l.countDown();
                }
                if (rejectNext.get()) {
                    org.sdnsentinel.security.model.EnforcementResponse resp = new org.sdnsentinel.security.model.EnforcementResponse();
                    resp.setVerification("DEACTIVATED");
                    resp.setMessage("Injected DEACTIVATED dispatch rejection");
                    return resp;
                }
                return enforcementService.executeContext(context);
            }
        };
    }

    @Test
    void testR01_01_ConcurrentSameMacNewIntentGenerationRace() throws Exception {
        String mac = "AA:BB:CC:A1:01:01";
        KryoConsistentMap<String, String> backing = new KryoConsistentMap<>();
        java.util.concurrent.CyclicBarrier getBarrier = new java.util.concurrent.CyclicBarrier(2);
        CountDownLatch higherGenInserted = new CountDownLatch(1);
        AtomicBoolean firstGetDone = new AtomicBoolean(false);
        ConsistentMap<String, String> raceMap = proxyConsistentMap(backing, (m, args) -> {
            if ("get".equals(m.getName()) && args != null && args.length == 1 && mac.equals(args[0])
                    && !firstGetDone.get()) {
                Object res = invokeQuietly(backing, m, args);
                if (res == null) {
                    try {
                        getBarrier.await(5, TimeUnit.SECONDS);
                        firstGetDone.set(true);
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                }
                return res;
            }
            if ("putIfAbsent".equals(m.getName()) && args != null && args.length == 2 && mac.equals(args[0])) {
                String val = (String) args[1];
                if (val.contains("\"intentGeneration\":1")) {
                    try {
                        assertTrue(higherGenInserted.await(5, TimeUnit.SECONDS));
                    } catch (InterruptedException e) {
                        throw new RuntimeException(e);
                    }
                    return invokeQuietly(backing, m, args);
                } else {
                    Object res = invokeQuietly(backing, m, args);
                    higherGenInserted.countDown();
                    return res;
                }
            }
            return invokeQuietly(backing, m, args);
        });
        AtomicLong slotsBacking = new AtomicLong(0L);
        store.setPendingIntentMap(raceMap);
        store.setPendingIntentSlotCounter(createMockAtomicCounter(slotsBacking));

        String jsonGen1 = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + mac + "\","
                + "\"commandId\":\"R01-LOW\",\"intentGeneration\":1,\"policyId\":\"POLICY_MANUAL_BLOCK\","
                + "\"basePolicyVersion\":1,\"baseStoreVersion\":1,\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\",\"status\":\"PENDING\"}";
        String jsonGen2 = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + mac + "\","
                + "\"commandId\":\"R01-HIGH\",\"intentGeneration\":2,\"policyId\":\"POLICY_MANUAL_ISOLATE\","
                + "\"basePolicyVersion\":1,\"baseStoreVersion\":1,\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\",\"status\":\"PENDING\"}";

        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            Future<SecurityStoreService.PendingIntentWriteResult> fLow =
                    pool.submit(() -> store.putOrReplacePendingManualIntent(mac, jsonGen1, null, null, 16));
            Future<SecurityStoreService.PendingIntentWriteResult> fHigh =
                    pool.submit(() -> store.putOrReplacePendingManualIntent(mac, jsonGen2, null, null, 16));

            SecurityStoreService.PendingIntentWriteResult rHigh = fHigh.get(10, TimeUnit.SECONDS);
            SecurityStoreService.PendingIntentWriteResult rLow = fLow.get(10, TimeUnit.SECONDS);

            assertTrue(rHigh.isSuccess(), "Higher generation writer must win");
            assertEquals(SecurityStoreService.PendingIntentWriteStatus.CONFLICT, rLow.getStatus(),
                    "Lower generation writer must receive CONFLICT, never overwrite gen=2");
            assertEquals(1, backing.size());
            assertEquals(1L, slotsBacking.get());
            assertTrue(store.getPendingManualIntent(mac).contains("R01-HIGH"));
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void testR02_01_EnforceRejectedWithConfirmedRollback() throws Exception {
        // (a) No prior intent
        String macNoPrior = "AA:BB:CC:A1:02:1A";
        seedRestrictedHostWithAge(macNoPrior, "10.10.20.1", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);

        AtomicBoolean rejectNext = new AtomicBoolean(true);
        AtomicReference<EnforcementContext> capCtx = new AtomicReference<>();
        AtomicReference<String> lastPolicy = new AtomicReference<>();
        AtomicReference<CountDownLatch> latchRef = new AtomicReference<>();
        EnforcementServiceImpl wrapper = createSwitchableRejectingService(rejectNext, capCtx, lastPolicy, latchRef);
        commandBus.setEnforcementService(wrapper);

        ManualEnforcementCommand blkNoPrior = new ManualEnforcementCommand(
                "R02-01A-BLK", "R02-01A-I", "admin", "CHG-21A", "Block no prior",
                null, null, macNoPrior, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        CommandDispatchResult resA = commandBus.dispatch(blkNoPrior);
        assertFalse(resA.isAccepted());
        assertEquals(CommandStatus.REJECTED, resA.getStatus());
        assertNull(store.getPendingManualIntent(macNoPrior));
        assertEquals(0L, store.getPendingManualIntentSlotCount());
        assertNull(commandBus.getRetryEntryPolicyIdForTest(macNoPrior));

        commandBus.deactivate();
        commandBus.activate();
        assertNull(store.getPendingManualIntent(macNoPrior));
        assertNotEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(macNoPrior));

        // (b) Prior ISOLATE intent exists
        String macPrior = "AA:BB:CC:A1:02:1B";
        seedRestrictedHostWithAge(macPrior, "10.10.20.2", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        rejectNext.set(false);
        commandBus.setEnforcementService(wrapper);
        ManualEnforcementCommand iso = new ManualEnforcementCommand(
                "R02-01B-ISO", "R02-01B-I1", "admin", "CHG-21B1", "Prior isolate",
                null, null, macPrior, "POLICY_MANUAL_ISOLATE", ActionProfile.QUARANTINE, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(iso).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        assertEquals(1L, store.getPendingManualIntentSlotCount());

        rejectNext.set(true);
        ManualEnforcementCommand blkOverIso = new ManualEnforcementCommand(
                "R02-01B-BLK", "R02-01B-I2", "admin", "CHG-21B2", "Block over isolate",
                null, null, macPrior, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        CommandDispatchResult resB = commandBus.dispatch(blkOverIso);
        assertFalse(resB.isAccepted());
        assertEquals(CommandStatus.REJECTED, resB.getStatus());
        assertEquals(1L, store.getPendingManualIntentSlotCount());
        assertTrue(store.getPendingManualIntent(macPrior).contains("R02-01B-ISO"));
        assertEquals("POLICY_MANUAL_ISOLATE", commandBus.getRetryEntryPolicyIdForTest(macPrior));
    }

    @Test
    void testR02_02_ReleaseRejectedNoPriorAndPriorBlock() throws Exception {
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        AtomicBoolean rejectNext = new AtomicBoolean(true);
        AtomicReference<EnforcementContext> capCtx = new AtomicReference<>();
        AtomicReference<String> lastPolicy = new AtomicReference<>();
        AtomicReference<CountDownLatch> latchRef = new AtomicReference<>();
        EnforcementServiceImpl wrapper = createSwitchableRejectingService(rejectNext, capCtx, lastPolicy, latchRef);
        commandBus.setEnforcementService(wrapper);

        // (a) RELEASE rejected with NO prior intent
        String macNoPrior = "AA:BB:CC:A1:02:2A";
        seedRestrictedHostWithAge(macNoPrior, "10.10.20.3", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        ManualEnforcementCommand relNoPrior = new ManualEnforcementCommand(
                "R02-02A-REL", "R02-02A-I", "admin", "CHG-22A", "Release no prior",
                null, null, macNoPrior, "POLICY_MANUAL_RELEASE", ActionProfile.ALLOW_NORMAL, null, null, null, Boolean.FALSE);
        CommandDispatchResult resA = commandBus.dispatch(relNoPrior);
        assertFalse(resA.isAccepted());
        assertEquals(CommandStatus.REJECTED, resA.getStatus());
        assertNull(store.getPendingManualIntent(macNoPrior));
        assertEquals(0L, store.getPendingManualIntentSlotCount());
        assertNull(commandBus.getRetryEntryPolicyIdForTest(macNoPrior));
        commandBus.deactivate();
        commandBus.activate();
        assertNull(store.getPendingManualIntent(macNoPrior));
        assertNotEquals("RELEASE", commandBus.getRetryEntryIntentTypeForTest(macNoPrior));

        // (b) RELEASE rejected while replacing a prior BLOCK intent
        String macPriorBlock = "AA:BB:CC:A1:02:2B";
        seedRestrictedHostWithAge(macPriorBlock, "10.10.20.4", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        rejectNext.set(false);
        commandBus.setEnforcementService(wrapper);
        ManualEnforcementCommand blk = new ManualEnforcementCommand(
                "R02-02B-BLK", "R02-02B-I1", "admin", "CHG-22B1", "Prior block",
                null, null, macPriorBlock, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(blk).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        rejectNext.set(true);
        ManualEnforcementCommand relOverBlk = new ManualEnforcementCommand(
                "R02-02B-REL", "R02-02B-I2", "admin", "CHG-22B2", "Release over block",
                null, null, macPriorBlock, "POLICY_MANUAL_RELEASE", ActionProfile.ALLOW_NORMAL, null, null, null, Boolean.FALSE);
        CommandDispatchResult resB = commandBus.dispatch(relOverBlk);
        assertFalse(resB.isAccepted());
        assertEquals(CommandStatus.REJECTED, resB.getStatus());
        assertFalse(store.getPendingManualIntent(macPriorBlock).contains("R02-02B-REL"));
        assertTrue(store.getPendingManualIntent(macPriorBlock).contains("R02-02B-BLK"));
        assertEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(macPriorBlock));
        assertEquals("ENFORCE", commandBus.getRetryEntryIntentTypeForTest(macPriorBlock));

        commandBus.deactivate();
        commandBus.activate();
        assertTrue(store.getPendingManualIntent(macPriorBlock).contains("R02-02B-BLK"));
        assertEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(macPriorBlock));
    }

    @Test
    void testR02_03_RollbackCannotClobberConcurrentNewerIntent() throws Exception {
        String mac = "AA:BB:CC:A1:02:03";
        String json1 = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + mac + "\","
                + "\"commandId\":\"R02-03-C1\",\"intentGeneration\":1,\"policyId\":\"POLICY_MANUAL_BLOCK\","
                + "\"basePolicyVersion\":1,\"baseStoreVersion\":1,\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\",\"status\":\"PENDING\"}";
        String json2 = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + mac + "\","
                + "\"commandId\":\"R02-03-C2\",\"intentGeneration\":2,\"policyId\":\"POLICY_MANUAL_ISOLATE\","
                + "\"basePolicyVersion\":1,\"baseStoreVersion\":1,\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\",\"status\":\"PENDING\"}";
        assertTrue(store.putOrReplacePendingManualIntent(mac, json1, null, null, 16).isSuccess());
        assertTrue(store.putOrReplacePendingManualIntent(mac, json2, 1L, "R02-03-C1", 16).isSuccess());

        assertFalse(store.removePendingManualIntentIfMatches(mac, "R02-03-C1", 1L));
        assertFalse(store.restorePendingManualIntentIfMatches(mac, "R02-03-C1", 1L, json1));
        assertEquals(1L, store.getPendingManualIntentSlotCount());
        assertTrue(store.getPendingManualIntent(mac).contains("R02-03-C2"));
    }

    @Test
    void testR02_04_AtomixUnavailableDuringRollbackReturnsCleanupPending() throws Exception {
        String mac = "AA:BB:CC:A1:02:04";
        seedRestrictedHostWithAge(mac, "10.10.20.14", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);

        KryoConsistentMap<String, String> backing = new KryoConsistentMap<>();
        AtomicBoolean failRollbackAndProbe = new AtomicBoolean(false);
        ConsistentMap<String, String> flakyMap = proxyConsistentMap(backing, (m, args) -> {
            if (failRollbackAndProbe.get()
                    && ("computeIfPresent".equals(m.getName()) || "get".equals(m.getName()))) {
                throw new RuntimeException("Atomix unavailable during rollback/probe");
            }
            return invokeQuietly(backing, m, args);
        });
        AtomicLong slotsBacking = new AtomicLong(0L);
        store.setPendingIntentMap(flakyMap);
        store.setPendingIntentSlotCounter(createMockAtomicCounter(slotsBacking));

        AtomicBoolean rejectNext = new AtomicBoolean(true);
        AtomicReference<EnforcementContext> capCtx = new AtomicReference<>();
        AtomicReference<String> lastPolicy = new AtomicReference<>();
        AtomicReference<CountDownLatch> latchRef = new AtomicReference<>();
        commandBus.setEnforcementService(createSwitchableRejectingService(rejectNext, capCtx, lastPolicy, latchRef));

        // Flip failure strictly right after putIfAbsent persists the intent (inside rejectNext dispatch!)
        EnforcementServiceImpl triggeringService = new EnforcementServiceImpl() {
            @Override
            public org.sdnsentinel.security.model.EnforcementResponse executeContext(EnforcementContext context) {
                failRollbackAndProbe.set(true);
                org.sdnsentinel.security.model.EnforcementResponse resp = new org.sdnsentinel.security.model.EnforcementResponse();
                resp.setVerification("DEACTIVATED");
                resp.setMessage("Injected DEACTIVATED");
                return resp;
            }
        };
        commandBus.setEnforcementService(triggeringService);

        ManualEnforcementCommand rel = new ManualEnforcementCommand(
                "R02-04-REL", "R02-04-I", "admin", "CHG-24", "Release with failing rollback",
                null, null, mac, "POLICY_MANUAL_RELEASE", ActionProfile.ALLOW_NORMAL, null, null, null, Boolean.FALSE);
        CommandDispatchResult res = commandBus.dispatch(rel);

        assertFalse(res.isAccepted());
        assertEquals(CommandStatus.CLEANUP_PENDING, res.getStatus(),
                "Unconfirmed rollback MUST return CLEANUP_PENDING, never REJECTED");
        assertTrue(res.getExecutionId().startsWith("CLEANUP_PENDING:"));
        assertTrue(res.getMessage().contains("OUTCOME_INDETERMINATE"));
        assertTrue(res.getMessage().contains("ERR_DISPATCH_CLEANUP_PENDING"));
        assertTrue(commandBus.isEnforcementVerificationPending(mac));
        assertEquals("RELEASE", commandBus.getPendingIntentRefTypeForTest(mac));
        assertTrue(auditService.getAllAuditRecords().stream()
                .anyMatch(a -> "R02-04-REL".equals(a.getCommandId()) && a.getStatus() == CommandStatus.CLEANUP_PENDING));

        // When Atomix recovers, restart hydration sees the unresolved durable RELEASE intent
        failRollbackAndProbe.set(false);
        assertTrue(store.getPendingManualIntent(mac).contains("R02-04-REL"));
        commandBus.deactivate();
        commandBus.activate();
        assertEquals("RELEASE", commandBus.getRetryEntryIntentTypeForTest(mac));
    }

    @Test
    void testR02_05_PriorBlockRestoredAndActuallyRetriedInSameEpochAfterRejectedRelease() throws Exception {
        String mac = "AA:BB:CC:A1:02:05";
        seedRestrictedHostWithAge(mac, "10.10.20.15", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        AtomicBoolean rejectNext = new AtomicBoolean(false);
        AtomicReference<EnforcementContext> capCtx = new AtomicReference<>();
        AtomicReference<String> lastPolicy = new AtomicReference<>();
        AtomicReference<CountDownLatch> dispatchLatch = new AtomicReference<>();
        EnforcementServiceImpl wrapper = createSwitchableRejectingService(rejectNext, capCtx, lastPolicy, dispatchLatch);
        commandBus.setEnforcementService(wrapper);

        // 1. Persist unresolved POLICY_MANUAL_BLOCK
        ManualEnforcementCommand blk = new ManualEnforcementCommand(
                "R02-05-BLK", "R02-05-B", "admin", "CHG-25B", "Block",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(blk).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        assertEquals(1L, store.getPendingManualIntentSlotCount());

        // 2. Dispatch RELEASE while rejected -> Case 2 restores POLICY_MANUAL_BLOCK & schedules same-epoch retry
        rejectNext.set(true);
        ManualEnforcementCommand rel = new ManualEnforcementCommand(
                "R02-05-REL", "R02-05-R", "admin", "CHG-25R", "Release rejected",
                null, null, mac, "POLICY_MANUAL_RELEASE", ActionProfile.ALLOW_NORMAL, null, null, null, Boolean.FALSE);
        CommandDispatchResult relRes = commandBus.dispatch(rel);
        assertEquals(CommandStatus.REJECTED, relRes.getStatus());
        EnforcementContext staleReleaseCtx = capCtx.get();
        EnforcementServiceImpl.TransactionOutcomeDetailListener listener =
                commandBus.getBoundOutcomeListenerForCurrentState();
        assertEquals(1L, store.getPendingManualIntentSlotCount());
        assertTrue(store.getPendingManualIntent(mac).contains("R02-05-BLK"));
        assertEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(mac));

        // 3. Allow dispatch again and prove retry worker ACTUALLY dispatches POLICY_MANUAL_BLOCK in same epoch!
        rejectNext.set(false);
        CountDownLatch blockRetryDispatched = new CountDownLatch(1);
        lastPolicy.set(null);
        dispatchLatch.set(blockRetryDispatched);
        transactionDoneLatch = new CountDownLatch(1);
        fakeClockMs.addAndGet(100L);
        assertEquals(1, commandBus.retryPendingCommands());
        assertTrue(blockRetryDispatched.await(5, TimeUnit.SECONDS),
                "Retry worker must actually dispatch restored POLICY_MANUAL_BLOCK in the same epoch");
        assertEquals("POLICY_MANUAL_BLOCK", lastPolicy.get());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        // 4. Replay stale RELEASE callback -> MUST be fenced
        listener.onOutcome(staleReleaseCtx, true, null, "STALE_RELEASE_COMMIT");
        assertEquals("ENFORCE", commandBus.getPendingIntentRefTypeForTest(mac));
        assertEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(mac));
        assertTrue(store.getPendingManualIntent(mac).contains("R02-05-BLK"));
    }

    @Test
    void testR06_01_ConcurrentRemovalRawVsConditionalBetweenGetAndComputeIfPresent() throws Exception {
        int cap = 2;
        String mac1 = "AA:BB:CC:A6:01:01";
        String mac2 = "AA:BB:CC:A6:01:02";
        String json1 = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + mac1 + "\","
                + "\"commandId\":\"R06-C1\",\"intentGeneration\":1,\"policyId\":\"POLICY_MANUAL_BLOCK\","
                + "\"basePolicyVersion\":1,\"baseStoreVersion\":1,\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\",\"status\":\"PENDING\"}";
        String json2 = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + mac2 + "\","
                + "\"commandId\":\"R06-C2\",\"intentGeneration\":2,\"policyId\":\"POLICY_MANUAL_BLOCK\","
                + "\"basePolicyVersion\":1,\"baseStoreVersion\":1,\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\",\"status\":\"PENDING\"}";

        // (a) Raw removal between get() and computeIfPresent() leaves slotCounter elevated -> CAPACITY_EXHAUSTED
        KryoConsistentMap<String, String> rawBacking = new KryoConsistentMap<>();
        AtomicLong rawSlots = new AtomicLong(0L);
        AtomicBoolean injectRawRemove = new AtomicBoolean(false);
        ConsistentMap<String, String> rawMap = proxyConsistentMap(rawBacking, (m, args) -> {
            if ("computeIfPresent".equals(m.getName()) && injectRawRemove.compareAndSet(true, false)) {
                rawBacking.remove(mac1); // raw removal: bypasses slotCounter decrement!
            }
            return invokeQuietly(rawBacking, m, args);
        });
        store.setPendingIntentMap(rawMap);
        store.setPendingIntentSlotCounter(createMockAtomicCounter(rawSlots));
        assertTrue(store.putOrReplacePendingManualIntent(mac1, json1, null, null, cap).isSuccess());
        assertTrue(store.putOrReplacePendingManualIntent(mac2, json2, null, null, cap).isSuccess());
        assertEquals(2L, rawSlots.get());

        injectRawRemove.set(true);
        String json1Upd = json1.replace("\"intentGeneration\":1", "\"intentGeneration\":3");
        SecurityStoreService.PendingIntentWriteResult rawRes =
                store.putOrReplacePendingManualIntent(mac1, json1Upd, 1L, "R06-C1", cap);
        assertEquals(SecurityStoreService.PendingIntentWriteStatus.CAPACITY_EXHAUSTED, rawRes.getStatus());
        assertEquals(1, rawBacking.size());
        assertEquals(2L, rawSlots.get());

        // (b) Legitimate conditional removal decrements slotCounter -> Step 2 succeeds & maintains exact accounting
        KryoConsistentMap<String, String> condBacking = new KryoConsistentMap<>();
        AtomicLong condSlots = new AtomicLong(0L);
        AtomicBoolean injectCondRemove = new AtomicBoolean(false);
        ConsistentMap<String, String> condMap = proxyConsistentMap(condBacking, (m, args) -> {
            if ("computeIfPresent".equals(m.getName()) && injectCondRemove.compareAndSet(true, false)) {
                assertTrue(store.removePendingManualIntentIfMatches(mac1, "R06-C1", 1L));
            }
            return invokeQuietly(condBacking, m, args);
        });
        store.setPendingIntentMap(condMap);
        store.setPendingIntentSlotCounter(createMockAtomicCounter(condSlots));
        assertTrue(store.putOrReplacePendingManualIntent(mac1, json1, null, null, cap).isSuccess());
        assertTrue(store.putOrReplacePendingManualIntent(mac2, json2, null, null, cap).isSuccess());
        assertEquals(2L, condSlots.get());

        injectCondRemove.set(true);
        SecurityStoreService.PendingIntentWriteResult condRes =
                store.putOrReplacePendingManualIntent(mac1, json1Upd, 1L, "R06-C1", cap);
        assertTrue(condRes.isSuccess(), "Fallback to Step 2 after legitimate conditional removal must succeed");
        assertEquals(2, condBacking.size());
        assertEquals(2L, condSlots.get());
    }

    @Test
    void testR06_02_QuiescentCounterOvercountRecovery() throws Exception {
        KryoConsistentMap<String, String> backing = new KryoConsistentMap<>();
        AtomicLong slots = new AtomicLong(0L);
        store.setPendingIntentMap(backing);
        store.setPendingIntentSlotCounter(createMockAtomicCounter(slots));

        for (int i = 0; i < 2; i++) {
            String mac = String.format("AA:BB:CC:A6:02:%02X", i);
            String json = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + mac + "\","
                    + "\"commandId\":\"R06-O" + i + "\",\"intentGeneration\":" + (i + 1) + ","
                    + "\"policyId\":\"POLICY_MANUAL_BLOCK\",\"basePolicyVersion\":1,\"baseStoreVersion\":1,"
                    + "\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\",\"status\":\"PENDING\"}";
            assertTrue(store.putOrReplacePendingManualIntent(mac, json, null, null, 16).isSuccess());
        }
        slots.set(5L); // simulate leaked slots under quiescence
        assertTrue(store.reconcilePendingManualIntentSlotCountQuiescent());
        assertEquals(2L, store.getPendingManualIntentSlotCount());
    }

    @Test
    void testR06_03_AmbiguousStorePolicyDriftRetainsIntentFailClosed() throws Exception {
        String mac = "AA:BB:CC:A6:03:01";
        seedRestrictedHostWithAge(mac, "10.10.60.3", SecurityState.RATE_LIMITED,
                PolicyCatalog.RATE_LIMIT_512KBPS_ID, 50.0f, 120_000L);
        deviceReachable.set(false);
        flowVerifyPasses.set(false);
        commandBus.setRetryConfig(10L, 50L, 5, 16, 0.0);

        ManualEnforcementCommand blk = new ManualEnforcementCommand(
                "R06-03-BLK", "R06-03-I", "admin", "CHG-63", "Block",
                null, null, mac, "POLICY_MANUAL_BLOCK", ActionProfile.HARD_BLOCK, null, null, null, Boolean.TRUE);
        transactionDoneLatch = new CountDownLatch(1);
        assertTrue(commandBus.dispatch(blk).isAccepted());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);

        // Mutate assignedPolicyId directly WITHOUT advancing policyVersion
        HostSecurityRecord cur = store.getHostByMac(mac);
        java.lang.reflect.Field policyIdField = HostSecurityRecord.class.getDeclaredField("assignedPolicyId");
        policyIdField.setAccessible(true);
        policyIdField.set(cur, PolicyCatalog.RATE_LIMIT_1MBPS_ID);
        store.putHost(HostKey.of(mac, "NONE"), cur);

        // Retry retains intent fail-closed
        fakeClockMs.addAndGet(100L);
        transactionDoneLatch = new CountDownLatch(1);
        assertEquals(1, commandBus.retryPendingCommands());
        awaitLatch(transactionDoneLatch);
        waitForPendingTxSettled(2_000L);
        assertNotNull(store.getPendingManualIntent(mac));
        assertEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(mac));
        assertTrue(commandBus.isEnforcementVerificationPending(mac));

        // Restart hydration ALSO retains intent fail-closed on AMBIGUOUS_STORE_POLICY_DRIFT
        commandBus.deactivate();
        commandBus.activate();
        assertNotNull(store.getPendingManualIntent(mac));
        assertEquals("POLICY_MANUAL_BLOCK", commandBus.getRetryEntryPolicyIdForTest(mac));
        assertTrue(commandBus.isEnforcementVerificationPending(mac));
    }

    @Test
    void testR06_04_QuiescentCounterUndercountRecovery() throws Exception {
        int cap = 4;
        KryoConsistentMap<String, String> backing = new KryoConsistentMap<>();
        AtomicLong slots = new AtomicLong(0L);
        store.setPendingIntentMap(backing);
        store.setPendingIntentSlotCounter(createMockAtomicCounter(slots));

        for (int i = 0; i < cap; i++) {
            String mac = String.format("AA:BB:CC:A6:04:%02X", i);
            String json = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + mac + "\","
                    + "\"commandId\":\"R06-U" + i + "\",\"intentGeneration\":" + (i + 1) + ","
                    + "\"policyId\":\"POLICY_MANUAL_BLOCK\",\"basePolicyVersion\":1,\"baseStoreVersion\":1,"
                    + "\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\",\"status\":\"PENDING\"}";
            assertTrue(store.putOrReplacePendingManualIntent(mac, json, null, null, cap).isSuccess());
        }
        slots.set(1L); // simulate dangerous undercount drift under quiescence
        assertTrue(store.reconcilePendingManualIntentSlotCountQuiescent());
        assertEquals((long) cap, store.getPendingManualIntentSlotCount());

        // 5th new MAC MUST now be rejected at capacity (never exceeding cap)
        String overflowMac = "AA:BB:CC:A6:04:FF";
        String overflowJson = "{\"schemaVersion\":1,\"intentType\":\"ENFORCE\",\"mac\":\"" + overflowMac + "\","
                + "\"commandId\":\"R06-U-OVF\",\"intentGeneration\":99,\"policyId\":\"POLICY_MANUAL_BLOCK\","
                + "\"basePolicyVersion\":1,\"baseStoreVersion\":1,\"baseStorePolicyId\":\"POLICY_RATE_LIMIT_512KBPS\",\"status\":\"PENDING\"}";
        assertEquals(SecurityStoreService.PendingIntentWriteStatus.CAPACITY_EXHAUSTED,
                store.putOrReplacePendingManualIntent(overflowMac, overflowJson, null, null, cap).getStatus());
        assertEquals(cap, backing.size());
    }
}
