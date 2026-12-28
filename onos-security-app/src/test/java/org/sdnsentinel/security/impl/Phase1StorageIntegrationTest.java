package org.sdnsentinel.security.impl;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.Versioned;
import org.sdnsentinel.security.model.FencingToken;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.LedgerState;
import org.sdnsentinel.security.model.MigrationClusterState;
import org.sdnsentinel.security.model.MutationLedgerRecord;
import org.sdnsentinel.security.model.MutationLedgerStateMachine;
import org.sdnsentinel.security.model.ReconciliationResult;
import org.sdnsentinel.security.model.SecurityState;

import java.util.*;
import java.util.concurrent.*;
import java.util.function.BiFunction;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Comprehensive verification unit test suite for Phase 1 Implementation:
 * - Fencing token monotonic unsigned comparison and worker tie-breaker
 * - Mutation ledger state machine transitions and terminal immutability
 * - Phaser-based DeterministicWriteBarrier repeated lifecycles
 * - Cross-map recovery reconciliation contract
 * - Generational storage routing and pre-flight gate
 */
public class Phase1StorageIntegrationTest {

    // Simple in-memory mock of ONOS ConsistentMap for unit testing
    private static class MockConsistentMap<K, V> implements ConsistentMap<K, V> {
        private final Map<K, Versioned<V>> store = new ConcurrentHashMap<>();
        private long globalVersion = 100L;

        @Override public int size() { return store.size(); }
        @Override public boolean isEmpty() { return store.isEmpty(); }
        @Override public boolean containsKey(K key) { return store.containsKey(key); }
        @Override public boolean containsValue(V value) { return false; }
        @Override public Versioned<V> get(K key) { return store.get(key); }
        @Override public Versioned<V> getOrDefault(K key, V defaultValue) { return store.getOrDefault(key, new Versioned<>(defaultValue, 0)); }

        @Override
        public synchronized Versioned<V> computeIfPresent(K key, BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            Versioned<V> cur = store.get(key);
            if (cur == null || cur.value() == null) return null;
            V next = remappingFunction.apply(key, cur.value());
            if (next == null) {
                store.remove(key);
                return null;
            }
            Versioned<V> ver = new Versioned<>(next, ++globalVersion);
            store.put(key, ver);
            return ver;
        }

        @Override
        public synchronized Versioned<V> compute(K key, BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            Versioned<V> cur = store.get(key);
            V curVal = cur != null ? cur.value() : null;
            V next = remappingFunction.apply(key, curVal);
            if (next == null) {
                store.remove(key);
                return null;
            }
            Versioned<V> ver = new Versioned<>(next, ++globalVersion);
            store.put(key, ver);
            return ver;
        }

        @Override
        public synchronized Versioned<V> computeIf(K key, Predicate<? super V> condition, BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            return compute(key, remappingFunction);
        }

        @Override
        public synchronized Versioned<V> put(K key, V value) {
            Versioned<V> ver = new Versioned<>(value, ++globalVersion);
            return store.put(key, ver);
        }

        @Override
        public synchronized Versioned<V> putAndGet(K key, V value) {
            Versioned<V> ver = new Versioned<>(value, ++globalVersion);
            store.put(key, ver);
            return ver;
        }

        @Override
        public synchronized Versioned<V> remove(K key) {
            return store.remove(key);
        }

        @Override
        public synchronized void clear() {
            store.clear();
        }

        @Override public Set<K> keySet() { return store.keySet(); }
        @Override public Collection<Versioned<V>> values() { return store.values(); }
        @Override public Set<Map.Entry<K, Versioned<V>>> entrySet() { return store.entrySet(); }

        @Override
        public synchronized Versioned<V> putIfAbsent(K key, V value) {
            Versioned<V> cur = store.get(key);
            if (cur == null) {
                Versioned<V> ver = new Versioned<>(value, ++globalVersion);
                store.put(key, ver);
                return null;
            }
            return cur;
        }

        @Override
        public synchronized boolean remove(K key, V value) {
            return false;
        }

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
        public synchronized Versioned<V> computeIfAbsent(K key, Function<? super K, ? extends V> mappingFunction) {
            Versioned<V> cur = store.get(key);
            if (cur == null || cur.value() == null) {
                V val = mappingFunction.apply(key);
                if (val != null) {
                    Versioned<V> ver = new Versioned<>(val, ++globalVersion);
                    store.put(key, ver);
                    return ver;
                }
                return null;
            }
            return cur;
        }

        @Override
        public synchronized Versioned<V> replace(K key, V value) {
            Versioned<V> cur = store.get(key);
            if (cur != null) {
                Versioned<V> ver = new Versioned<>(value, ++globalVersion);
                store.put(key, ver);
                return cur;
            }
            return null;
        }

        @Override
        public synchronized boolean replace(K key, V oldValue, V newValue) {
            Versioned<V> cur = store.get(key);
            if (cur != null && Objects.equals(cur.value(), oldValue)) {
                store.put(key, new Versioned<>(newValue, ++globalVersion));
                return true;
            }
            return false;
        }

        @Override
        public synchronized boolean replace(K key, long oldVersion, V newValue) {
            Versioned<V> cur = store.get(key);
            if (cur != null && cur.version() == oldVersion) {
                store.put(key, new Versioned<>(newValue, ++globalVersion));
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

        @Override public void addListener(org.onosproject.store.service.MapEventListener<K, V> listener, Executor executor) {}
        @Override public void addListener(org.onosproject.store.service.MapEventListener<K, V> listener) {}
        @Override public void removeListener(org.onosproject.store.service.MapEventListener<K, V> listener) {}
        @Override public String name() { return "mock"; }
        @Override public org.onosproject.store.service.DistributedPrimitive.Type primitiveType() { return org.onosproject.store.service.DistributedPrimitive.Type.CONSISTENT_MAP; }
        @Override public Iterator<Map.Entry<K, Versioned<V>>> iterator() { return store.entrySet().iterator(); }
    }

    @Test
    public void testFencingTokenLexicographicalOrdering() {
        FencingToken t1 = new FencingToken(10, 100, "node-1");
        FencingToken t2 = new FencingToken(10, 101, "node-1");
        FencingToken t3 = new FencingToken(11, 1, "node-1");
        FencingToken t1Same = new FencingToken(10, 100, "node-1");
        FencingToken t1OtherWorker = new FencingToken(10, 100, "node-2");

        // Sequence number tie-breaker
        assertTrue(t1.compareTo(t2) < 0);
        assertTrue(t2.compareTo(t1) > 0);

        // Term dominance
        assertTrue(t2.compareTo(t3) < 0);
        assertTrue(t3.compareTo(t2) > 0);

        // Exact equality
        assertEquals(0, t1.compareTo(t1Same));
        assertEquals(t1, t1Same);

        // WorkerId tie-breaker ensures (x.compareTo(y) == 0) <=> (x.equals(y))
        assertNotEquals(0, t1.compareTo(t1OtherWorker));
        assertNotEquals(t1, t1OtherWorker);

        // Unsigned term dominance (e.g. 0xFFFFFFFF_FFFFFFFFL > 1L)
        FencingToken highTerm = new FencingToken(0xFFFFFFFFFFFFFFFFL, 1L, "node-1");
        FencingToken lowTerm = new FencingToken(1L, 999999999999L, "node-1");
        assertTrue(highTerm.compareTo(lowTerm) > 0);
    }

    @Test
    public void testMutationLedgerStateMachineTransitions() {
        // Legal: RESERVED -> COMMITTED
        assertTrue(MutationLedgerStateMachine.isValidTransition(LedgerState.RESERVED, LedgerState.COMMITTED));
        // Legal: RESERVED -> ABORTED
        assertTrue(MutationLedgerStateMachine.isValidTransition(LedgerState.RESERVED, LedgerState.ABORTED));
        // Legal: RESERVED -> CONFLICT
        assertTrue(MutationLedgerStateMachine.isValidTransition(LedgerState.RESERVED, LedgerState.CONFLICT));
        // Legal: RESERVED -> PREEMPTED
        assertTrue(MutationLedgerStateMachine.isValidTransition(LedgerState.RESERVED, LedgerState.PREEMPTED));

        // Terminal state immutability
        assertFalse(MutationLedgerStateMachine.isValidTransition(LedgerState.COMMITTED, LedgerState.ABORTED));
        assertFalse(MutationLedgerStateMachine.isValidTransition(LedgerState.COMMITTED, LedgerState.RESERVED));
        assertFalse(MutationLedgerStateMachine.isValidTransition(LedgerState.ABORTED, LedgerState.COMMITTED));
        assertFalse(MutationLedgerStateMachine.isValidTransition(LedgerState.CONFLICT, LedgerState.COMMITTED));

        assertThrows(IllegalStateException.class, () ->
                MutationLedgerStateMachine.validateTransition(LedgerState.COMMITTED, LedgerState.ABORTED));
    }

    @Test
    public void testDeterministicWriteBarrierRepeatedCycles() throws Exception {
        SecurityStoreImpl.DeterministicWriteBarrier barrier = new SecurityStoreImpl.DeterministicWriteBarrier();

        assertEquals(SecurityStoreImpl.BarrierState.OPEN, barrier.getState());
        assertEquals(1, barrier.getRegisteredParties()); // Root party

        // Cycle 1: Enter -> Exit -> Drain -> Reset
        assertTrue(barrier.enterWrite());
        assertEquals(2, barrier.getRegisteredParties());
        barrier.exitWrite();
        assertEquals(1, barrier.getRegisteredParties());

        boolean drained1 = barrier.initiateDrain(200);
        assertTrue(drained1);
        assertEquals(SecurityStoreImpl.BarrierState.SEALED, barrier.getState());
        assertFalse(barrier.enterWrite()); // Rejects new writes when SEALED

        boolean reset1 = barrier.safeResetToOpen(200);
        assertTrue(reset1);
        assertEquals(SecurityStoreImpl.BarrierState.OPEN, barrier.getState());
        assertEquals(1, barrier.getRegisteredParties());

        // Cycle 2: Verifies root party accumulation bug is eliminated
        assertTrue(barrier.enterWrite());
        assertEquals(2, barrier.getRegisteredParties());
        barrier.exitWrite();

        boolean drained2 = barrier.initiateDrain(200);
        assertTrue(drained2);
        assertEquals(SecurityStoreImpl.BarrierState.SEALED, barrier.getState());

        boolean reset2 = barrier.safeResetToOpen(200);
        assertTrue(reset2);
        assertEquals(SecurityStoreImpl.BarrierState.OPEN, barrier.getState());
        assertEquals(1, barrier.getRegisteredParties());
    }

    @Test
    public void testCrossMapRecoveryReconciliation() {
        MutationLedgerServiceImpl ledgerService = new MutationLedgerServiceImpl();
        MockConsistentMap<String, MutationLedgerRecord> mockLedgerMap = new MockConsistentMap<>();
        ledgerService.setLedgerMap(mockLedgerMap);

        SecurityStoreImpl securityStore = new SecurityStoreImpl();
        MockConsistentMap<HostKey, HostSecurityRecord> mockHostMapV2 = new MockConsistentMap<>();
        securityStore.setHostMapV2(mockHostMapV2);
        ledgerService.setSecurityStoreService(securityStore);

        HostKey hostKey = HostKey.of("00:AA:BB:CC:DD:EE", "VLAN-1");
        HostSecurityRecord initialHost = new HostSecurityRecord(hostKey.getMacAddress(), "10.0.0.1", System.currentTimeMillis());
        mockHostMapV2.put(hostKey, initialHost);

        FencingToken origToken = new FencingToken(10, 1, "worker-1");
        FencingToken recoveryToken = new FencingToken(11, 1, "recovery-worker");

        // Scenario 1: Mutation committed in host map -> COMMITTED_NEW
        byte[] payload1 = "isolate-payload".getBytes();
        MutationLedgerRecord rec1 = ledgerService.reserveMutation("cid-1", hostKey, payload1, origToken);
        assertNotNull(rec1);
        assertEquals(LedgerState.RESERVED, rec1.getState());

        // Apply mutation to host record
        HostSecurityRecord hostWithMut = initialHost.withAppliedMutation("cid-1", payload1, origToken.composedValue(), origToken.getWorkerId());
        mockHostMapV2.put(hostKey, hostWithMut);

        ReconciliationResult res1 = ledgerService.reconcileAppliedMutation("cid-1", recoveryToken);
        assertEquals(ReconciliationResult.COMMITTED_NEW, res1);
        assertEquals(LedgerState.COMMITTED, ledgerService.getRecord("cid-1").getState());

        // Scenario 2: Mutation absent from host map -> host fenced -> ABORTED_NEW
        byte[] payload2 = "quarantine-payload".getBytes();
        MutationLedgerRecord rec2 = ledgerService.reserveMutation("cid-2", hostKey, payload2, origToken);

        ReconciliationResult res2 = ledgerService.reconcileAppliedMutation("cid-2", recoveryToken);
        assertEquals(ReconciliationResult.ABORTED_NEW, res2);
        assertEquals(LedgerState.ABORTED, ledgerService.getRecord("cid-2").getState());
        // Verify host highest fencing token was advanced
        HostSecurityRecord updatedHost = securityStore.getHost(hostKey);
        assertEquals(recoveryToken.composedValue(), updatedHost.getHighestFencingToken());
        assertEquals(recoveryToken.getWorkerId(), updatedHost.getFencingWorkerId());

        // Scenario 3: Higher token exists -> OWNERSHIP_TAKEN_OVER
        FencingToken higherToken = new FencingToken(12, 1, "successor-worker");
        HostSecurityRecord hostFencedHigher = updatedHost.withHighestFencingToken(higherToken);
        mockHostMapV2.put(hostKey, hostFencedHigher);

        byte[] payload3 = "block-payload".getBytes();
        ledgerService.reserveMutation("cid-3", hostKey, payload3, origToken);

        ReconciliationResult res3 = ledgerService.reconcileAppliedMutation("cid-3", recoveryToken);
        assertEquals(ReconciliationResult.OWNERSHIP_TAKEN_OVER, res3);
        // Record remains untouched
        assertEquals(LedgerState.RESERVED, ledgerService.getRecord("cid-3").getState());
    }

    @Test
    public void testGenerationalRoutingAndWriteBarrierFailClosed() {
        SecurityStoreImpl store = new SecurityStoreImpl();
        MockConsistentMap<HostKey, HostSecurityRecord> hostV2 = new MockConsistentMap<>();
        MockConsistentMap<HostKey, HostSecurityRecord> hostV3 = new MockConsistentMap<>();
        MockConsistentMap<String, org.sdnsentinel.security.model.Policy> polMap = new MockConsistentMap<>();
        MockConsistentMap<String, org.sdnsentinel.security.model.ProtectedAsset> assetMap = new MockConsistentMap<>();
        MockConsistentMap<String, MigrationClusterState> metaMap = new MockConsistentMap<>();

        store.setHostMapV2(hostV2);
        store.setHostMapV3(hostV3);
        store.setPolicyMap(polMap);
        store.setAssetMap(assetMap);
        store.setMetaMap(metaMap);

        HostKey key = HostKey.of("00:11:22:33:44:01", "VLAN-1");
        HostSecurityRecord rec = new HostSecurityRecord(key.getMacAddress(), "10.0.0.10", System.currentTimeMillis());

        // Initially V2
        assertEquals(SecurityStoreImpl.HOST_MAP_NAME, store.getActiveGeneration());
        store.putHost(key, rec);
        assertNotNull(store.getHost(key));
        assertEquals(1, hostV2.size());
        assertEquals(0, hostV3.size());

        // Drain barrier -> Writes fail-closed
        assertTrue(store.activateWriteBarrier(100));
        assertTrue(store.isWriteBarrierActive());

        HostKey key2 = HostKey.of("00:11:22:33:44:02", "VLAN-1");
        HostSecurityRecord rec2 = new HostSecurityRecord(key2.getMacAddress(), "10.0.0.11", System.currentTimeMillis());
        store.putHost(key2, rec2);
        assertNull(store.getHost(key2)); // Fail-closed rejected

        // Reopen barrier
        assertTrue(store.resetWriteBarrier(100));
        assertFalse(store.isWriteBarrierActive());

        // Cutover to V3
        assertTrue(store.cutoverToGeneration(SecurityStoreImpl.HOST_MAP_V3_NAME));
        assertEquals(SecurityStoreImpl.HOST_MAP_V3_NAME, store.getActiveGeneration());

        store.putHost(key2, rec2);
        assertNotNull(store.getHost(key2));
        assertEquals(1, hostV2.size()); // V2 unchanged
        assertEquals(1, hostV3.size()); // Written to V3!
    }
}
