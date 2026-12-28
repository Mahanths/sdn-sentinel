package org.sdnsentinel.security.impl;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.MapEventListener;
import org.onosproject.store.service.Serializer;
import org.onosproject.store.service.Versioned;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.MigrationClusterState;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.PredictionClaimLease;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.util.SecurityKryoNamespace;

import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.Iterator;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Stage A P0 regression tests for versioned ConsistentMap CAS in {@link SecurityStoreImpl}.
 *
 * Models Atomix ConsistentMap + TranscodingAsyncAtomicMap + SecurityKryoNamespace behavior
 * accurately: serialized byte[] payloads are stored per entry, {@code get()} deserializes a
 * fresh object graph via Kryo, {@code replace(K, V, V)} compares re-encoded byte[] equality
 * ({@code Arrays.equals}), and {@code replace(K, long, V)} compares Atomix entry version.
 */
public class SecurityStoreVersionedCasRegressionTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Serializer KRYO_SERIALIZER = Serializer.using(SecurityKryoNamespace.INSTANCE);

    /**
     * Atomix-fidelity ConsistentMap double storing Kryo-encoded byte[] values + entry versions.
     */
    private static final class KryoByteConsistentMap<K, V> implements ConsistentMap<K, V> {
        private static final class StoredEntry {
            final byte[] bytes;
            final long version;

            StoredEntry(byte[] bytes, long version) {
                this.bytes = bytes;
                this.version = version;
            }
        }

        private final String name;
        private final Serializer serializer;
        private final Map<K, StoredEntry> entries = new ConcurrentHashMap<>();
        private final AtomicLong versionSeq = new AtomicLong(1L);
        private Runnable beforeGetReturnsHook;

        KryoByteConsistentMap(String name, Serializer serializer) {
            this.name = name;
            this.serializer = serializer;
        }

        void setOneShotBeforeGetReturnsHook(Runnable hook) {
            this.beforeGetReturnsHook = hook;
        }

        byte[] rawBytes(K key) {
            StoredEntry e = entries.get(key);
            return e != null ? Arrays.copyOf(e.bytes, e.bytes.length) : null;
        }

        private Versioned<V> decode(StoredEntry e) {
            if (e == null) {
                return null;
            }
            V value = serializer.decode(e.bytes);
            return new Versioned<>(value, e.version);
        }

        @Override public String name() { return name; }
        @Override public org.onosproject.store.service.DistributedPrimitive.Type primitiveType() {
            return org.onosproject.store.service.DistributedPrimitive.Type.CONSISTENT_MAP;
        }
        @Override public int size() { return entries.size(); }
        @Override public boolean isEmpty() { return entries.isEmpty(); }
        @Override public boolean containsKey(K key) { return entries.containsKey(key); }
        @Override public boolean containsValue(V value) { throw new UnsupportedOperationException(); }

        @Override
        public Versioned<V> get(K key) {
            Versioned<V> snapshot;
            synchronized (this) {
                snapshot = decode(entries.get(key));
            }
            Runnable hook = this.beforeGetReturnsHook;
            if (hook != null) {
                this.beforeGetReturnsHook = null;
                hook.run();
            }
            return snapshot;
        }

        @Override
        public synchronized Versioned<V> getOrDefault(K key, V defaultValue) {
            Versioned<V> v = decode(entries.get(key));
            return v != null ? v : new Versioned<>(defaultValue, 0L);
        }

        @Override
        public synchronized Versioned<V> computeIf(K key, Predicate<? super V> condition,
                                                  BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            Versioned<V> cur = decode(entries.get(key));
            V curVal = cur != null ? cur.value() : null;
            if (!condition.test(curVal)) {
                return cur;
            }
            V next = remappingFunction.apply(key, curVal);
            if (next == null) {
                entries.remove(key);
                return null;
            }
            StoredEntry updated = new StoredEntry(serializer.encode(next), versionSeq.getAndIncrement());
            entries.put(key, updated);
            return decode(updated);
        }

        @Override
        public synchronized Versioned<V> compute(K key, BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            return computeIf(key, v -> true, remappingFunction);
        }

        @Override
        public synchronized Versioned<V> computeIfAbsent(K key, Function<? super K, ? extends V> mappingFunction) {
            Versioned<V> cur = decode(entries.get(key));
            if (cur == null || cur.value() == null) {
                V next = mappingFunction.apply(key);
                if (next != null) {
                    StoredEntry updated = new StoredEntry(serializer.encode(next), versionSeq.getAndIncrement());
                    entries.put(key, updated);
                    return decode(updated);
                }
                return null;
            }
            return cur;
        }

        @Override
        public synchronized Versioned<V> computeIfPresent(K key, BiFunction<? super K, ? super V, ? extends V> remappingFunction) {
            Versioned<V> cur = decode(entries.get(key));
            if (cur == null || cur.value() == null) {
                return null;
            }
            V next = remappingFunction.apply(key, cur.value());
            if (next == null) {
                entries.remove(key);
                return null;
            }
            StoredEntry updated = new StoredEntry(serializer.encode(next), versionSeq.getAndIncrement());
            entries.put(key, updated);
            return decode(updated);
        }

        @Override
        public synchronized Versioned<V> put(K key, V value) {
            StoredEntry prev = entries.put(key, new StoredEntry(serializer.encode(value), versionSeq.getAndIncrement()));
            return decode(prev);
        }

        @Override
        public synchronized Versioned<V> putAndGet(K key, V value) {
            StoredEntry next = new StoredEntry(serializer.encode(value), versionSeq.getAndIncrement());
            entries.put(key, next);
            return decode(next);
        }

        @Override
        public synchronized Versioned<V> remove(K key) {
            return decode(entries.remove(key));
        }

        @Override public synchronized void clear() { entries.clear(); }
        @Override public synchronized Set<K> keySet() { return entries.keySet(); }
        @Override public Collection<Versioned<V>> values() { throw new UnsupportedOperationException(); }
        @Override public Set<Map.Entry<K, Versioned<V>>> entrySet() { throw new UnsupportedOperationException(); }

        @Override
        public synchronized Versioned<V> putIfAbsent(K key, V value) {
            StoredEntry cur = entries.get(key);
            if (cur != null) {
                return decode(cur);
            }
            entries.put(key, new StoredEntry(serializer.encode(value), versionSeq.getAndIncrement()));
            return null;
        }

        @Override
        public synchronized boolean remove(K key, V value) {
            StoredEntry cur = entries.get(key);
            if (cur != null && Arrays.equals(cur.bytes, serializer.encode(value))) {
                entries.remove(key);
                return true;
            }
            return false;
        }

        @Override
        public synchronized boolean remove(K key, long version) {
            StoredEntry cur = entries.get(key);
            if (cur != null && cur.version == version) {
                entries.remove(key);
                return true;
            }
            return false;
        }

        @Override
        public synchronized Versioned<V> replace(K key, V value) {
            StoredEntry cur = entries.get(key);
            if (cur != null) {
                entries.put(key, new StoredEntry(serializer.encode(value), versionSeq.getAndIncrement()));
                return decode(cur);
            }
            return null;
        }

        /**
         * Models Atomix AbstractAtomicMapService.replace(K, byte[], byte[]):
         * compares serialized bytes rather than Java .equals().
         */
        @Override
        public synchronized boolean replace(K key, V oldValue, V newValue) {
            StoredEntry cur = entries.get(key);
            if (cur != null && Arrays.equals(cur.bytes, serializer.encode(oldValue))) {
                entries.put(key, new StoredEntry(serializer.encode(newValue), versionSeq.getAndIncrement()));
                return true;
            }
            return false;
        }

        /**
         * Models Atomix AbstractAtomicMapService.replace(K, long, byte[]):
         * compares Atomix entry version directly.
         */
        @Override
        public synchronized boolean replace(K key, long oldVersion, V newValue) {
            StoredEntry cur = entries.get(key);
            if (cur != null && cur.version == oldVersion) {
                entries.put(key, new StoredEntry(serializer.encode(newValue), versionSeq.getAndIncrement()));
                return true;
            }
            return false;
        }

        @Override
        public synchronized Map<K, V> asJavaMap() {
            Map<K, V> out = new HashMap<>();
            entries.forEach((k, v) -> out.put(k, serializer.<V>decode(v.bytes)));
            return out;
        }

        @Override public void addListener(MapEventListener<K, V> listener, Executor executor) {}
        @Override public void addListener(MapEventListener<K, V> listener) {}
        @Override public void removeListener(MapEventListener<K, V> listener) {}
        @Override public Iterator<Map.Entry<K, Versioned<V>>> iterator() { throw new UnsupportedOperationException(); }
    }

    private static byte[] signedMarkerBytes(String mac, String vlan, String predId, long seq, long epoch,
                                            float prevTrust, float finalTrust, long nowMs) throws Exception {
        String predKey = mac + "|" + vlan + "|" + predId;
        PredictionClaimLease.DurablePredictionMarker marker = new PredictionClaimLease.DurablePredictionMarker(
                predKey, mac, vlan, predId, "python-telemetry-agent", seq, epoch,
                "claim-" + seq, 0, 0.002, 0.0, prevTrust, finalTrust, nowMs, seq, nowMs);
        return marker.encodeSignedBytes(JSON);
    }

    private static HostSecurityRecord applyFencedMarker(HostSecurityRecord base, String predId, long seq, long epoch,
                                                        float targetTrust, boolean updateScores) throws Exception {
        String markerKey = "pred:" + base.getMac() + "|NONE|" + predId;
        byte[] payload = signedMarkerBytes(base.getMac(), "NONE", predId, seq, epoch,
                base.getTrustScore(), targetTrust, 1796304993000L + seq);
        return base.withFencedPredictionMutation(
                targetTrust, base.getBehaviourScore(), base.getRiskScore(),
                null, updateScores, markerKey, payload, epoch, "172.17.0.2");
    }

    private static SecurityStoreImpl newStoreWithKryoMaps(KryoByteConsistentMap<HostKey, HostSecurityRecord> hostMap) {
        SecurityStoreImpl store = new SecurityStoreImpl();
        store.setHostMapV2(hostMap);
        store.setHostMapV3(new KryoByteConsistentMap<>("sdn-sentinel-hosts-v3", KRYO_SERIALIZER));
        store.setMetaMap(new KryoByteConsistentMap<>("sdn-sentinel-meta-v1", KRYO_SERIALIZER));
        store.setPolicyMap(new KryoByteConsistentMap<>("sdn-sentinel-policies-v2", KRYO_SERIALIZER));
        store.setAssetMap(new KryoByteConsistentMap<>("sdn-sentinel-protected-assets-v2", KRYO_SERIALIZER));
        return store;
    }

    /**
     * Test A: Reproduce the original Atomix value-CAS defect using SecurityKryoNamespace.INSTANCE.
     */
    @Test
    public void testA_reproduceOriginalKryoValueCasFailureOnEquivalentLogicalMap() throws Exception {
        KryoByteConsistentMap<HostKey, HostSecurityRecord> kryoMap =
                new KryoByteConsistentMap<>("sdn-sentinel-hosts-v2", KRYO_SERIALIZER);

        HostKey key197 = HostKey.of("3E:31:8F:AF:BE:8D", "NONE");
        HostSecurityRecord initial197 = new HostSecurityRecord("3E:31:8F:AF:BE:8D", "10.10.10.197", 1796304963014L)
                .withAssignedPolicy(PolicyCatalog.RATE_LIMIT_512KBPS_ID)
                .withStateTransition(SecurityState.RATE_LIMITED, null);
        kryoMap.put(key197, initial197);

        String[] predIds197 = {
                "pred-1796304993605-10.10.10.1:67-10.10.10.197:68-17",
                "pred-1796304995109-10.10.10.197:0-10.10.10.1:0-1",
                "pred-1796304996120-10.10.10.197:18091-8.8.8.8:53-17",
                "pred-1796304996184-10.10.10.197:44974-8.8.8.8:53-17"
        };

        // Store 4 prediction mutations via versioned replace (each creates compact HashMap capacity 4/8)
        for (int i = 0; i < predIds197.length; i++) {
            Versioned<HostSecurityRecord> cur = kryoMap.get(key197);
            HostSecurityRecord next = applyFencedMarker(cur.value(), predIds197[i], 655853L + i, i + 1L, 50.0f, false);
            assertTrue(kryoMap.replace(key197, cur.version(), next));
        }

        // On the 5th prediction, deserializing into Kryo's default capacity-16 HashMap reorders entries vs cap-8 bytes
        Versioned<HostSecurityRecord> storedBefore5th = kryoMap.get(key197);
        byte[] storedBytes = kryoMap.rawBytes(key197);
        byte[] reencodedBytes = KRYO_SERIALIZER.encode(storedBefore5th.value());
        assertFalse(Arrays.equals(storedBytes, reencodedBytes),
                "Kryo re-serialization of capacity-16 HashMap must differ byte-wise from stored capacity-8 HashMap");

        // Confirm logical map contents are still completely identical
        HostSecurityRecord reDecoded = KRYO_SERIALIZER.decode(storedBytes);
        assertEquals(reDecoded, storedBefore5th.value());
        assertEquals(reDecoded.getAppliedMutations().keySet(), storedBefore5th.value().getAppliedMutations().keySet());
        for (String mk : reDecoded.getAppliedMutations().keySet()) {
            assertArrayEquals(reDecoded.getMutationPayload(mk), storedBefore5th.value().getMutationPayload(mk));
        }

        // Value-based CAS replace(K, V, V) fails despite zero concurrent writes
        HostSecurityRecord fifthCandidate = applyFencedMarker(
                storedBefore5th.value(), "pred-1796304996234-10.10.10.197:36232-8.8.8.8:53-17", 655860L, 5L, 50.0f, false);
        assertFalse(kryoMap.replace(key197, storedBefore5th.value(), fifthCandidate),
                "Original value-based CAS must fail when Kryo HashMap serialization bytes differ");

        // Also confirm 2-marker compact HashMap (capacity 4 vs 16) failure for 62:B0:8D:3B:57:B3
        HostKey key177 = HostKey.of("62:B0:8D:3B:57:B3", "NONE");
        kryoMap.put(key177, new HostSecurityRecord("62:B0:8D:3B:57:B3", "10.10.10.177", 1796302772569L));
        String[] predIds177 = {
                "pred-1796302851610-10.10.10.177:45896-49.44.80.239:443-6",
                "pred-1796302854665-10.10.10.177:47122-49.44.185.81:443-17"
        };
        for (int i = 0; i < predIds177.length; i++) {
            Versioned<HostSecurityRecord> cur = kryoMap.get(key177);
            HostSecurityRecord next = applyFencedMarker(cur.value(), predIds177[i], 654190L + i, i + 1L, 52.0f, i == 0);
            assertTrue(kryoMap.replace(key177, cur.version(), next));
        }
        Versioned<HostSecurityRecord> storedBefore3rd = kryoMap.get(key177);
        HostSecurityRecord thirdCandidate = applyFencedMarker(
                storedBefore3rd.value(), "pred-1796302858170-10.10.10.177:49851-49.44.80.208:443-17", 654198L, 3L, 52.0f, false);
        assertFalse(kryoMap.replace(key177, storedBefore3rd.value(), thirdCandidate),
                "Value-based CAS also fails on 2-marker compact HashMap capacity mismatch");
    }

    /**
     * Test B: Verify SecurityStoreImpl.putHostIfVersionMatches succeeds across 12+ consecutive
     * mutations starting from an already-affected 4-marker HostSecurityRecord.
     */
    @Test
    public void testB_versionedCasSucceedsAcrossTwelveConsecutiveMutationsFromCompactHashMapState() throws Exception {
        KryoByteConsistentMap<HostKey, HostSecurityRecord> hostMap =
                new KryoByteConsistentMap<>("sdn-sentinel-hosts-v2", KRYO_SERIALIZER);
        SecurityStoreImpl store = newStoreWithKryoMaps(hostMap);

        HostKey key = HostKey.of("54:B8:02:AC:C4:F7", "NONE");
        HostSecurityRecord seed = new HostSecurityRecord("54:B8:02:AC:C4:F7", "10.10.10.181", 1796302820622L)
                .withAssignedPolicy(PolicyCatalog.RATE_LIMIT_512KBPS_ID)
                .withStateTransition(SecurityState.RATE_LIMITED, null);
        assertTrue(store.putHostIfVersionMatches(key, seed, 0L));

        // Seed 4 markers that reproduce the exact value-CAS byte mismatch state
        String[] initialPreds = {
                "pred-1796302869974-142.251.221.99:443-10.10.10.181:56978-6",
                "pred-1796302878652-10.10.10.181:56977-8.8.8.8:53-17",
                "pred-1796302878676-10.10.10.181:47337-142.250.66.14:443-17",
                "pred-1796302878850-10.10.10.181:41172-57.144.52.3:443-6"
        };
        for (int i = 0; i < initialPreds.length; i++) {
            HostSecurityRecord base = store.getHost(key);
            HostSecurityRecord next = applyFencedMarker(base, initialPreds[i], 654216L + i, i + 1L, 50.0f, false);
            assertTrue(store.putHostIfVersionMatches(key, next, base.getVersion()));
        }

        // Confirm value-based CAS would indeed fail on this seeded state
        Versioned<HostSecurityRecord> affected = hostMap.get(key);
        assertFalse(Arrays.equals(hostMap.rawBytes(key), KRYO_SERIALIZER.encode(affected.value())));

        // Perform 12 consecutive prediction mutations (mixed trust recovery & policy updates) via SecurityStoreImpl
        float expectedTrust = 50.0f;
        for (int step = 0; step < 12; step++) {
            HostSecurityRecord base = store.getHost(key);
            boolean recover = (step % 2 == 0);
            if (recover) {
                expectedTrust = Math.min(100.0f, expectedTrust + 2.0f);
            }
            String predId = "pred-1796303104" + String.format("%03d", step) + "-10.10.10.181:500" + step + "-8.8.8.8:53-17";
            HostSecurityRecord candidate = applyFencedMarker(
                    base, predId, 654890L + step, 10L + step, expectedTrust, recover);

            assertTrue(store.putHostIfVersionMatches(key, candidate, base.getVersion()),
                    "Versioned CAS must succeed on mutation step " + step);

            // Also interleave applyPolicy (computeIfPresent copy constructor) to ensure compatibility
            String policyId = "POLICY-RATE_LIMIT-TX-" + step;
            assertTrue(store.applyPolicy(new PolicyDecision(
                    "54:B8:02:AC:C4:F7", "NONE", policyId, SecurityState.RATE_LIMITED,
                    null, null, "Reconcile", false, System.currentTimeMillis(), 512, null)));
        }

        HostSecurityRecord finalRecord = store.getHost(key);
        assertNotNull(finalRecord);
        assertEquals(62.0f, finalRecord.getTrustScore(), 0.001f);
        assertEquals(100.0f, finalRecord.getBehaviourScore(), 0.001f);
        assertEquals(0.0f, finalRecord.getRiskScore(), 0.001f);
        assertEquals(SecurityState.RATE_LIMITED, finalRecord.getCurrentState());
        assertEquals("POLICY-RATE_LIMIT-TX-11", finalRecord.getAssignedPolicyId());
        assertEquals(seed.getVersion() + 4 + 24, finalRecord.getVersion());
        assertEquals(16, finalRecord.countRetainedPredictionMarkers(),
                "All 4 seeded + 12 new DurablePredictionMarker entries must remain intact");

        // Verify every retained prediction marker still parses and verifies SHA-256 cleanly
        for (Map.Entry<String, byte[]> entry : finalRecord.getAppliedMutations().entrySet()) {
            assertTrue(entry.getKey().startsWith("pred:"));
            String predKey = entry.getKey().substring("pred:".length());
            PredictionClaimLease.DurablePredictionMarker parsed =
                    PredictionClaimLease.DurablePredictionMarker.parseAndVerify(JSON, key, predKey, entry.getValue());
            assertNotNull(parsed);
        }
    }

    /**
     * Test C: Verify concurrent updates advance the stored version, reject stale CAS writes
     * (both domain version mismatch and Atomix entry-version race between get and replace),
     * preserve newer state, and allow retry with the latest version.
     */
    @Test
    public void testC_concurrentVersionChangeFailsStaleUpdateAndSucceedsOnRetry() throws Exception {
        KryoByteConsistentMap<HostKey, HostSecurityRecord> hostMap =
                new KryoByteConsistentMap<>("sdn-sentinel-hosts-v2", KRYO_SERIALIZER);
        SecurityStoreImpl store = newStoreWithKryoMaps(hostMap);

        HostKey key = HostKey.of("62:B0:8D:3B:57:B3", "NONE");
        HostSecurityRecord initial = new HostSecurityRecord("62:B0:8D:3B:57:B3", "10.10.10.177", 1796302772569L)
                .withAssignedPolicy(PolicyCatalog.RATE_LIMIT_512KBPS_ID)
                .withStateTransition(SecurityState.RATE_LIMITED, null);
        assertTrue(store.putHostIfVersionMatches(key, initial, 0L));

        // 1. Stale domain version after concurrent putHostIfVersionMatches
        HostSecurityRecord readerA = store.getHost(key);
        HostSecurityRecord readerB = store.getHost(key);
        assertEquals(readerA.getVersion(), readerB.getVersion());

        HostSecurityRecord winnerB = applyFencedMarker(readerB, "pred-concurrent-winner-b", 100L, 1L, 52.0f, true);
        assertTrue(store.putHostIfVersionMatches(key, winnerB, readerB.getVersion()));

        HostSecurityRecord staleA = applyFencedMarker(readerA, "pred-concurrent-stale-a", 101L, 2L, 48.0f, true);
        assertFalse(store.putHostIfVersionMatches(key, staleA, readerA.getVersion()),
                "Stale domain version must be rejected");
        assertEquals(52.0f, store.getHost(key).getTrustScore(), 0.001f);
        assertTrue(store.getHost(key).hasAppliedMutation("pred:62:B0:8D:3B:57:B3|NONE|pred-concurrent-winner-b"));
        assertFalse(store.getHost(key).hasAppliedMutation("pred:62:B0:8D:3B:57:B3|NONE|pred-concurrent-stale-a"));

        // Retry with latest version succeeds and preserves Winner B's marker
        HostSecurityRecord reloadedA = store.getHost(key);
        HostSecurityRecord retriedA = applyFencedMarker(reloadedA, "pred-concurrent-retry-a", 101L, 2L, 54.0f, true);
        assertTrue(store.putHostIfVersionMatches(key, retriedA, reloadedA.getVersion()));
        HostSecurityRecord afterRetry = store.getHost(key);
        assertEquals(54.0f, afterRetry.getTrustScore(), 0.001f);
        assertTrue(afterRetry.hasAppliedMutation("pred:62:B0:8D:3B:57:B3|NONE|pred-concurrent-winner-b"));
        assertTrue(afterRetry.hasAppliedMutation("pred:62:B0:8D:3B:57:B3|NONE|pred-concurrent-retry-a"));

        // 2. Concurrent Atomix version bump between map.get(key) and map.replace(key, current.version(), newRecord)
        HostSecurityRecord baseBeforeRace = store.getHost(key);
        HostSecurityRecord racerCandidate = applyFencedMarker(
                baseBeforeRace, "pred-interleaved-racer", 102L, 3L, 56.0f, true);
        HostSecurityRecord slowerCandidate = applyFencedMarker(
                baseBeforeRace, "pred-interleaved-loser", 103L, 4L, 40.0f, true);

        hostMap.setOneShotBeforeGetReturnsHook(() -> {
            // Mutate map atomically after putHostIfVersionMatches's map.get(key) read current.version()
            assertTrue(hostMap.replace(key, hostMap.get(key).version(), racerCandidate));
        });

        assertFalse(store.putHostIfVersionMatches(key, slowerCandidate, baseBeforeRace.getVersion()),
                "Atomic version mismatch between map.get and map.replace must fail closed");

        HostSecurityRecord preserved = store.getHost(key);
        assertEquals(56.0f, preserved.getTrustScore(), 0.001f);
        assertTrue(preserved.hasAppliedMutation("pred:62:B0:8D:3B:57:B3|NONE|pred-interleaved-racer"));
        assertFalse(preserved.hasAppliedMutation("pred:62:B0:8D:3B:57:B3|NONE|pred-interleaved-loser"));

        // Retry after race succeeds on latest version
        HostSecurityRecord finalRetry = applyFencedMarker(preserved, "pred-interleaved-retry", 103L, 4L, 58.0f, true);
        assertTrue(store.putHostIfVersionMatches(key, finalRetry, preserved.getVersion()));
        assertEquals(58.0f, store.getHost(key).getTrustScore(), 0.001f);
        assertEquals(4, store.getHost(key).countRetainedPredictionMarkers());
    }
}

