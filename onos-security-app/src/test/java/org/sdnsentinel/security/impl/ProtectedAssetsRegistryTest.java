package org.sdnsentinel.security.impl;

import org.junit.Before;
import org.junit.Test;
import org.onosproject.cluster.ClusterService;
import org.onosproject.cluster.ControllerNode;
import org.sdnsentinel.security.model.AssetType;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.RegistryState;
import org.sdnsentinel.security.model.ReloadResult;
import org.sdnsentinel.security.service.SecurityStoreService;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Verification test suite for Checkpoint 2C Phase 1 (`ProtectedAssetsRegistryImpl`).
 * Verifies fail-fast schema validation (`version = 1`), atomic map swapping, and acceptance tests.
 * Uses robust Java Dynamic Proxies to simulate ONOS ConsistentMap and StorageService without interface coupling.
 */
public class ProtectedAssetsRegistryTest {

    private ProtectedAssetsRegistryImpl registry;
    private Map<String, ProtectedAsset> backingMap;
    private AtomicLong versionCounter;

    @Before
    public void setUp() {
        registry = new ProtectedAssetsRegistryImpl();
        backingMap = new ConcurrentHashMap<>();
        versionCounter = new AtomicLong(1);

        registry.securityStoreService = createSecurityStoreServiceProxy();
        registry.clusterService = createClusterServiceProxy();
        registry.activate();
    }

    @Test
    public void testInitialLoadFromDefaultConfig() {
        assertEquals(RegistryState.READY, registry.getRegistryState());
        assertTrue(registry.getHostCount() >= 4); // GATEWAY-01, DHCP-SRV-01, DNS-SRV-01, CONTROLLER-IFACE
        ProtectedAsset gw = registry.getAsset("GATEWAY-01");
        assertNotNull(gw);
        assertEquals(AssetType.GATEWAY_MAC, gw.getType());
        assertEquals("6E:8C:20:2A:6F:11", gw.getMacAddress());
        assertEquals("10.10.10.1", gw.getIpAddress());
        assertTrue(registry.isProtected("6e:8c:20:2a:6f:11", "None"));
        assertTrue("Gateway protection must span VLAN-1 when registered with None", registry.isProtected("6E:8C:20:2A:6F:11", "VLAN-1"));
        assertTrue(registry.isProtectedIp("10.10.10.1"));
    }

    @Test
    public void testAcceptanceSuiteExecution() {
        String report = registry.runAcceptanceTests();
        System.out.println("=== Acceptance Suite Report ===");
        System.out.println(report);
        assertTrue("Acceptance test suite must pass", report.contains("Result: PASSED"));
    }

    @Test
    public void testFailFastVersionMismatch() throws Exception {
        String invalidJson = "{\n" +
                "  \"version\": 2,\n" +
                "  \"assets\": [\n" +
                "    { \"assetId\": \"BAD-ASSET\", \"type\": \"GATEWAY_MAC\", \"macAddress\": \"AA:AA:AA:AA:AA:AA\" }\n" +
                "  ]\n" +
                "}";
        InputStream stream = new ByteArrayInputStream(invalidJson.getBytes());
        ReloadResult result = registry.reloadFromJsonStream(stream, System.currentTimeMillis());

        assertFalse(result.isSuccess());
        assertEquals(RegistryState.FAILED, result.getState());
        assertTrue(result.getWarnings().get(0).contains("Schema version mismatch"));

        // Verify existing assets were preserved (no partial loading or erasure)
        assertNotNull(registry.getAsset("GATEWAY-01"));
    }

    @Test
    public void testDuplicateAssetIdOrMacVlanRejection() throws Exception {
        String dupJson = "{\n" +
                "  \"version\": 1,\n" +
                "  \"assets\": [\n" +
                "    { \"assetId\": \"A1\", \"type\": \"GATEWAY_MAC\", \"macAddress\": \"00:11:22:33:44:55\", \"vlanId\": \"VLAN-1\" },\n" +
                "    { \"assetId\": \"A2\", \"type\": \"GATEWAY_MAC\", \"macAddress\": \"00:11:22:33:44:55\", \"vlanId\": \"VLAN-1\" }\n" +
                "  ]\n" +
                "}";
        InputStream stream = new ByteArrayInputStream(dupJson.getBytes());
        ReloadResult result = registry.reloadFromJsonStream(stream, System.currentTimeMillis());

        assertFalse(result.isSuccess());
        assertEquals(RegistryState.FAILED, result.getState());
        assertTrue(result.getWarnings().stream().anyMatch(w -> w.contains("Duplicate MAC/VLAN")));
    }

    // ==========================================
    // Dynamic Proxies for ONOS Storage/Cluster
    // ==========================================

    @SuppressWarnings("unchecked")
    private SecurityStoreService createSecurityStoreServiceProxy() {
        return (SecurityStoreService) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[]{SecurityStoreService.class},
                (proxy, method, args) -> {
                    String name = method.getName();
                    switch (name) {
                        case "putProtectedAsset": {
                            ProtectedAsset val = (ProtectedAsset) args[0];
                            if (val != null && val.getAssetId() != null) {
                                backingMap.put(val.getAssetId(), val);
                            }
                            return null;
                        }
                        case "removeProtectedAsset": {
                            String key = (String) args[0];
                            return key != null ? backingMap.remove(key) : null;
                        }
                        case "getProtectedAsset": {
                            String key = (String) args[0];
                            return key != null ? backingMap.get(key) : null;
                        }
                        case "getAllProtectedAssets": {
                            return new ArrayList<>(backingMap.values());
                        }
                        case "clearAndPutProtectedAssets": {
                            backingMap.clear();
                            Map<String, ProtectedAsset> newAssets = (Map<String, ProtectedAsset>) args[0];
                            if (newAssets != null) {
                                backingMap.putAll(newAssets);
                            }
                            return null;
                        }
                        case "isStorageHealthy":
                        case "isMapsReady":
                        case "isSerializerReady":
                            return true;
                        case "getPolicyCount":
                            return 0;
                        default:
                            return null;
                    }
                }
        );
    }

    private ClusterService createClusterServiceProxy() {
        return (ClusterService) Proxy.newProxyInstance(
                getClass().getClassLoader(),
                new Class<?>[]{ClusterService.class},
                (proxy, method, args) -> {
                    if ("getNodes".equals(method.getName())) {
                        return Collections.singleton(null);
                    }
                    if ("getLocalNode".equals(method.getName())) {
                        return null;
                    }
                    return null;
                }
        );
    }
}
