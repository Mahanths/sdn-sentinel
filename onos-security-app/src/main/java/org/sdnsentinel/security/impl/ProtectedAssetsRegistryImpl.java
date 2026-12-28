package org.sdnsentinel.security.impl;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.onosproject.cluster.ClusterService;
import org.onosproject.cluster.ControllerNode;
import org.onosproject.cluster.NodeId;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.model.AssetType;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.RegistryState;
import org.sdnsentinel.security.model.ReloadResult;
import org.sdnsentinel.security.service.HealthService;
import org.sdnsentinel.security.service.ProtectedAssetsRegistryService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.FileInputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Implementation of {@link ProtectedAssetsRegistryService} and {@link HealthService}.
 * Enforces strict Declarative Service SINGLETON scope and transactional all-or-nothing
 * configuration loading from {@code protected-assets.json}.
 */
@Component(
    immediate = true,
    service = {ProtectedAssetsRegistryService.class, HealthService.class}
)
public class ProtectedAssetsRegistryImpl implements ProtectedAssetsRegistryService, HealthService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected SecurityStoreService securityStoreService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected ClusterService clusterService;

    private final AtomicReference<RegistryState> registryState = new AtomicReference<>(RegistryState.NOT_INITIALIZED);
    private final ObjectMapper objectMapper = new ObjectMapper();

    private static final String DEFAULT_CONFIG_FILENAME = "protected-assets.json";
    public static final String PROTECTED_GATEWAY_IP = "10.10.10.1";

    private static String normalizeVlan(String vlanId) {
        if (vlanId == null) {
            return "None";
        }
        String trimmed = vlanId.trim();
        if (trimmed.isEmpty() || "NONE".equalsIgnoreCase(trimmed) || "-1".equals(trimmed) || "*".equals(trimmed)) {
            return "None";
        }
        return trimmed;
    }

    private static boolean isUntaggedOrWildcardVlan(String vlanId) {
        String norm = normalizeVlan(vlanId);
        return "None".equalsIgnoreCase(norm) || "*".equals(norm);
    }

    @Activate
    public void activate() {
        log.info("Starting ProtectedAssetsRegistryImpl (ServiceScope.SINGLETON)...");
        try {
            // Perform initial transactional reload
            ReloadResult initialReload = reloadFromConfiguration();
            log.info("ProtectedAssetsRegistry activated with state: {}, loaded assets: {}",
                     registryState.get(), initialReload.getLoadedAssets());
        } catch (Exception e) {
            log.error("Failed to initialize ProtectedAssetsRegistryImpl", e);
            registryState.set(RegistryState.FAILED);
        }
    }

    @Deactivate
    public void deactivate() {
        log.info("Deactivating ProtectedAssetsRegistryImpl...");
    }

    @Override
    public void registerAsset(ProtectedAsset asset) {
        if (asset == null || asset.getAssetId() == null || securityStoreService == null) {
            log.warn("Attempted to register null asset or asset with null ID");
            return;
        }
        securityStoreService.putProtectedAsset(asset);
        log.debug("Registered protected asset: {}", asset.getAssetId());
    }

    @Override
    public boolean removeAsset(String assetId) {
        if (assetId == null || securityStoreService == null) return false;
        ProtectedAsset removed = securityStoreService.removeProtectedAsset(assetId);
        if (removed != null) {
            log.info("Removed protected asset: {}", assetId);
            return true;
        }
        return false;
    }

    @Override
    public ProtectedAsset getAsset(String assetId) {
        if (assetId == null || securityStoreService == null) return null;
        return securityStoreService.getProtectedAsset(assetId);
    }

    @Override
    public ProtectedAsset getAssetByMac(String macAddress, String vlanId) {
        if (macAddress == null || securityStoreService == null) return null;
        String normalizedMac = macAddress.trim().toUpperCase();
        if (normalizedMac.isEmpty()) return null;
        String normalizedReqVlan = normalizeVlan(vlanId);
        boolean reqIsWildcard = isUntaggedOrWildcardVlan(normalizedReqVlan);

        ProtectedAsset wildcardFallback = null;
        for (ProtectedAsset asset : securityStoreService.getAllProtectedAssets()) {
            if (asset == null || asset.getMacAddress() == null) {
                continue;
            }
            if (!normalizedMac.equalsIgnoreCase(asset.getMacAddress().trim())) {
                continue;
            }
            String assetVlan = normalizeVlan(asset.getVlanId());
            if (normalizedReqVlan.equalsIgnoreCase(assetVlan)) {
                return asset;
            }
            if (isUntaggedOrWildcardVlan(assetVlan)
                    || reqIsWildcard
                    || asset.getType() == AssetType.GATEWAY_MAC) {
                wildcardFallback = asset;
            }
        }
        return wildcardFallback;
    }

    @Override
    public boolean isProtected(String macAddress, String vlanId) {
        return getAssetByMac(macAddress, vlanId) != null;
    }

    @Override
    public boolean isProtectedIp(String ipAddress) {
        if (ipAddress == null) return false;
        String trimmedIp = ipAddress.trim();
        if (trimmedIp.isEmpty() || "Unknown".equalsIgnoreCase(trimmedIp)) {
            return false;
        }
        if (PROTECTED_GATEWAY_IP.equals(trimmedIp)) {
            return true;
        }
        if (securityStoreService == null) return false;
        for (ProtectedAsset asset : securityStoreService.getAllProtectedAssets()) {
            if (asset != null && asset.getIpAddress() != null && trimmedIp.equals(asset.getIpAddress().trim())) {
                return true;
            }
        }
        return false;
    }

    @Override
    public Set<ProtectedAsset> getAssetsByType(AssetType type) {
        if (type == null || securityStoreService == null) return Collections.emptySet();
        Set<ProtectedAsset> result = new HashSet<>();
        for (ProtectedAsset asset : securityStoreService.getAllProtectedAssets()) {
            if (asset != null && asset.getType() == type) {
                result.add(asset);
            }
        }
        return result;
    }

    @Override
    public Set<ProtectedAsset> getAllAssets() {
        if (securityStoreService == null) return Collections.emptySet();
        Set<ProtectedAsset> result = new HashSet<>(securityStoreService.getAllProtectedAssets());
        return Collections.unmodifiableSet(result);
    }

    @Override
    public ReloadResult reloadFromConfiguration() {
        long startTime = System.currentTimeMillis();
        registryState.set(RegistryState.LOADING);

        List<String> errors = new ArrayList<>();
        List<String> warnings = new ArrayList<>();

        // Locate configuration file or input stream
        InputStream configStream = locateConfigurationStream(warnings);
        if (configStream == null) {
            String err = "Configuration file protected-assets.json not found in ${karaf.etc} or classpath resources.";
            log.warn(err);
            errors.add(err);
            registryState.set(RegistryState.FAILED);
            return ReloadResult.failure(errors, System.currentTimeMillis() - startTime);
        }

        try {
            ReloadResult result = reloadFromJsonStream(configStream, startTime);
            configStream.close();
            return result;
        } catch (Exception e) {
            String err = "Exception reading protected-assets.json: " + e.getMessage();
            log.error(err, e);
            errors.add(err);
            registryState.set(RegistryState.FAILED);
            return ReloadResult.failure(errors, System.currentTimeMillis() - startTime);
        }
    }

    /**
     * Executes transactional fail-fast reload from any JSON input stream or raw JSON string test.
     */
    public ReloadResult reloadFromJsonStream(InputStream configStream, long startTime) throws Exception {
        List<String> errors = new ArrayList<>();
        List<String> warnings = new ArrayList<>();

        JsonNode rootNode = objectMapper.readTree(configStream);
        if (rootNode == null || !rootNode.isObject()) {
            errors.add("Malformed JSON: root must be a JSON object");
            registryState.set(RegistryState.FAILED);
            return ReloadResult.failure(errors, System.currentTimeMillis() - startTime);
        }

        // 1. Strict Schema Version Check (version = 1)
        if (!rootNode.has("version") || !rootNode.get("version").isInt()) {
            errors.add("Schema version mismatch: missing integer 'version' field in protected-assets.json");
            registryState.set(RegistryState.FAILED);
            return ReloadResult.failure(errors, System.currentTimeMillis() - startTime);
        }
        int version = rootNode.get("version").asInt();
        if (version != 1) {
            errors.add("Schema version mismatch: expected version 1 but found " + version + ". Aborting reload fail-fast.");
            log.error("Rejected configuration due to version mismatch (found: {}, required: 1)", version);
            registryState.set(RegistryState.FAILED);
            return ReloadResult.failure(errors, System.currentTimeMillis() - startTime);
        }

        JsonNode assetsNode = rootNode.get("assets");
        if (assetsNode == null || !assetsNode.isArray()) {
            errors.add("Missing or invalid 'assets' JSON array in configuration");
            registryState.set(RegistryState.FAILED);
            return ReloadResult.failure(errors, System.currentTimeMillis() - startTime);
        }

        // 2. Validate all entries and build candidate map inside staging memory
        Map<String, ProtectedAsset> candidateMap = new HashMap<>();
        Set<String> macVlanDedupeSet = new HashSet<>();

        for (int i = 0; i < assetsNode.size(); i++) {
            JsonNode item = assetsNode.get(i);
            if (item == null || !item.hasNonNull("assetId")) {
                errors.add("Asset index " + i + " is missing required 'assetId' property");
                continue;
            }
            String assetId = item.get("assetId").asText().trim();
            if (candidateMap.containsKey(assetId)) {
                errors.add("Duplicate assetId encountered: '" + assetId + "'");
                continue;
            }

            AssetType type = AssetType.GATEWAY_MAC;
            if (item.hasNonNull("type")) {
                try {
                    type = AssetType.valueOf(item.get("type").asText().toUpperCase());
                } catch (IllegalArgumentException ex) {
                    errors.add("Asset '" + assetId + "' has invalid AssetType: " + item.get("type").asText());
                    continue;
                }
            }

            String mac = item.hasNonNull("macAddress") ? item.get("macAddress").asText().toUpperCase() : null;
            String ip = item.hasNonNull("ipAddress") ? item.get("ipAddress").asText() : null;
            String vlan = item.hasNonNull("vlanId") ? item.get("vlanId").asText().trim() : "VLAN-1";
            boolean immutable = !item.has("immutable") || item.get("immutable").asBoolean(true);
            String policyId = item.hasNonNull("policyId") ? item.get("policyId").asText().trim() : "POLICY_INFRA_TRUSTED";
            String description = item.hasNonNull("description") ? item.get("description").asText() : "";

            if (mac != null) {
                String dedupeKey = mac + "|" + vlan;
                if (macVlanDedupeSet.contains(dedupeKey)) {
                    errors.add("Duplicate MAC/VLAN combination encountered for asset '" + assetId + "': " + dedupeKey);
                    continue;
                }
                macVlanDedupeSet.add(dedupeKey);
            }

            ProtectedAsset asset = ProtectedAsset.builder()
                    .assetId(assetId)
                    .type(type)
                    .macAddress(mac)
                    .ipAddress(ip)
                    .vlanId(vlan)
                    .immutable(immutable)
                    .policyId(policyId)
                    .description(description)
                    .build();
            candidateMap.put(assetId, asset);
        }

        // 3. Fail-fast check: if any errors occurred, abort immediately
        if (!errors.isEmpty()) {
            log.error("Aborting configuration reload due to validation errors: {}", errors);
            registryState.set(RegistryState.FAILED);
            return ReloadResult.failure(errors, System.currentTimeMillis() - startTime);
        }

        // 4. Atomic storage swap via SecurityStoreService
        if (securityStoreService != null) {
            securityStoreService.clearAndPutProtectedAssets(candidateMap);
        }

        registryState.set(RegistryState.READY);
        long duration = System.currentTimeMillis() - startTime;
        log.info("Successfully completed atomic configuration reload. Loaded {} assets in {} ms.",
                 candidateMap.size(), duration);
        return ReloadResult.success(candidateMap.size(), warnings, duration);
    }

    private InputStream locateConfigurationStream(List<String> warnings) {
        // First check karaf.etc system property
        String karafEtc = System.getProperty("karaf.etc");
        if (karafEtc != null) {
            File etcFile = new File(karafEtc, DEFAULT_CONFIG_FILENAME);
            if (etcFile.exists() && etcFile.canRead()) {
                try {
                    return new FileInputStream(etcFile);
                } catch (Exception e) {
                    warnings.add("Failed to read " + etcFile.getAbsolutePath() + ": " + e.getMessage());
                }
            }
        }

        // Check local development path or karaf etc relative path
        File localEtcFile = new File("etc/" + DEFAULT_CONFIG_FILENAME);
        if (localEtcFile.exists() && localEtcFile.canRead()) {
            try {
                return new FileInputStream(localEtcFile);
            } catch (Exception e) {
                warnings.add("Failed to read " + localEtcFile.getAbsolutePath() + ": " + e.getMessage());
            }
        }

        // Check source tree fallback path during mvn tests
        File srcFile = new File("/home/mahanth-s/sdnproject/onos-security-app/src/main/resources/" + DEFAULT_CONFIG_FILENAME);
        if (srcFile.exists() && srcFile.canRead()) {
            try {
                return new FileInputStream(srcFile);
            } catch (Exception e) {
                warnings.add("Failed to read " + srcFile.getAbsolutePath() + ": " + e.getMessage());
            }
        }

        // Finally check bundle classpath resource
        return getClass().getClassLoader().getResourceAsStream(DEFAULT_CONFIG_FILENAME);
    }

    @Override
    public RegistryState getRegistryState() {
        return registryState.get();
    }

    // ==========================================
    // HealthService Implementation
    // ==========================================

    @Override
    public boolean isStorageHealthy() {
        boolean storeHealthy = securityStoreService != null &&
                (!(securityStoreService instanceof HealthService) || ((HealthService) securityStoreService).isStorageHealthy());
        return storeHealthy && registryState.get() == RegistryState.READY;
    }

    @Override
    public boolean isMapsReady() {
        return securityStoreService != null &&
                (!(securityStoreService instanceof HealthService) || ((HealthService) securityStoreService).isMapsReady());
    }

    @Override
    public boolean isSerializerReady() {
        return securityStoreService != null &&
                (!(securityStoreService instanceof HealthService) || ((HealthService) securityStoreService).isSerializerReady());
    }

    @Override
    public boolean isClusterReady() {
        return clusterService != null && clusterService.getNodes() != null && !clusterService.getNodes().isEmpty();
    }

    @Override
    public String getSerializerVersion() {
        return "SDN-Sentinel-v1 (ProtectedAssetsRegistry)";
    }

    @Override
    public String getStoreVersion() {
        return "v2.2-Checkpoint2C-Phase1";
    }

    @Override
    public String getStorageBackend() {
        return "Atomix ConsistentMap (sdn-sentinel-protected-assets)";
    }

    @Override
    public int getClusterNodeCount() {
        return clusterService != null && clusterService.getNodes() != null ? clusterService.getNodes().size() : 1;
    }

    @Override
    public String getCurrentNodeId() {
        if (clusterService != null && clusterService.getLocalNode() != null) {
            return clusterService.getLocalNode().id().toString();
        }
        return "local";
    }

    @Override
    public String getLeaderStatus() {
        return "STANDALONE";
    }

    public int getHostCount() {
        return securityStoreService != null ? securityStoreService.getAllProtectedAssets().size() : 0;
    }

    public int getPolicyCount() {
        return securityStoreService != null ? securityStoreService.getPolicyCount() : 0;
    }

    @Override
    public String getHealthReport() {
        StringBuilder sb = new StringBuilder();
        sb.append("=== SDN Sentinel Protected Assets Registry Health Report ===\n");
        sb.append("Registry State:  ").append(getRegistryState()).append("\n");
        sb.append("Assets Loaded:   ").append(getHostCount()).append("\n");
        sb.append("Storage Healthy: ").append(isStorageHealthy()).append("\n");
        sb.append("Maps Ready:      ").append(isMapsReady()).append("\n");
        sb.append("Serializer:      ").append(getSerializerVersion()).append("\n");
        sb.append("============================================================");
        return sb.toString();
    }

    @Override
    public String runAcceptanceTests() {
        StringBuilder sb = new StringBuilder();
        sb.append("=== Executing Checkpoint 2C Phase 1 Acceptance Test Suite ===\n");
        boolean allPassed = true;

        // Test 2C-1: Register & Lookup Asset
        try {
            ProtectedAsset testAsset = ProtectedAsset.builder()
                    .assetId("TEST-SYS-01")
                    .type(AssetType.INFRA_SWITCH)
                    .macAddress("AA:BB:CC:DD:EE:01")
                    .ipAddress("192.168.100.1")
                    .vlanId("VLAN-100")
                    .build();
            registerAsset(testAsset);

            ProtectedAsset retrieved = getAsset("TEST-SYS-01");
            ProtectedAsset byMac = getAssetByMac("AA:BB:CC:DD:EE:01", "VLAN-100");
            boolean protectedCheck = isProtected("AA:BB:CC:DD:EE:01", "VLAN-100");

            if (retrieved != null && byMac != null && protectedCheck && retrieved.equals(testAsset)) {
                sb.append("[PASS] Test 2C-1: Asset Registration & MAC/VLAN Lookup\n");
            } else {
                sb.append("[FAIL] Test 2C-1: Asset Registration & MAC/VLAN Lookup failed verification\n");
                allPassed = false;
            }
        } catch (Exception e) {
            sb.append("[FAIL] Test 2C-1: Exception during registration test: ").append(e.getMessage()).append("\n");
            allPassed = false;
        }

        // Test 2C-2: Remove Asset
        try {
            boolean removed = removeAsset("TEST-SYS-01");
            ProtectedAsset afterRemove = getAsset("TEST-SYS-01");
            if (removed && afterRemove == null) {
                sb.append("[PASS] Test 2C-2: Asset Removal & Cleanup\n");
            } else {
                sb.append("[FAIL] Test 2C-2: Asset Removal failed\n");
                allPassed = false;
            }
        } catch (Exception e) {
            sb.append("[FAIL] Test 2C-2: Exception during removal test: ").append(e.getMessage()).append("\n");
            allPassed = false;
        }

        // Test 2C-3: Fail-fast Schema Version Rejection (version != 1)
        try {
            String invalidJson = "{\"version\": 2, \"assets\": [{\"assetId\": \"INVALID-01\"}]}";
            InputStream invalidStream = new java.io.ByteArrayInputStream(invalidJson.getBytes());
            ReloadResult failResult = reloadFromJsonStream(invalidStream, System.currentTimeMillis());

            if (!failResult.isSuccess() && failResult.getState() == RegistryState.FAILED &&
                !failResult.getWarnings().isEmpty()) {
                sb.append("[PASS] Test 2C-3: Fail-Fast Schema Version != 1 Rejection Verification\n");
            } else {
                sb.append("[FAIL] Test 2C-3: Loader failed to reject version != 1 (state=" + failResult.getState() + ")\n");
                allPassed = false;
            }
            // Restore state
            registryState.set(RegistryState.READY);
        } catch (Exception e) {
            sb.append("[FAIL] Test 2C-3: Exception during schema validation test: ").append(e.getMessage()).append("\n");
            allPassed = false;
        }

        sb.append("=== Checkpoint 2C Phase 1 Acceptance Test Suite Result: ")
          .append(allPassed ? "PASSED" : "FAILED").append(" ===");
        return sb.toString();
    }
}
