package org.sdnsentinel.security.impl;

import com.esotericsoftware.kryo.Kryo;
import com.esotericsoftware.kryo.KryoException;
import com.esotericsoftware.kryo.Registration;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.onlab.util.KryoNamespace;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AttackRecord;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.HostStatistics;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.model.StateTransition;
import org.sdnsentinel.security.util.SecurityKryoNamespace;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.Iterator;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * CT-01 Baseline Verification Suite (Pre-Migration Step 1 & Step 2).
 *
 * <p>Validates golden V2+WP1.2 and V3 binary fixtures and {@code fixture_manifest.json}
 * integrity, confirms V3 golden fixtures deserialize cleanly under unmodified V3 schemas
 * (Kryo and Java serialization), and documents unmodified V3 cross-schema incompatibility
 * against V2 bytes before any Step 3 schema widening or migration code is implemented.
 */
public class HostRecordMigrationCompatibilityTest {

    private static final String FIXTURES_DIR = "/fixtures/";
    private static final String MANIFEST_RESOURCE = FIXTURES_DIR + "fixture_manifest.json";
    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    public void ct01_manifestChecksumsAndBase64FixturesMatchCapturedArtifacts() throws Exception {
        JsonNode manifest = loadManifest();

        assertEquals("1.0", manifest.path("manifestVersion").asText());
        assertEquals("CT-01", manifest.path("capturedForTest").asText());
        assertEquals("2.7.0", manifest.path("runtime").path("onosVersion").asText());
        assertEquals("4.0.1", manifest.path("runtime").path("kryoBundleVersion").asText());

        JsonNode sourceChecksums = manifest.path("sourceChecksums");
        assertEquals(64, sourceChecksums.path("v2HostSecurityRecord").path("sha256").asText().length());
        assertEquals(64, sourceChecksums.path("v2SecurityKryoNamespace").path("sha256").asText().length());
        assertEquals(64, sourceChecksums.path("v3HostSecurityRecord").path("sha256").asText().length());
        assertEquals(64, sourceChecksums.path("v3SecurityKryoNamespace").path("sha256").asText().length());

        JsonNode fixtures = manifest.path("fixtures");
        verifyFixturePair(fixtures.path("v2").path("kryo"));
        verifyFixturePair(fixtures.path("v2").path("java"));
        verifyFixturePair(fixtures.path("v3").path("kryo"));
        verifyFixturePair(fixtures.path("v3").path("java"));
    }

    @Test
    public void ct01_v3KryoRegistryMatchesCapturedBaselineManifest() throws Exception {
        JsonNode manifest = loadManifest();
        JsonNode v3 = manifest.path("fixtures").path("v3");
        JsonNode kryoMeta = v3.path("kryo");

        KryoNamespace ns = SecurityKryoNamespace.INSTANCE;
        assertEquals(kryoMeta.path("kryoSize").asInt(), ns.size(), "Kryo namespace size mismatch");

        Kryo kryo = ns.create();
        assertEquals(kryoMeta.path("registrationRequired").asBoolean(), kryo.isRegistrationRequired());
        assertEquals(kryoMeta.path("references").asBoolean(), kryo.getReferences());
        assertEquals(
                kryoMeta.path("hostRecordDefaultSerializer").asText(),
                kryo.getDefaultSerializer(HostSecurityRecord.class).getClass().getName());

        JsonNode registrations = v3.path("registrations");
        assertEquals(32, registrations.size(), "Expected 32 explicit V3 class registrations");
        for (JsonNode entry : registrations) {
            int expectedId = entry.path("id").asInt();
            String className = entry.path("class").asText();
            String expectedSerializer = entry.path("serializer").asText();

            Class<?> clazz = Class.forName(className);
            Registration reg = kryo.getRegistration(clazz);
            assertNotNull(reg, "Missing Kryo registration for " + className);
            assertEquals(expectedId, reg.getId(), "Kryo ID mismatch for " + className);
            assertEquals(expectedSerializer, reg.getSerializer().getClass().getName(),
                    "Kryo serializer mismatch for " + className);
        }
    }

    @Test
    public void ct01_v3KryoFixtureReadableUnderUnmodifiedSchema() throws Exception {
        JsonNode manifest = loadManifest();
        JsonNode v3 = manifest.path("fixtures").path("v3");
        byte[] binBytes = verifyFixturePair(v3.path("kryo"));
        byte[] b64Decoded = decodeB64Fixture(v3.path("kryo").path("b64File").asText());

        HostSecurityRecord fromBin = SecurityKryoNamespace.INSTANCE.deserialize(binBytes);
        HostSecurityRecord fromB64 = SecurityKryoNamespace.INSTANCE.deserialize(b64Decoded);

        assertNotNull(fromBin);
        assertEquals(fromBin, fromB64);
        assertV3ExpectedPayload(fromBin, v3.path("expectedPayload"));
        assertV3ExpectedPayload(fromB64, v3.path("expectedPayload"));
    }

    @Test
    public void ct01_v3JavaFixtureReadableUnderUnmodifiedSchema() throws Exception {
        JsonNode manifest = loadManifest();
        JsonNode v3 = manifest.path("fixtures").path("v3");
        byte[] kryoBytes = verifyFixturePair(v3.path("kryo"));
        byte[] javaBinBytes = verifyFixturePair(v3.path("java"));
        byte[] javaB64Decoded = decodeB64Fixture(v3.path("java").path("b64File").asText());

        HostSecurityRecord kryoRecord = SecurityKryoNamespace.INSTANCE.deserialize(kryoBytes);
        HostSecurityRecord javaFromBin = deserializeJava(javaBinBytes);
        HostSecurityRecord javaFromB64 = deserializeJava(javaB64Decoded);

        assertV3ExpectedPayload(javaFromBin, v3.path("expectedPayload"));
        assertV3ExpectedPayload(javaFromB64, v3.path("expectedPayload"));
        assertEquals(javaFromBin, javaFromB64);
        assertEquals(kryoRecord, javaFromBin);
        assertEquals(kryoRecord.getStatistics(), javaFromBin.getStatistics());
    }

    @Test
    public void ct01_unmodifiedV3RejectsV2JavaFixtureDueToSerialVersionUidMismatch() throws Exception {
        JsonNode manifest = loadManifest();
        byte[] v2JavaBytes = verifyFixturePair(manifest.path("fixtures").path("v2").path("java"));

        InvalidClassException ex = assertThrows(InvalidClassException.class,
                () -> deserializeJava(v2JavaBytes),
                "Unmodified V3 HostSecurityRecord (serialVersionUID=3L) should reject V2 (serialVersionUID=2L)");
        assertTrue(ex.getMessage().contains("serialVersionUID = 2"), ex.getMessage());
        assertTrue(ex.getMessage().contains("serialVersionUID = 3"), ex.getMessage());
    }

    @Test
    public void ct01_unmodifiedV3FailsDirectKryoReadOfV2FixtureDueToAddedV3Fields() throws Exception {
        JsonNode manifest = loadManifest();
        byte[] v2KryoBytes = verifyFixturePair(manifest.path("fixtures").path("v2").path("kryo"));

        KryoException ex = assertThrows(KryoException.class,
                () -> SecurityKryoNamespace.INSTANCE.deserialize(v2KryoBytes),
                "Unmodified V3 FieldSerializer should fail when directly decoding V2 Kryo stream lacking V3 fields");
        assertTrue(ex.getMessage() != null && ex.getMessage().contains("appliedMutations"), ex.getMessage());
    }

    private static JsonNode loadManifest() throws IOException {
        try (InputStream is = HostRecordMigrationCompatibilityTest.class.getResourceAsStream(MANIFEST_RESOURCE)) {
            assertNotNull(is, "Missing manifest resource: " + MANIFEST_RESOURCE);
            return MAPPER.readTree(is);
        }
    }

    private static byte[] readResourceBytes(String fileName) throws IOException {
        String path = FIXTURES_DIR + fileName;
        try (InputStream is = HostRecordMigrationCompatibilityTest.class.getResourceAsStream(path)) {
            assertNotNull(is, "Missing fixture resource: " + path);
            return is.readAllBytes();
        }
    }

    private static byte[] decodeB64Fixture(String b64File) throws IOException {
        String raw = new String(readResourceBytes(b64File), StandardCharsets.UTF_8).trim();
        return Base64.getDecoder().decode(raw);
    }

    private static byte[] verifyFixturePair(JsonNode meta) throws Exception {
        String binFile = meta.path("binFile").asText();
        String b64File = meta.path("b64File").asText();
        byte[] binBytes = readResourceBytes(binFile);
        byte[] b64TextBytes = readResourceBytes(b64File);
        byte[] b64Decoded = Base64.getDecoder().decode(new String(b64TextBytes, StandardCharsets.UTF_8).trim());

        assertEquals(meta.path("bytesLength").asInt(), binBytes.length, "Length mismatch for " + binFile);
        assertEquals(meta.path("binSha256").asText(), sha256Hex(binBytes), "SHA-256 mismatch for " + binFile);
        assertEquals(meta.path("b64Sha256").asText(), sha256Hex(b64TextBytes), "SHA-256 mismatch for " + b64File);
        assertArrayEquals(binBytes, b64Decoded, ".bin and decoded .b64 differ for " + binFile);
        return binBytes;
    }

    private static HostSecurityRecord deserializeJava(byte[] bytes) throws IOException, ClassNotFoundException {
        try (ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(bytes))) {
            return (HostSecurityRecord) ois.readObject();
        }
    }

    private static void assertV3ExpectedPayload(HostSecurityRecord record, JsonNode expected) {
        assertEquals(expected.path("mac").asText(), record.getMac());
        assertEquals(expected.path("ip").asText(), record.getIp());
        assertEquals(expected.path("firstSeen").asLong(), record.getFirstSeen());
        assertEquals(expected.path("recordVersion").asLong(), record.getVersion());
        assertEquals(expected.path("policyVersion").asInt(), record.getPolicyVersion());
        assertEquals(expected.path("schemaVersion").asInt(), record.getSchemaVersion());
        assertEquals((float) expected.path("trustScore").asDouble(), record.getTrustScore(), 0.0001f);
        assertEquals((float) expected.path("behaviourScore").asDouble(), record.getBehaviourScore(), 0.0001f);
        assertEquals((float) expected.path("riskScore").asDouble(), record.getRiskScore(), 0.0001f);
        assertEquals(SecurityState.valueOf(expected.path("currentState").asText()), record.getCurrentState());
        assertEquals(expected.path("assignedPolicyId").asText(), record.getAssignedPolicyId());

        Policy policy = record.getCurrentPolicy();
        assertNotNull(policy);
        assertEquals(expected.path("assignedPolicyId").asText(), policy.getPolicyId());
        assertEquals(expected.path("policyVersion").asInt(), policy.getVersion());
        assertEquals(SecurityState.RATE_LIMITED, policy.getTargetState());
        assertEquals(ActionProfile.RATE_LIMIT_MEDIUM, policy.getActionProfile());
        assertEquals(MeterProfile.MEDIUM, policy.getMeterProfile());

        assertEquals(expected.path("highestFencingToken").asLong(), record.getHighestFencingToken());
        assertEquals(expected.path("fencingWorkerId").asText(), record.getFencingWorkerId());
        String corrId = expected.path("appliedMutationCorrelationId").asText();
        assertTrue(record.hasAppliedMutation(corrId));
        assertEquals(expected.path("appliedMutationPayload").asText(),
                new String(record.getMutationPayload(corrId), StandardCharsets.UTF_8));
        assertNotNull(record.getPayloadHash(corrId));

        assertEquals(expected.path("stateHistorySize").asInt(), record.getStateHistory().size());
        StateTransition transition = record.getStateHistory().get(0);
        assertEquals(expected.path("transitionId").asText(), transition.getTransactionId());
        assertEquals(expected.path("policyVersion").asInt(), transition.getPolicyVersion());

        assertEquals(expected.path("historicalAttacksSize").asInt(), record.getHistoricalAttacks().size());
        AttackRecord attack = record.getHistoricalAttacks().get(0);
        assertEquals(expected.path("attackType").asText(), attack.getAttackType());

        HostStatistics stats = record.getStatistics();
        assertNotNull(stats);
        assertEquals(expected.path("packetsSent").asLong(), stats.getTotalPacketsSent());
        assertEquals(expected.path("packetsReceived").asLong(), stats.getTotalPacketsReceived());
        assertEquals(expected.path("bytesSent").asLong(), stats.getTotalBytesSent());
        assertEquals(expected.path("bytesReceived").asLong(), stats.getTotalBytesReceived());
        assertEquals(expected.path("enforcementActionsCount").asInt(), stats.getEnforcementActionsCount());
        assertEquals(expected.path("violationsCount").asInt(), stats.getViolationsCount());

        Map<String, Integer> hist = stats.getProtocolHistogram();
        JsonNode expectedHist = expected.path("statisticsProtocolHistogram");
        assertEquals(expectedHist.size(), hist.size());
        Iterator<String> fieldNames = expectedHist.fieldNames();
        while (fieldNames.hasNext()) {
            String proto = fieldNames.next();
            assertEquals(expectedHist.path(proto).asInt(), hist.get(proto));
        }
        assertTrue(record.getProtocolHistogram().isEmpty());
    }

    private static String sha256Hex(byte[] bytes) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
        StringBuilder sb = new StringBuilder(digest.length * 2);
        for (byte b : digest) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }
}

