package org.sdnsentinel.security.model;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.*;

/**
 * Binary TLV serializer implementing the SS-CANON-V1 canonical specification.
 * Serializes all 42 fields of HostSecurityRecord into a deterministic, platform-independent byte vector.
 * Computes deterministic SHA-256 manifests with unsigned byte-ordered digests.
 */
public final class CanonicalManifestEncoder {

    private static final byte[] MAGIC_HEADER = new byte[]{'S', 'S', 'C', 'A', 0, 1, 0, 0};

    private CanonicalManifestEncoder() {
        // Prevent instantiation
    }

    public static byte[] encodeField(int fieldId, int typeTag, byte[] payload) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeShort(fieldId);
        dos.writeByte(typeTag);
        dos.writeInt(payload != null ? payload.length : 0);
        if (payload != null && payload.length > 0) {
            dos.write(payload);
        }
        dos.flush();
        return baos.toByteArray();
    }

    public static byte[] encodeNull(int fieldId) throws IOException {
        return encodeField(fieldId, 0x00, new byte[0]);
    }

    public static byte[] encodeInt32(int fieldId, Integer val) throws IOException {
        if (val == null) return encodeNull(fieldId);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        new DataOutputStream(baos).writeInt(val);
        return encodeField(fieldId, 0x01, baos.toByteArray());
    }

    public static byte[] encodeInt64(int fieldId, Long val) throws IOException {
        if (val == null) return encodeNull(fieldId);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        new DataOutputStream(baos).writeLong(val);
        return encodeField(fieldId, 0x02, baos.toByteArray());
    }

    public static int floatToCanonBits(Float val) {
        if (val == null) return 0;
        if (Float.isNaN(val)) return 0x7FC00000;
        if (val == 0.0f) return 0x00000000; // Normalizes -0.0f to +0.0f
        return Float.floatToRawIntBits(val);
    }

    public static byte[] encodeFloat32(int fieldId, Float val) throws IOException {
        if (val == null) return encodeNull(fieldId);
        int bits = floatToCanonBits(val);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        new DataOutputStream(baos).writeInt(bits);
        return encodeField(fieldId, 0x03, baos.toByteArray());
    }

    public static byte[] encodeString(int fieldId, String val) throws IOException {
        if (val == null) return encodeNull(fieldId);
        byte[] bytes = val.getBytes(StandardCharsets.UTF_8);
        return encodeField(fieldId, 0x04, bytes);
    }

    public static byte[] encodeEnum(int fieldId, String val) throws IOException {
        if (val == null) return encodeNull(fieldId);
        byte[] bytes = val.getBytes(StandardCharsets.UTF_8);
        return encodeField(fieldId, 0x05, bytes);
    }

    public static byte[] encodeHostKey(int fieldId, String mac, String vlan) throws IOException {
        if (mac == null || vlan == null) return encodeNull(fieldId);
        byte[] macB = mac.getBytes(StandardCharsets.UTF_8);
        byte[] vlanB = vlan.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeShort(macB.length);
        dos.write(macB);
        dos.writeShort(vlanB.length);
        dos.write(vlanB);
        dos.flush();
        return encodeField(fieldId, 0x06, baos.toByteArray());
    }

    public static byte[] encodeMapStrInt(int fieldId, Map<String, Integer> map) throws IOException {
        if (map == null) return encodeNull(fieldId);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeInt(map.size());

        List<String> sortedKeys = new ArrayList<>(map.keySet());
        sortedKeys.sort((a, b) -> {
            byte[] ab = a.getBytes(StandardCharsets.UTF_8);
            byte[] bb = b.getBytes(StandardCharsets.UTF_8);
            return Arrays.compareUnsigned(ab, bb);
        });

        for (String k : sortedKeys) {
            byte[] kb = k.getBytes(StandardCharsets.UTF_8);
            dos.writeShort(kb.length);
            dos.write(kb);
            dos.writeInt(map.get(k));
        }
        dos.flush();
        return encodeField(fieldId, 0x09, baos.toByteArray());
    }

    public static byte[] encodeSetStr(int fieldId, Set<String> set) throws IOException {
        if (set == null) return encodeNull(fieldId);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeInt(set.size());

        List<String> sortedItems = new ArrayList<>(set);
        sortedItems.sort((a, b) -> {
            byte[] ab = a.getBytes(StandardCharsets.UTF_8);
            byte[] bb = b.getBytes(StandardCharsets.UTF_8);
            return Arrays.compareUnsigned(ab, bb);
        });

        for (String item : sortedItems) {
            byte[] ib = item.getBytes(StandardCharsets.UTF_8);
            dos.writeShort(ib.length);
            dos.write(ib);
        }
        dos.flush();
        return encodeField(fieldId, 0x0A, baos.toByteArray());
    }

    public static byte[] encodeListFloat(int fieldId, List<Float> list) throws IOException {
        if (list == null) return encodeNull(fieldId);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeInt(list.size());
        for (Float f : list) {
            dos.writeInt(floatToCanonBits(f));
        }
        dos.flush();
        return encodeField(fieldId, 0x08, baos.toByteArray());
    }

    public static byte[] encodeListStr(int fieldId, List<String> list) throws IOException {
        if (list == null) return encodeNull(fieldId);
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        DataOutputStream dos = new DataOutputStream(baos);
        dos.writeInt(list.size());
        for (String s : list) {
            byte[] sb = s.getBytes(StandardCharsets.UTF_8);
            dos.writeShort(sb.length);
            dos.write(sb);
        }
        dos.flush();
        return encodeField(fieldId, 0x08, baos.toByteArray());
    }

    /**
     * Serializes a complete HostSecurityRecord into the canonical SS-CANON-V1 binary representation.
     */
    public static byte[] encodeRecord(HostKey key, HostSecurityRecord r) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        baos.write(MAGIC_HEADER);

        String vlan = key != null ? key.getVlanId() : "NONE";
        baos.write(encodeHostKey(0x0000, r.getMac(), vlan));
        baos.write(encodeInt64(0x0001, r.getVersion()));
        baos.write(encodeInt64(0x0002, r.getCreatedAt()));
        baos.write(encodeInt64(0x0003, r.getUpdatedAt()));
        baos.write(encodeInt64(0x0004, r.getLastSeen()));
        baos.write(encodeInt64(0x0005, r.getLastPolicyUpdate()));
        baos.write(encodeInt64(0x0006, r.getLastTrustUpdate()));
        baos.write(encodeInt64(0x0007, r.getLastAttackDetected()));

        baos.write(encodeString(0x0008, r.getMac()));
        baos.write(encodeString(0x0009, r.getIp()));
        baos.write(encodeString(0x000A, r.getManufacturer()));
        baos.write(encodeString(0x000B, r.getDeviceType()));
        baos.write(encodeString(0x000C, r.getRole()));
        baos.write(encodeString(0x000D, r.getSwitchId()));
        baos.write(encodeString(0x000E, r.getPortNumber()));

        baos.write(encodeInt64(0x000F, r.getFirstSeen()));
        baos.write(encodeInt64(0x0010, r.getSessionTime()));
        baos.write(encodeInt32(0x0011, r.getConnectionCount()));

        baos.write(encodeFloat32(0x0012, r.getTrustScore()));
        baos.write(encodeFloat32(0x0013, r.getBehaviourScore()));
        baos.write(encodeFloat32(0x0014, r.getRiskScore()));
        baos.write(encodeFloat32(0x0015, r.getAvgBandwidthKbps()));
        baos.write(encodeFloat32(0x0016, r.getAvgPacketRate()));
        baos.write(encodeFloat32(0x0017, r.getAvgLatencyMs()));
        baos.write(encodeFloat32(0x0018, r.getAvgRttMs()));

        baos.write(encodeMapStrInt(0x0019, r.getProtocolHistogram()));
        baos.write(encodeFloat32(0x001A, r.getBehaviourTrend()));
        baos.write(encodeListFloat(0x001B, r.getLastTenTrustScores()));
        baos.write(encodeFloat32(0x001C, r.getAvgEnforcementLatencyMs()));

        baos.write(encodeEnum(0x001D, r.getCurrentState() != null ? r.getCurrentState().name() : null));

        // 0x001E: stateHistory
        List<StateTransition> hist = r.getStateHistory();
        if (hist == null) {
            baos.write(encodeNull(0x001E));
        } else {
            ByteArrayOutputStream shBaos = new ByteArrayOutputStream();
            DataOutputStream shDos = new DataOutputStream(shBaos);
            shDos.writeInt(hist.size());
            for (StateTransition st : hist) {
                byte[] fb = st.getFromState() != null ? st.getFromState().name().getBytes(StandardCharsets.UTF_8) : new byte[0];
                byte[] tb = st.getToState() != null ? st.getToState().name().getBytes(StandardCharsets.UTF_8) : new byte[0];
                byte[] rb = st.getReason() != null ? st.getReason().getBytes(StandardCharsets.UTF_8) : new byte[0];
                shDos.writeShort(fb.length); shDos.write(fb);
                shDos.writeShort(tb.length); shDos.write(tb);
                shDos.writeLong(st.getTimestamp());
                shDos.writeShort(rb.length); shDos.write(rb);
            }
            shDos.flush();
            baos.write(encodeField(0x001E, 0x0B, shBaos.toByteArray()));
        }

        // 0x001F: currentPolicy
        Policy cp = r.getCurrentPolicy();
        if (cp == null) {
            baos.write(encodeNull(0x001F));
        } else {
            ByteArrayOutputStream cpBaos = new ByteArrayOutputStream();
            DataOutputStream cpDos = new DataOutputStream(cpBaos);
            byte[] pid = cp.getPolicyId() != null ? cp.getPolicyId().getBytes(StandardCharsets.UTF_8) : new byte[0];
            byte[] pname = cp.getDescription() != null ? cp.getDescription().getBytes(StandardCharsets.UTF_8) : new byte[0];
            byte[] pact = cp.getActionProfile() != null ? cp.getActionProfile().name().getBytes(StandardCharsets.UTF_8) : new byte[0];
            cpDos.writeShort(pid.length); cpDos.write(pid);
            cpDos.writeShort(pname.length); cpDos.write(pname);
            cpDos.writeInt(cp.getVersion());
            cpDos.writeShort(pact.length); cpDos.write(pact);
            cpDos.flush();
            baos.write(encodeField(0x001F, 0x0B, cpBaos.toByteArray()));
        }

        baos.write(encodeInt32(0x0020, r.getPolicyVersion()));
        baos.write(encodeString(0x0021, r.getAssignedPolicyId()));
        baos.write(encodeInt32(0x0022, r.getSchemaVersion()));

        baos.write(encodeSetStr(0x0023, r.getInstalledFlowIds()));
        baos.write(encodeSetStr(0x0024, r.getInstalledMeterIds()));
        baos.write(encodeSetStr(0x0025, r.getInstalledIntentIds()));

        baos.write(encodeListStr(0x0026, r.getViolations()));
        baos.write(encodeListStr(0x0027, r.getMlHistory()));

        // 0x0028: historicalAttacks
        List<AttackRecord> attacks = r.getHistoricalAttacks();
        if (attacks == null) {
            baos.write(encodeNull(0x0028));
        } else {
            ByteArrayOutputStream haBaos = new ByteArrayOutputStream();
            DataOutputStream haDos = new DataOutputStream(haBaos);
            haDos.writeInt(attacks.size());
            for (AttackRecord ar : attacks) {
                byte[] at = ar.getAttackType() != null ? ar.getAttackType().getBytes(StandardCharsets.UTF_8) : new byte[0];
                byte[] sev = ar.getSeverity() != null ? ar.getSeverity().getBytes(StandardCharsets.UTF_8) : new byte[0];
                haDos.writeShort(at.length); haDos.write(at);
                haDos.writeShort(sev.length); haDos.write(sev);
                haDos.writeLong(ar.getTimestamp());
                haDos.writeFloat(ar.getTrustImpact());
            }
            haDos.flush();
            baos.write(encodeField(0x0028, 0x0B, haBaos.toByteArray()));
        }

        // 0x0029: statistics
        HostStatistics st = r.getStatistics();
        if (st == null) {
            baos.write(encodeNull(0x0029));
        } else {
            ByteArrayOutputStream stBaos = new ByteArrayOutputStream();
            DataOutputStream stDos = new DataOutputStream(stBaos);
            stDos.writeLong(st.getTotalPacketsReceived());
            stDos.writeLong(st.getTotalPacketsSent());
            stDos.writeLong(st.getTotalBytesReceived());
            stDos.writeLong(st.getTotalBytesSent());
            stDos.writeLong(st.getViolationsCount());
            stDos.flush();
            baos.write(encodeField(0x0029, 0x0B, stBaos.toByteArray()));
        }

        return baos.toByteArray();
    }

    public static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) {
            sb.append(String.format("%02x", b));
        }
        return sb.toString();
    }

    public static String sha256Hex(byte[] bytes) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(bytes);
            return toHex(digest);
        } catch (Exception e) {
            throw new RuntimeException("SHA-256 digest failed", e);
        }
    }

    /**
     * Calculates the deterministic aggregate manifest digest over a collection of encoded records.
     * Hashes are sorted using unsigned byte ordering (Arrays.compareUnsigned).
     */
    public static String calculateAggregateDigest(List<byte[]> records) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            List<byte[]> digests = new ArrayList<>();
            for (byte[] r : records) {
                digests.add(MessageDigest.getInstance("SHA-256").digest(r));
            }
            digests.sort((a, b) -> Arrays.compareUnsigned(a, b));
            ByteArrayOutputStream concat = new ByteArrayOutputStream();
            for (byte[] d : digests) {
                concat.write(d);
            }
            return toHex(md.digest(concat.toByteArray()));
        } catch (Exception e) {
            throw new RuntimeException("Aggregate manifest digest calculation failed", e);
        }
    }
}
