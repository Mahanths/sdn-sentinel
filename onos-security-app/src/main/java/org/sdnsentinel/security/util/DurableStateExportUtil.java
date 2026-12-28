package org.sdnsentinel.security.util;

import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.service.SecurityStoreService.DurableExportSnapshot;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * R09-02 / R10-H5: Read-only checksum and migration-safety helpers for {@link DurableExportSnapshot}.
 * Uses length-prefixed canonical encoding covering durable host, policy, override, and installed-rule fields.
 * Never mutates or deletes Atomix records; aborts migration if required records fail verification.
 */
public final class DurableStateExportUtil {

    private DurableStateExportUtil() {
    }

    private static void appendLP(StringBuilder sb, String value) {
        String s = value == null ? "" : value;
        sb.append(s.length()).append(':').append(s).append(';');
    }

    private static void appendSortedSet(StringBuilder sb, Set<String> items) {
        List<String> sorted = new ArrayList<>();
        if (items != null) {
            for (String item : items) {
                sorted.add(item == null ? "" : item);
            }
        }
        Collections.sort(sorted);
        sb.append(sorted.size()).append('[');
        for (String item : sorted) {
            appendLP(sb, item);
        }
        sb.append(']');
    }

    private static void appendHostRecordFields(StringBuilder hb, HostSecurityRecord r) {
        if (r == null) {
            appendLP(hb, "R0");
            return;
        }
        appendLP(hb, "R1");
        appendLP(hb, r.getMac() == null ? "" : r.getMac().trim().toUpperCase());
        appendLP(hb, r.getIp());
        appendLP(hb, r.getSwitchId());
        appendLP(hb, r.getPortNumber());
        appendLP(hb, Long.toString(r.getVersion()));
        appendLP(hb, Integer.toString(r.getPolicyVersion()));
        appendLP(hb, r.getAssignedPolicyId());
        appendLP(hb, r.getCurrentState() == null ? "" : r.getCurrentState().name());
        appendLP(hb, Boolean.toString(r.hasDurableManualOverride()));
        appendLP(hb, Float.toString(r.getTrustScore()));
        appendLP(hb, Float.toString(r.getBehaviourScore()));
        appendLP(hb, Float.toString(r.getRiskScore()));
        appendLP(hb, Long.toString(r.getLastPolicyUpdate()));
        appendLP(hb, Long.toString(r.getLastTrustUpdate()));
        appendLP(hb, Long.toString(r.getHighestFencingToken()));
        appendLP(hb, r.getFencingWorkerId());
        Policy p = r.getCurrentPolicy();
        if (p != null) {
            appendLP(hb, "P1");
            appendLP(hb, p.getPolicyId());
            appendLP(hb, Integer.toString(p.getVersion()));
            appendLP(hb, p.getTargetState() == null ? "" : p.getTargetState().name());
            appendLP(hb, p.getActionProfile() == null ? "" : p.getActionProfile().name());
            appendLP(hb, p.getMeterProfile() == null ? "" : p.getMeterProfile().name());
            appendLP(hb, Long.toString(p.getCreatedAt()));
            appendLP(hb, p.getDescription());
        } else {
            appendLP(hb, "P0");
        }
        appendSortedSet(hb, r.getInstalledMeterIds());
        appendSortedSet(hb, r.getInstalledFlowIds());
    }

    private static void appendIntentsAndFailures(
            StringBuilder canonical,
            Map<String, String> pendingManualIntents) {
        if (pendingManualIntents != null) {
            TreeMap<String, String> sorted = new TreeMap<>();
            for (Map.Entry<String, String> e : pendingManualIntents.entrySet()) {
                String k = e.getKey() == null ? "" : e.getKey();
                sorted.put(k, e.getValue() == null ? "" : e.getValue());
            }
            canonical.append(sorted.size()).append('{');
            for (Map.Entry<String, String> e : sorted.entrySet()) {
                appendLP(canonical, e.getKey());
                appendLP(canonical, e.getValue());
            }
            canonical.append('}');
        } else {
            canonical.append("0{}");
        }
    }

    private static void appendFailures(StringBuilder canonical, List<String> decodeFailures) {
        canonical.append("|FAILURES:");
        if (decodeFailures != null) {
            List<String> fails = new ArrayList<>(decodeFailures.size());
            for (String f : decodeFailures) {
                fails.add(f == null ? "" : f);
            }
            Collections.sort(fails);
            canonical.append(fails.size()).append('{');
            for (String f : fails) {
                appendLP(canonical, f);
            }
            canonical.append('}');
        } else {
            canonical.append("0{}");
        }
    }

    private static String sha256Hex(String canonical) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(canonical.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(String.format("%02x", b));
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    /**
     * PG-01 / R09.2-L3: V3 keyed canonical checksum covering {@link HostKey#getMacAddress()}
     * and {@link HostKey#getVlanId()} alongside all durable {@link HostSecurityRecord} fields.
     */
    public static String computeKeyedChecksum(
            Map<String, String> pendingManualIntents,
            Map<HostKey, HostSecurityRecord> keyedHosts,
            List<String> decodeFailures) {
        StringBuilder canonical = new StringBuilder();
        canonical.append("V3|INTENTS:");
        appendIntentsAndFailures(canonical, pendingManualIntents);

        canonical.append("|HOSTS:");
        if (keyedHosts != null) {
            List<String> hostBlobs = new ArrayList<>(keyedHosts.size());
            for (Map.Entry<HostKey, HostSecurityRecord> entry : keyedHosts.entrySet()) {
                HostKey key = entry.getKey();
                HostSecurityRecord r = entry.getValue();
                if (key == null && r == null) {
                    continue;
                }
                String keyMac = key != null
                        ? (key.getMacAddress() == null ? "" : key.getMacAddress().trim().toUpperCase())
                        : (r.getMac() == null ? "" : r.getMac().trim().toUpperCase());
                String keyVlan = key != null
                        ? (key.getVlanId() == null ? "NONE" : key.getVlanId().trim().toUpperCase())
                        : "NONE";
                StringBuilder hb = new StringBuilder();
                appendLP(hb, "K1");
                appendLP(hb, keyMac);
                appendLP(hb, keyVlan);
                appendHostRecordFields(hb, r);
                hostBlobs.add(hb.toString());
            }
            Collections.sort(hostBlobs);
            canonical.append(hostBlobs.size()).append('{');
            for (String blob : hostBlobs) {
                appendLP(canonical, blob);
            }
            canonical.append('}');
        } else {
            canonical.append("0{}");
        }

        appendFailures(canonical, decodeFailures);
        return sha256Hex(canonical.toString());
    }

    /**
     * Legacy V2 unkeyed checksum retained for callers without {@link HostKey} metadata.
     * Prefer {@link #computeKeyedChecksum(Map, Map, List)} so {@link HostKey#getVlanId()} is included.
     */
    public static String computeChecksum(
            Map<String, String> pendingManualIntents,
            List<HostSecurityRecord> hosts,
            List<String> decodeFailures) {
        StringBuilder canonical = new StringBuilder();
        canonical.append("V2|INTENTS:");
        appendIntentsAndFailures(canonical, pendingManualIntents);

        canonical.append("|HOSTS:");
        if (hosts != null) {
            List<String> hostBlobs = new ArrayList<>(hosts.size());
            for (HostSecurityRecord r : hosts) {
                if (r == null) {
                    continue;
                }
                StringBuilder hb = new StringBuilder();
                appendLP(hb, r.getMac() == null ? "" : r.getMac().trim().toUpperCase());
                appendLP(hb, r.getIp());
                appendLP(hb, r.getSwitchId());
                appendLP(hb, r.getPortNumber());
                appendLP(hb, Long.toString(r.getVersion()));
                appendLP(hb, Integer.toString(r.getPolicyVersion()));
                appendLP(hb, r.getAssignedPolicyId());
                appendLP(hb, r.getCurrentState() == null ? "" : r.getCurrentState().name());
                appendLP(hb, Boolean.toString(r.hasDurableManualOverride()));
                appendLP(hb, Float.toString(r.getTrustScore()));
                appendLP(hb, Float.toString(r.getBehaviourScore()));
                appendLP(hb, Float.toString(r.getRiskScore()));
                appendLP(hb, Long.toString(r.getLastPolicyUpdate()));
                appendLP(hb, Long.toString(r.getLastTrustUpdate()));
                appendLP(hb, Long.toString(r.getHighestFencingToken()));
                appendLP(hb, r.getFencingWorkerId());
                Policy p = r.getCurrentPolicy();
                if (p != null) {
                    appendLP(hb, "P1");
                    appendLP(hb, p.getPolicyId());
                    appendLP(hb, Integer.toString(p.getVersion()));
                    appendLP(hb, p.getTargetState() == null ? "" : p.getTargetState().name());
                    appendLP(hb, p.getActionProfile() == null ? "" : p.getActionProfile().name());
                    appendLP(hb, p.getMeterProfile() == null ? "" : p.getMeterProfile().name());
                    appendLP(hb, Long.toString(p.getCreatedAt()));
                    appendLP(hb, p.getDescription());
                } else {
                    appendLP(hb, "P0");
                }
                appendSortedSet(hb, r.getInstalledMeterIds());
                appendSortedSet(hb, r.getInstalledFlowIds());
                hostBlobs.add(hb.toString());
            }
            Collections.sort(hostBlobs);
            canonical.append(hostBlobs.size()).append('{');
            for (String blob : hostBlobs) {
                appendLP(canonical, blob);
            }
            canonical.append('}');
        } else {
            canonical.append("0{}");
        }

        appendFailures(canonical, decodeFailures);
        return sha256Hex(canonical.toString());
    }

    public static boolean verifyExportChecksum(DurableExportSnapshot snapshot) {
        if (snapshot == null || snapshot.getSha256Checksum() == null || snapshot.getSha256Checksum().isEmpty()) {
            return false;
        }
        String computed = snapshot.hasKeyedHosts()
                ? computeKeyedChecksum(
                        snapshot.getPendingManualIntents(),
                        snapshot.getKeyedHosts(),
                        snapshot.getDecodeFailures())
                : computeChecksum(
                        snapshot.getPendingManualIntents(),
                        snapshot.getHosts(),
                        snapshot.getDecodeFailures());
        return computed.equalsIgnoreCase(snapshot.getSha256Checksum());
    }

    /**
     * Aborts migration/restoration if export is partial, unavailable, or fails checksum verification.
     */
    public static void assertMigrationSafe(DurableExportSnapshot snapshot) {
        if (snapshot == null) {
            throw new IllegalStateException("MIGRATION_ABORTED: durable export snapshot is null");
        }
        if (snapshot.isStoreUnavailable()) {
            throw new IllegalStateException("MIGRATION_ABORTED: durable store unavailable during export");
        }
        if (!snapshot.isComplete()) {
            throw new IllegalStateException("MIGRATION_ABORTED: partial export contains "
                    + snapshot.getDecodeFailures().size() + " decode failure(s): " + snapshot.getDecodeFailures());
        }
        if (!verifyExportChecksum(snapshot)) {
            throw new IllegalStateException("MIGRATION_ABORTED: export SHA-256 checksum mismatch");
        }
    }
}
