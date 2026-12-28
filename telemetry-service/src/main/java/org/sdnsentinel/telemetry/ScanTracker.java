package org.sdnsentinel.telemetry;

import java.util.concurrent.ConcurrentHashMap;
import java.util.Set;
import java.util.HashSet;

public class ScanTracker {
    private final ConcurrentHashMap<String, HostStats> stats = new ConcurrentHashMap<>();

    private static class HostStats {
        long firstSeen = System.currentTimeMillis();
        Set<Integer> dstPorts = new HashSet<>();
        int synCount = 0;
    }

    public void recordSyn(String srcIp, int dstPort) {
        stats.compute(srcIp, (k, v) -> {
            if (v == null || System.currentTimeMillis() - v.firstSeen > 10000) {
                v = new HostStats();
            }
            v.dstPorts.add(dstPort);
            v.synCount++;
            return v;
        });
    }

    public int getUniquePorts(String srcIp) {
        HostStats s = stats.get(srcIp);
        return s == null ? 0 : s.dstPorts.size();
    }
}
