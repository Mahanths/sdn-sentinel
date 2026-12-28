package org.sdnsentinel.security.impl.coordinator;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * OSGi Component implementation of {@link EnforcementTransactionLockManager} (`Refinement 3` & `Rule 4`).
 * Enforces endpoint mutual exclusion via in-memory concurrent MAC-to-owner ledger.
 */
@Component(immediate = true, service = EnforcementTransactionLockManager.class)
public class EnforcementTransactionLockManagerImpl implements EnforcementTransactionLockManager {

    private final Logger log = LoggerFactory.getLogger(getClass());

    private static final class LockEntry {
        final String executionId;
        final long acquiredTimestampMs;

        LockEntry(String executionId, long acquiredTimestampMs) {
            this.executionId = executionId;
            this.acquiredTimestampMs = acquiredTimestampMs;
        }
    }

    private final Map<String, LockEntry> locksByMac = new ConcurrentHashMap<>();

    @Activate
    public void activate() {
        log.info("Activating EnforcementTransactionLockManagerImpl (Stage 5+ Coordinator Lock Ledger)...");
        locksByMac.clear();
        log.info("EnforcementTransactionLockManagerImpl activated cleanly.");
    }

    @Deactivate
    public void deactivate() {
        log.info("Deactivating EnforcementTransactionLockManagerImpl...");
        locksByMac.clear();
        log.info("EnforcementTransactionLockManagerImpl deactivated.");
    }

    private String normalize(String mac) {
        return mac != null ? mac.trim().toUpperCase() : "";
    }

    @Override
    public synchronized boolean tryLock(String mac, String executionId) {
        if (mac == null || executionId == null) return false;
        String normalized = normalize(mac);
        LockEntry existing = locksByMac.get(normalized);
        if (existing == null) {
            locksByMac.put(normalized, new LockEntry(executionId, System.currentTimeMillis()));
            log.debug("[LockManager] Lock acquired: mac={}, execId={}", normalized, executionId);
            return true;
        }
        if (existing.executionId.equals(executionId)) {
            // Reentrant / idempotent lock for same execution ID
            locksByMac.put(normalized, new LockEntry(executionId, System.currentTimeMillis()));
            return true;
        }
        log.debug("[LockManager] Lock contention: mac={} is locked by {} (requested by {})", normalized, existing.executionId, executionId);
        return false;
    }

    @Override
    public boolean lock(String mac, String executionId, long timeoutMs) {
        if (tryLock(mac, executionId)) {
            return true;
        }
        long start = System.currentTimeMillis();
        long limit = start + Math.max(0L, timeoutMs);
        while (System.currentTimeMillis() < limit) {
            try {
                Thread.sleep(10L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return false;
            }
            if (tryLock(mac, executionId)) {
                return true;
            }
        }
        return false;
    }

    @Override
    public synchronized void unlock(String mac, String executionId) {
        if (mac == null || executionId == null) return;
        String normalized = normalize(mac);
        LockEntry existing = locksByMac.get(normalized);
        if (existing != null && existing.executionId.equals(executionId)) {
            locksByMac.remove(normalized);
            log.debug("[LockManager] Lock released: mac={}, execId={}", normalized, executionId);
        }
    }

    @Override
    public boolean isLocked(String mac) {
        if (mac == null) return false;
        return locksByMac.containsKey(normalize(mac));
    }

    @Override
    public String getOwner(String mac) {
        if (mac == null) return null;
        LockEntry entry = locksByMac.get(normalize(mac));
        return entry != null ? entry.executionId : null;
    }

    @Override
    public synchronized int cleanupAbandonedLocks(long leaseDurationMs) {
        if (leaseDurationMs <= 0) return 0;
        long cutoff = System.currentTimeMillis() - leaseDurationMs;
        int removed = 0;
        for (Map.Entry<String, LockEntry> entry : locksByMac.entrySet()) {
            if (entry.getValue().acquiredTimestampMs < cutoff) {
                locksByMac.remove(entry.getKey());
                removed++;
                log.warn("[LockManager] Purged expired abandoned lock: mac={}, owner={}, ageMs={}",
                        entry.getKey(), entry.getValue().executionId, (System.currentTimeMillis() - entry.getValue().acquiredTimestampMs));
            }
        }
        return removed;
    }
}
