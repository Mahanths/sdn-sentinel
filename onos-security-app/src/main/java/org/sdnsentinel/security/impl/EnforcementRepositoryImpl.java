package org.sdnsentinel.security.impl;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.sdnsentinel.security.model.EnforcementTransactionRecord;
import org.sdnsentinel.security.service.EnforcementRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

/**
 * OSGi Component implementation of {@link EnforcementRepository} (`Rule 4` & `Rule 6`).
 * Maintains thread-safe append-only ledger of enforcement transactions across endpoints and stages.
 */
@Component(immediate = true, service = EnforcementRepository.class)
public class EnforcementRepositoryImpl implements EnforcementRepository {

    private final Logger log = LoggerFactory.getLogger(getClass());

    private final Map<String, List<EnforcementTransactionRecord>> historyByExecutionId = new ConcurrentHashMap<>();
    private final Map<String, EnforcementTransactionRecord> latestByExecutionId = new ConcurrentHashMap<>();

    @Activate
    public void activate() {
        log.info("Activating EnforcementRepositoryImpl (Stage 5+ Transaction Store)...");
        log.info("EnforcementRepositoryImpl activated cleanly.");
    }

    @Deactivate
    public void deactivate() {
        log.info("Deactivating EnforcementRepositoryImpl...");
        historyByExecutionId.clear();
        latestByExecutionId.clear();
        log.info("EnforcementRepositoryImpl deactivated.");
    }

    @Override
    public boolean save(EnforcementTransactionRecord record) {
        if (record == null || record.getExecutionId() == null) {
            log.warn("[Stage 5+ Repository] Cannot save null record or record without executionId");
            return false;
        }

        historyByExecutionId.computeIfAbsent(record.getExecutionId(), k -> new CopyOnWriteArrayList<>()).add(record);
        latestByExecutionId.put(record.getExecutionId(), record);

        log.debug("[Stage 5+ Repository] Saved transition record: execId={}, state={}, retries={}",
                record.getExecutionId(), record.getCurrentState(), record.getRetryCount());
        return true;
    }

    @Override
    public EnforcementTransactionRecord get(String executionId) {
        if (executionId == null) return null;
        return latestByExecutionId.get(executionId);
    }

    @Override
    public List<EnforcementTransactionRecord> getHistory(String executionId) {
        if (executionId == null) return Collections.emptyList();
        List<EnforcementTransactionRecord> list = historyByExecutionId.get(executionId);
        return list != null ? new ArrayList<>(list) : Collections.emptyList();
    }

    @Override
    public List<EnforcementTransactionRecord> getByMac(String mac) {
        if (mac == null) return Collections.emptyList();
        String normalized = mac.trim().toUpperCase();
        return latestByExecutionId.values().stream()
                .filter(r -> r.getHostMac() != null && r.getHostMac().trim().toUpperCase().equals(normalized))
                .collect(Collectors.toList());
    }

    @Override
    public List<EnforcementTransactionRecord> getInFlightTransactions() {
        return latestByExecutionId.values().stream()
                .filter(r -> !r.getCurrentState().isTerminal())
                .collect(Collectors.toList());
    }

    @Override
    public List<EnforcementTransactionRecord> getAll() {
        return new ArrayList<>(latestByExecutionId.values());
    }

    @Override
    public int cleanupOldRecords(long retentionDurationMs) {
        if (retentionDurationMs <= 0) return 0;
        long cutoff = System.currentTimeMillis() - retentionDurationMs;
        int removed = 0;

        List<String> toRemove = new ArrayList<>();
        for (Map.Entry<String, EnforcementTransactionRecord> entry : latestByExecutionId.entrySet()) {
            EnforcementTransactionRecord record = entry.getValue();
            if (record.getCurrentState().isTerminal() && record.getTransitionTime() < cutoff) {
                toRemove.add(entry.getKey());
            }
        }

        for (String execId : toRemove) {
            latestByExecutionId.remove(execId);
            historyByExecutionId.remove(execId);
            removed++;
        }

        if (removed > 0) {
            log.info("[Stage 5+ Repository] Purged {} expired terminal records older than {} ms", removed, retentionDurationMs);
        }
        return removed;
    }
}
