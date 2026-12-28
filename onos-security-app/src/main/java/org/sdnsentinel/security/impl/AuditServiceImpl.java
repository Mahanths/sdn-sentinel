package org.sdnsentinel.security.impl;

import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.sdnsentinel.security.model.AuditEntry;
import org.sdnsentinel.security.model.CommandAuditRecord;
import org.sdnsentinel.security.service.AuditService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

/**
 * Thread-safe OSGi component implementation of {@link AuditService} (`Refinement 1`).
 * Persists all command audit entries across manual enforcement requests, demos, and rejections.
 */
@Component(immediate = true, service = AuditService.class)
public class AuditServiceImpl implements AuditService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    private final List<CommandAuditRecord> auditRecords = new CopyOnWriteArrayList<>();
    private final List<AuditEntry> legacyAuditEntries = new CopyOnWriteArrayList<>();

    @Activate
    public void activate() {
        log.info("Enforcement AuditService activated (Command & Evaluation Audit Journals Ready)");
    }

    @Deactivate
    public void deactivate() {
        auditRecords.clear();
        legacyAuditEntries.clear();
        log.info("Enforcement AuditService deactivated");
    }

    @Override
    public boolean recordAudit(CommandAuditRecord record) {
        if (record == null) {
            log.warn("Attempted to record null CommandAuditRecord");
            return false;
        }
        auditRecords.add(record);
        log.debug("[AuditService] Recorded audit: {} (Type: {}, Status: {})",
                record.getCommandId(), record.getAuditType(), record.getStatus());
        return true;
    }

    @Override
    public List<CommandAuditRecord> getAuditTrail(String commandOrExecutionId) {
        if (commandOrExecutionId == null || commandOrExecutionId.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String target = commandOrExecutionId.trim();
        return auditRecords.stream()
                .filter(r -> target.equals(r.getCommandId()) || target.equals(r.getExecutionId()))
                .sorted(Comparator.comparingLong(CommandAuditRecord::getTimestamp))
                .collect(Collectors.toList());
    }

    @Override
    public List<CommandAuditRecord> getAllAuditRecords() {
        List<CommandAuditRecord> copy = new ArrayList<>(auditRecords);
        copy.sort(Comparator.comparingLong(CommandAuditRecord::getTimestamp));
        return Collections.unmodifiableList(copy);
    }

    // =========================================================================
    // Legacy Stage 4 Policy & Trust Evaluation Audit Implementations
    // =========================================================================

    @Override
    public void logAudit(AuditEntry entry) {
        if (entry != null) {
            legacyAuditEntries.add(entry);
            log.debug("[AuditService] Logged legacy audit entry: {} (Action: {})",
                    entry.getTransactionId(), entry.getActionProfile());
        }
    }

    @Override
    public List<AuditEntry> getRecentAuditEntries(int limit) {
        List<AuditEntry> copy = new ArrayList<>(legacyAuditEntries);
        copy.sort(Comparator.comparingLong(AuditEntry::getTimestamp).reversed());
        if (limit > 0 && copy.size() > limit) {
            return copy.subList(0, limit);
        }
        return copy;
    }

    @Override
    public List<AuditEntry> getAuditEntriesByMac(String mac) {
        if (mac == null) return Collections.emptyList();
        return legacyAuditEntries.stream()
                .filter(e -> mac.equalsIgnoreCase(e.getMac()))
                .sorted(Comparator.comparingLong(AuditEntry::getTimestamp))
                .collect(Collectors.toList());
    }

    @Override
    public List<AuditEntry> getAuditEntriesByCorrelationId(String correlationId) {
        if (correlationId == null) return Collections.emptyList();
        return legacyAuditEntries.stream()
                .filter(e -> correlationId.equals(e.getCorrelationId()))
                .sorted(Comparator.comparingLong(AuditEntry::getTimestamp))
                .collect(Collectors.toList());
    }
}
