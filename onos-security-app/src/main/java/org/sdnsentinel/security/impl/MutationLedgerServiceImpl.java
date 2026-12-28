package org.sdnsentinel.security.impl;

import org.onosproject.cluster.Leadership;
import org.onosproject.cluster.LeadershipService;
import org.onosproject.store.service.AtomicCounter;
import org.onosproject.store.service.ConsistentMap;
import org.onosproject.store.service.Serializer;
import org.onosproject.store.service.StorageService;
import org.onosproject.store.service.Versioned;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.component.annotations.ReferenceCardinality;
import org.sdnsentinel.security.model.FencingToken;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.LedgerState;
import org.sdnsentinel.security.model.MutationLedgerRecord;
import org.sdnsentinel.security.model.ReconciliationResult;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.service.MutationLedgerService;
import org.sdnsentinel.security.service.SecurityStoreService;
import org.sdnsentinel.security.util.SecurityKryoNamespace;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Distributed implementation of MutationLedgerService backed by Atomix ConsistentMap
 * and Raft-based AtomicCounter. Implements pure cross-map recovery reconciliation.
 */
@Component(immediate = true, service = MutationLedgerService.class)
public class MutationLedgerServiceImpl implements MutationLedgerService {

    private final Logger log = LoggerFactory.getLogger(getClass());

    public static final String LEDGER_MAP_NAME = "sdn-sentinel-ledger-v1";
    public static final String COUNTER_NAME = "sdn-sentinel-token-seq";
    public static final String MIGRATION_TOPIC = "sdn-sentinel-cluster-migration";

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected StorageService storageService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected LeadershipService leadershipService;

    @Reference(cardinality = ReferenceCardinality.MANDATORY)
    protected SecurityStoreService securityStoreService;

    private ConsistentMap<String, MutationLedgerRecord> ledgerMap;
    private AtomicCounter counter;

    @Activate
    protected void activate() {
        try {
            log.info("Activating MutationLedgerServiceImpl (sdn-sentinel-ledger-v1)...");
            Serializer serializer = Serializer.using(SecurityKryoNamespace.INSTANCE);

            ledgerMap = storageService.<String, MutationLedgerRecord>consistentMapBuilder()
                    .withName(LEDGER_MAP_NAME)
                    .withSerializer(serializer)
                    .build();

            counter = storageService.getAtomicCounter(COUNTER_NAME);

            log.info("MutationLedgerServiceImpl activated. Active ledger records: {}", ledgerMap.size());
        } catch (Throwable t) {
            log.error("CRITICAL FATAL EXCEPTION during MutationLedgerServiceImpl activation!", t);
        }
    }

    @Deactivate
    protected void deactivate() {
        log.info("Deactivating MutationLedgerServiceImpl...");
        ledgerMap = null;
        counter = null;
        log.info("MutationLedgerServiceImpl deactivated.");
    }

    // Setters for unit testing and dependency injection
    public void setStorageService(StorageService storageService) {
        this.storageService = storageService;
    }

    public void setLeadershipService(LeadershipService leadershipService) {
        this.leadershipService = leadershipService;
    }

    public void setSecurityStoreService(SecurityStoreService securityStoreService) {
        this.securityStoreService = securityStoreService;
    }

    public void setLedgerMap(ConsistentMap<String, MutationLedgerRecord> ledgerMap) {
        this.ledgerMap = ledgerMap;
    }

    public void setCounter(AtomicCounter counter) {
        this.counter = counter;
    }

    @Override
    public FencingToken allocateToken(String workerId) {
        long term = 1L;
        if (leadershipService != null) {
            try {
                Leadership leadership = leadershipService.getLeadership(MIGRATION_TOPIC);
                if (leadership != null && leadership.leader() != null) {
                    term = leadership.leader().term();
                }
            } catch (Exception e) {
                log.warn("Failed to query leadership term for {}, defaulting to term 1: {}", MIGRATION_TOPIC, e.getMessage());
            }
        }
        long seq = 1L;
        if (counter != null) {
            try {
                seq = counter.incrementAndGet();
            } catch (Exception e) {
                log.warn("AtomicCounter increment failed, falling back to System.currentTimeMillis: {}", e.getMessage());
                seq = System.currentTimeMillis();
            }
        } else {
            seq = System.currentTimeMillis();
        }
        return new FencingToken(term, seq, workerId != null ? workerId : "unknown-worker");
    }

    @Override
    public MutationLedgerRecord reserveMutation(String correlationId, HostKey hostKey, byte[] payload, FencingToken token) {
        Objects.requireNonNull(correlationId, "correlationId cannot be null");
        Objects.requireNonNull(hostKey, "hostKey cannot be null");
        Objects.requireNonNull(token, "token cannot be null");

        MutationLedgerRecord record = MutationLedgerRecord.newReserved(correlationId, hostKey, payload, token);
        if (ledgerMap != null) {
            Versioned<MutationLedgerRecord> existing = ledgerMap.putIfAbsent(correlationId, record);
            if (existing != null) {
                log.warn("MutationLedgerRecord already exists for cid {}: state={}", correlationId, existing.value().getState());
                return existing.value();
            }
        }
        return record;
    }

    @Override
    public boolean commitMutation(String correlationId, long expectedVersion, FencingToken token) {
        if (ledgerMap == null || correlationId == null || token == null) {
            return false;
        }
        Versioned<MutationLedgerRecord> curVer = ledgerMap.get(correlationId);
        if (curVer == null || curVer.version() != expectedVersion) {
            return false;
        }
        MutationLedgerRecord cur = curVer.value();
        if (cur.getState() != LedgerState.RESERVED) {
            return cur.getState() == LedgerState.COMMITTED;
        }
        if (cur.getFencingToken().compareTo(token) > 0) {
            log.warn("Commit rejected: token {} is superseded by ledger token {}", token, cur.getFencingToken());
            return false;
        }
        MutationLedgerRecord next = cur.withCommitted(token);
        return ledgerMap.replace(correlationId, expectedVersion, next);
    }

    @Override
    public boolean abortMutation(String correlationId, long expectedVersion, FencingToken token) {
        if (ledgerMap == null || correlationId == null || token == null) {
            return false;
        }
        Versioned<MutationLedgerRecord> curVer = ledgerMap.get(correlationId);
        if (curVer == null || curVer.version() != expectedVersion) {
            return false;
        }
        MutationLedgerRecord cur = curVer.value();
        if (cur.getState() != LedgerState.RESERVED) {
            return cur.getState() == LedgerState.ABORTED;
        }
        if (cur.getFencingToken().compareTo(token) > 0) {
            log.warn("Abort rejected: token {} is superseded by ledger token {}", token, cur.getFencingToken());
            return false;
        }
        MutationLedgerRecord next = cur.withAborted(token);
        return ledgerMap.replace(correlationId, expectedVersion, next);
    }

    @Override
    public boolean markConflict(String correlationId, long expectedVersion, FencingToken token, String reason) {
        if (ledgerMap == null || correlationId == null || token == null) {
            return false;
        }
        Versioned<MutationLedgerRecord> curVer = ledgerMap.get(correlationId);
        if (curVer == null || curVer.version() != expectedVersion) {
            return false;
        }
        MutationLedgerRecord cur = curVer.value();
        if (cur.getState() != LedgerState.RESERVED) {
            return cur.getState() == LedgerState.CONFLICT;
        }
        if (cur.getFencingToken().compareTo(token) > 0) {
            log.warn("MarkConflict rejected: token {} is superseded by ledger token {}", token, cur.getFencingToken());
            return false;
        }
        MutationLedgerRecord next = cur.withConflict(token, reason);
        return ledgerMap.replace(correlationId, expectedVersion, next);
    }

    @Override
    public ReconciliationResult reconcileAppliedMutation(String correlationId, FencingToken recoveryToken) {
        if (ledgerMap == null || correlationId == null || recoveryToken == null) {
            return ReconciliationResult.LEDGER_RECORD_MISSING;
        }
        Versioned<MutationLedgerRecord> ledgerVer = ledgerMap.get(correlationId);
        if (ledgerVer == null || ledgerVer.value() == null) {
            return ReconciliationResult.LEDGER_RECORD_MISSING;
        }
        MutationLedgerRecord ledger = ledgerVer.value();
        if (ledger.getState() == LedgerState.COMMITTED) {
            return ReconciliationResult.ALREADY_COMMITTED;
        }
        if (ledger.getState() == LedgerState.ABORTED) {
            return ReconciliationResult.ALREADY_ABORTED;
        }
        if (ledger.getState() == LedgerState.CONFLICT) {
            return ReconciliationResult.ALREADY_CONFLICT;
        }

        HostKey targetKey = ledger.getHostKey();
        if (targetKey == null || securityStoreService == null) {
            return ReconciliationResult.HOST_RECORD_MISSING;
        }

        HostSecurityRecord committedHost = securityStoreService.getHost(targetKey);
        if (committedHost == null) {
            return ReconciliationResult.HOST_RECORD_MISSING;
        }

        // Branch 1: Mutation committed in host record
        if (committedHost.hasAppliedMutation(correlationId)) {
            String appliedHash = committedHost.getPayloadHash(correlationId);
            if (appliedHash != null && appliedHash.equals(ledger.getPayloadHash())) {
                boolean casSuccess = commitMutation(correlationId, ledgerVer.version(), recoveryToken);
                return casSuccess ? ReconciliationResult.COMMITTED_NEW : ReconciliationResult.CONCURRENT_UPDATE_DETECTED;
            } else {
                // Payload hash mismatch: isolate host and mark conflict
                securityStoreService.updateState(targetKey, SecurityState.ISOLATED);
                boolean conflictSet = markConflict(correlationId, ledgerVer.version(), recoveryToken, "PAYLOAD_HASH_MISMATCH");
                return conflictSet ? ReconciliationResult.PAYLOAD_HASH_MISMATCH : ReconciliationResult.CONCURRENT_UPDATE_DETECTED;
            }
        } else {
            // Branch 2 & 3: Mutation absent from host record
            // Advance fence if recoveryToken is strictly higher
            if (recoveryToken.compareTo(committedHost.getFencingToken()) > 0) {
                HostSecurityRecord fenced = committedHost.withHighestFencingToken(recoveryToken);
                boolean hostUpdated = securityStoreService.putHostIfVersionMatches(targetKey, fenced, committedHost.getVersion());
                if (hostUpdated) {
                    boolean abortSuccess = abortMutation(correlationId, ledgerVer.version(), recoveryToken);
                    return abortSuccess ? ReconciliationResult.ABORTED_NEW : ReconciliationResult.CONCURRENT_UPDATE_DETECTED;
                } else {
                    return ReconciliationResult.RETRY_REQUIRED;
                }
            } else if (committedHost.getFencingToken().compareTo(recoveryToken) == 0 &&
                       recoveryToken.getWorkerId().equals(committedHost.getFencingWorkerId())) {
                boolean abortSuccess = abortMutation(correlationId, ledgerVer.version(), recoveryToken);
                return abortSuccess ? ReconciliationResult.ABORTED_NEW : ReconciliationResult.CONCURRENT_UPDATE_DETECTED;
            } else {
                return ReconciliationResult.OWNERSHIP_TAKEN_OVER;
            }
        }
    }

    @Override
    public MutationLedgerRecord getRecord(String correlationId) {
        if (ledgerMap == null || correlationId == null) {
            return null;
        }
        Versioned<MutationLedgerRecord> ver = ledgerMap.get(correlationId);
        return ver != null ? ver.value() : null;
    }

    @Override
    public List<MutationLedgerRecord> getPendingRecords() {
        List<MutationLedgerRecord> pending = new ArrayList<>();
        if (ledgerMap != null) {
            for (MutationLedgerRecord rec : ledgerMap.asJavaMap().values()) {
                if (rec != null && rec.getState() == LedgerState.RESERVED) {
                    pending.add(rec);
                }
            }
        }
        return pending;
    }
}
