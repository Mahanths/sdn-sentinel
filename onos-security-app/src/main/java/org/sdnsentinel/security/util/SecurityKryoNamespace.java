package org.sdnsentinel.security.util;

import org.onlab.util.KryoNamespace;
import org.onosproject.store.serializers.KryoNamespaces;
import org.sdnsentinel.security.model.ActionProfile;
import org.sdnsentinel.security.model.AssetType;
import org.sdnsentinel.security.model.AttackRecord;
import org.sdnsentinel.security.model.AuditEntry;
import org.sdnsentinel.security.model.EnforcementRequest;
import org.sdnsentinel.security.model.EnforcementResponse;
import org.sdnsentinel.security.model.ExecutionPlan;
import org.sdnsentinel.security.model.ExecutionStep;
import org.sdnsentinel.security.model.FencingToken;
import org.sdnsentinel.security.model.HostKey;
import org.sdnsentinel.security.model.HostLocationContext;
import org.sdnsentinel.security.model.HostSecurityRecord;
import org.sdnsentinel.security.model.HostStatistics;
import org.sdnsentinel.security.model.LedgerState;
import org.sdnsentinel.security.model.MeterProfile;
import org.sdnsentinel.security.model.MigrationClusterState;
import org.sdnsentinel.security.model.MutationLedgerRecord;
import org.sdnsentinel.security.model.Policy;
import org.sdnsentinel.security.model.PolicyCatalog;
import org.sdnsentinel.security.model.PolicyDecision;
import org.sdnsentinel.security.model.ProtectedAsset;
import org.sdnsentinel.security.model.ReconciliationResult;
import org.sdnsentinel.security.model.RegistryState;
import org.sdnsentinel.security.model.ReloadResult;
import org.sdnsentinel.security.model.SecurityState;
import org.sdnsentinel.security.model.SimulationReport;
import org.sdnsentinel.security.model.StateTransition;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;

/**
 * Single centralized Kryo serializer registration hub for all domain models and collection types.
 * Ensures consistent serialization across distributed ONOS StorageService ConsistentMaps.
 */
public final class SecurityKryoNamespace {

    public static final KryoNamespace INSTANCE = KryoNamespace.newBuilder()
            .register(KryoNamespaces.API)
            .register(HostKey.class)
            .register(HostLocationContext.class)
            .register(HostSecurityRecord.class)
            .register(Policy.class)
            .register(PolicyCatalog.class)
            .register(PolicyDecision.class)
            .register(SecurityState.class)
            .register(StateTransition.class)
            .register(AttackRecord.class)
            .register(HostStatistics.class)
            .register(ActionProfile.class)
            .register(MeterProfile.class)
            .register(AuditEntry.class)
            .register(EnforcementRequest.class)
            .register(EnforcementResponse.class)
            .register(ExecutionPlan.class)
            .register(ExecutionStep.class)
            .register(SimulationReport.class)
            .register(ProtectedAsset.class)
            .register(AssetType.class)
            .register(RegistryState.class)
            .register(ReloadResult.class)
            .register(ArrayList.class)
            .register(HashMap.class)
            .register(HashSet.class)
            .register(byte[].class)
            // V3 Distributed Fencing & Migration Models
            .register(FencingToken.class)
            .register(LedgerState.class)
            .register(ReconciliationResult.class)
            .register(MutationLedgerRecord.class)
            .register(MigrationClusterState.class)
            .register(MigrationClusterState.MigrationPhase.class)
            .build("SDN-Sentinel-v3");

    private SecurityKryoNamespace() {
        // Prevent instantiation
    }
}
