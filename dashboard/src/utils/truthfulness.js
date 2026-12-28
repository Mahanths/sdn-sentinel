// Shared truthfulness helpers for health badges, meter separation, host verification, and enforcement responses.

const BAD_STATES = new Set([
  'DEGRADED',
  'DOWN',
  'ERROR',
  'OFFLINE',
  'CRITICAL',
  'NOT_READY',
  'NOT READY',
  'DIRTY',
  'FAILED',
  'UNHEALTHY',
  'UNKNOWN',
  'UNAUTHENTICATED',
  'AUTH_REQUIRED',
  'PENDING_ADD',
  'PENDING_REMOVE',
  'PENDING_REMOVAL',
  'CLEANUP_PENDING',
  'OUTCOME_INDETERMINATE',
  'OBSERVATION_ONLY',
]);

const HEALTHY_STATES = new Set(['OK', 'READY', 'HEALTHY', 'UP', 'OPTIMAL', 'CLEAN', 'ACTIVE', 'NORMAL']);

export const isFiniteNumber = (val) => typeof val === 'number' && Number.isFinite(val);

export const pickNumber = (...values) => {
  for (const val of values) {
    if (isFiniteNumber(val)) return val;
  }
  return null;
};

export const formatMetric = (val, fallback = '—') => (isFiniteNumber(val) ? val : fallback);

export const extractMeterMetrics = (health) => {
  const h = health && typeof health === 'object' ? health : null;
  const rawStatus = String(h?.status || '').toUpperCase();
  const onosUnavailable = !h || rawStatus === 'OFFLINE' || h.onos_connected === false;

  if (onosUnavailable) {
    return {
      sourceAvailable: false,
      meterObjectsTotal: null,
      flowsWithMeters: null,
      pendingMeterOps: null,
      unreferencedMeters: null,
      activeVerifiedMeters: null,
      pendingAddMeters: null,
      pendingRemoveMeters: null,
    };
  }

  const activeVerifiedMeters = pickNumber(h.active_verified_meters);
  const pendingAddMeters = pickNumber(h.pending_add_meters);
  const pendingRemoveMeters = pickNumber(h.pending_remove_meters);
  const orphanMeters = pickNumber(h.orphan_meters, h.meters_orphan);
  const unreferencedMeters = pickNumber(h.unreferenced_meters, h.orphan_meters, h.meters_orphan);

  let meterObjectsTotal = pickNumber(h.meter_objects_total, h.meters_total);
  if (
    meterObjectsTotal === null &&
    activeVerifiedMeters !== null &&
    orphanMeters !== null &&
    pendingAddMeters !== null &&
    pendingRemoveMeters !== null
  ) {
    meterObjectsTotal = activeVerifiedMeters + orphanMeters + pendingAddMeters + pendingRemoveMeters;
  }

  const flowsWithMeters = pickNumber(h.flows_with_meters, h.meter_rules);

  let pendingMeterOps = pickNumber(h.pending_meter_ops);
  if (pendingMeterOps === null && pendingAddMeters !== null && pendingRemoveMeters !== null) {
    pendingMeterOps = pendingAddMeters + pendingRemoveMeters;
  }

  return {
    sourceAvailable: true,
    meterObjectsTotal,
    flowsWithMeters,
    pendingMeterOps,
    unreferencedMeters,
    activeVerifiedMeters,
    pendingAddMeters,
    pendingRemoveMeters,
  };
};

const normalizeUpper = (val) => String(val || '').trim().toUpperCase();

const isBadState = (val) => {
  const norm = normalizeUpper(val);
  return Boolean(norm) && (BAD_STATES.has(norm) || norm.startsWith('PENDING_'));
};

const isExplicitlyHealthy = (val) => {
  const norm = normalizeUpper(val);
  return Boolean(norm) && HEALTHY_STATES.has(norm);
};

const pickTone = (label) => {
  const norm = normalizeUpper(label);
  if (norm === 'OPTIMAL' || norm === 'READY' || norm === 'UP' || norm === 'ONLINE') return 'ok';
  if (norm === 'CRITICAL' || norm === 'OFFLINE' || norm === 'DOWN' || norm === 'ERROR' || norm === 'NOT_READY' || norm === 'NOT READY' || norm === 'FAILED') return 'error';
  if (norm === 'UNKNOWN' || norm === 'DISCOVERING' || norm === 'CONNECTING...' || norm === 'BOOTING') return 'unknown';
  return 'warn';
};

export const evaluateHealthTruth = (backendHealth, connectionStatus, dpiState = null, dpiStats = null) => {
  const bh = backendHealth && typeof backendHealth === 'object' ? backendHealth : null;
  const rawBackendStatus = normalizeUpper(bh?.status);
  const isOffline = connectionStatus === 'offline' || !bh || rawBackendStatus === 'OFFLINE';

  const meters = extractMeterMetrics(bh);
  const issues = [];

  if (isOffline) {
    issues.push('Backend offline or unreachable');
    return {
      isOffline: true,
      overallLabel: 'OFFLINE',
      overallTone: 'error',
      overallScore: null,
      overallHealthy: false,
      controlPlaneLabel: 'OFFLINE',
      controlPlaneTone: 'error',
      controlPlaneScore: null,
      dataPlaneLabel: 'OFFLINE',
      dataPlaneTone: 'error',
      dataPlaneScore: null,
      backendLabel: 'OFFLINE',
      backendTone: 'error',
      backendText: 'OFFLINE',
      dpiLabel: dpiState?.authRequired ? 'AUTH REQUIRED' : 'OFFLINE',
      dpiTone: dpiState?.authRequired ? 'warn' : 'error',
      onosDetails: {},
      meters,
      issues,
    };
  }

  const onosDetails = bh.onos_health_details && typeof bh.onos_health_details === 'object' ? bh.onos_health_details : {};
  const onosConnected = bh.onos_connected === true;
  const ovsConnected = bh.ovs_connected === true;
  const apiHealthyFlag = bh.infrastructure?.api_healthy;

  const hydrationDecodeFailures = pickNumber(onosDetails.hydrationDecodeFailures);
  const detailChecks = [
    ['overall', onosDetails.overall],
    ['storage', onosDetails.storage],
    ['eventBus', onosDetails.eventBus],
    ['serializer', onosDetails.serializer],
    ['cluster', onosDetails.cluster],
    ['registry', onosDetails.registry],
    ['policyEngine', onosDetails.policyEngine],
    ['meterSubsystem', onosDetails.meterSubsystem],
  ];

  const onosHydratedKnown =
    typeof onosDetails.hydrated === 'boolean' || typeof onosDetails.isHydrated === 'boolean';
  const onosHydratedFlag =
    onosDetails.hydrated === false || onosDetails.isHydrated === false
      ? false
      : (onosHydratedKnown ? true : null);
  const onosAvailableDevices = pickNumber(onosDetails.availableDevices);
  const onosTotalDevices = pickNumber(onosDetails.totalDevices);
  const onosPendingAddMeters = pickNumber(onosDetails.pendingAddMeters);
  const onosPendingRemovalMeters = pickNumber(onosDetails.pendingRemovalMeters);
  const switchesCount = pickNumber(bh.switches);

  let onosHydrationCritical = false;
  let onosHydrationSoftBad = false;
  let hasOnosDetails =
    Boolean(onosDetails.error) ||
    Boolean(onosDetails.hydrationError) ||
    Boolean(onosDetails.meterHealthReason) ||
    hydrationDecodeFailures !== null ||
    onosHydratedFlag !== null ||
    onosAvailableDevices !== null ||
    onosTotalDevices !== null ||
    onosPendingAddMeters !== null ||
    onosPendingRemovalMeters !== null ||
    typeof onosDetails.rollbackIncompleteCooldownOpen === 'boolean';

  if (onosDetails.error) {
    onosHydrationCritical = true;
    issues.push(`ONOS health details error: ${onosDetails.error}`);
  }
  if (onosDetails.hydrationError) {
    onosHydrationCritical = true;
    issues.push(`ONOS hydration error: ${onosDetails.hydrationError}`);
  }
  if (onosHydratedFlag === false) {
    onosHydrationCritical = true;
    issues.push('ONOS state not hydrated');
  }
  if (onosDetails.rollbackIncompleteCooldownOpen === true) {
    onosHydrationCritical = true;
    issues.push('ONOS rollback-incomplete cooldown open');
  }
  if (hydrationDecodeFailures !== null && hydrationDecodeFailures > 0) {
    onosHydrationCritical = true;
    issues.push(`ONOS hydration decode failures: ${hydrationDecodeFailures}`);
  }
  if (onosAvailableDevices !== null && onosAvailableDevices === 0) {
    onosHydrationCritical = true;
    issues.push('ONOS availableDevices: 0');
  }
  if (onosPendingAddMeters !== null && onosPendingAddMeters > 0) {
    onosHydrationSoftBad = true;
    issues.push(`ONOS pendingAddMeters: ${onosPendingAddMeters}`);
  }
  if (onosPendingRemovalMeters !== null && onosPendingRemovalMeters > 0) {
    onosHydrationSoftBad = true;
    issues.push(`ONOS pendingRemovalMeters: ${onosPendingRemovalMeters}`);
  }
  if (onosDetails.meterHealthReason) {
    onosHydrationSoftBad = true;
    issues.push(`ONOS meter subsystem: ${onosDetails.meterHealthReason}`);
  }

  for (const [key, value] of detailChecks) {
    const norm = normalizeUpper(value);
    if (!norm) continue;
    hasOnosDetails = true;
    if (['DOWN', 'ERROR', 'DIRTY', 'FAILED', 'CRITICAL'].includes(norm)) {
      onosHydrationCritical = true;
      issues.push(`ONOS ${key}: ${norm}`);
    } else if (key === 'serializer' && norm === 'DEGRADED') {
      onosHydrationCritical = true;
      issues.push(`ONOS serializer: ${norm}`);
    } else if (key === 'meterSubsystem' && norm.startsWith('PENDING_')) {
      onosHydrationSoftBad = true;
      issues.push(`ONOS meterSubsystem: ${norm}`);
    } else if (isBadState(norm)) {
      onosHydrationSoftBad = true;
      issues.push(`ONOS ${key}: ${norm}`);
    }
  }

  if (!onosConnected) issues.push('ONOS disconnected');
  if (!ovsConnected) issues.push('OVS disconnected');
  if (switchesCount !== null && switchesCount === 0) {
    issues.push('No available switches (switches=0)');
  }
  if (apiHealthyFlag === false) issues.push('Backend API unhealthy');

  const enforcementStatus = normalizeUpper(bh.enforcement_status);
  if (isBadState(enforcementStatus)) {
    issues.push(`Enforcement: ${enforcementStatus}`);
  }

  if (isFiniteNumber(meters.pendingMeterOps) && meters.pendingMeterOps > 0) {
    issues.push(`Pending meter ops: ${meters.pendingMeterOps}`);
  }
  if (isFiniteNumber(meters.unreferencedMeters) && meters.unreferencedMeters > 0) {
    issues.push(`Unreferenced meters: ${meters.unreferencedMeters}`);
  }

  const dpiBackendObj = bh.dpi || bh.components?.dpi || bh.health_components?.dpi || null;
  const rawDpiBackendStatus = normalizeUpper(dpiBackendObj?.status);
  const backendDpiPipelineInactive = dpiBackendObj?.pipeline_active === false;
  let dpiLabel = 'UNKNOWN';
  let dpiTone = 'unknown';
  let dpiBad = false;

  const dpiServiceHealthy = isExplicitlyHealthy(rawDpiBackendStatus) && !backendDpiPipelineInactive;
  if (dpiState?.authRequired || rawDpiBackendStatus === 'UNAUTHENTICATED' || rawDpiBackendStatus === 'AUTH_REQUIRED') {
    dpiLabel = 'AUTH REQUIRED';
    dpiTone = 'warn';
    // R18: An unauthenticated browser 401 on protected DPI routes reflects operator auth state,
    // NOT a backend/DPI service failure when internal health reports DPI UP and pipeline_active=true.
    if (!dpiServiceHealthy && rawDpiBackendStatus && !isExplicitlyHealthy(rawDpiBackendStatus)) {
      dpiBad = true;
      issues.push(`DPI: ${rawDpiBackendStatus}`);
    } else if (backendDpiPipelineInactive) {
      dpiBad = true;
      issues.push('DPI pipeline inactive');
    }
  } else if (dpiState?.forbidden) {
    dpiLabel = 'FORBIDDEN';
    dpiTone = 'error';
    dpiBad = true;
    issues.push('DPI forensics forbidden (403)');
  } else if (dpiState?.unavailable) {
    dpiLabel = 'UNAVAILABLE';
    dpiTone = 'error';
    dpiBad = true;
    issues.push('DPI forensics API unavailable');
  } else if (backendDpiPipelineInactive) {
    dpiLabel = 'INACTIVE';
    dpiTone = 'warn';
    dpiBad = true;
    issues.push('DPI pipeline inactive');
  } else if (rawDpiBackendStatus) {
    dpiLabel = rawDpiBackendStatus;
    dpiTone = pickTone(rawDpiBackendStatus);
    if (!isExplicitlyHealthy(rawDpiBackendStatus)) {
      dpiBad = true;
      issues.push(`DPI: ${rawDpiBackendStatus}`);
    }
  } else if (dpiState?.loaded && dpiStats && typeof dpiStats === 'object') {
    if (dpiStats.pipeline_active === true) {
      dpiLabel = 'ACTIVE';
      dpiTone = 'ok';
    } else if (dpiStats.pipeline_active === false) {
      dpiLabel = 'INACTIVE';
      dpiTone = 'warn';
      dpiBad = true;
      issues.push('DPI pipeline inactive');
    }
  }

  // Control Plane badge
  const rawCpStatus = normalizeUpper(bh.control_plane?.status);
  let controlPlaneLabel = rawCpStatus || 'UNKNOWN';
  if (!onosConnected) {
    controlPlaneLabel = 'OFFLINE';
  } else if (onosHydrationCritical || enforcementStatus === 'CRITICAL') {
    controlPlaneLabel = 'CRITICAL';
  } else if (onosHydrationSoftBad || (isFiniteNumber(meters.pendingMeterOps) && meters.pendingMeterOps > 0) || (isFiniteNumber(meters.unreferencedMeters) && meters.unreferencedMeters > 0)) {
    controlPlaneLabel = 'DEGRADED';
  } else if (!rawCpStatus) {
    controlPlaneLabel = 'UNKNOWN';
  }
  if (controlPlaneLabel === 'READY' && (!onosConnected || isBadState(rawBackendStatus) || isBadState(enforcementStatus))) {
    controlPlaneLabel = isBadState(rawBackendStatus) ? rawBackendStatus : (enforcementStatus || 'DEGRADED');
  }
  const controlPlaneTone = pickTone(controlPlaneLabel);
  const controlPlaneScore = pickNumber(bh.control_plane?.score);

  // Data Plane badge
  const rawDpStatus = normalizeUpper(bh.data_plane?.status);
  const physIngressRequired =
    bh.infrastructure?.physical_ingress_required !== false &&
    normalizeUpper(bh.operational_mode || bh.infrastructure?.operational_mode) !== 'INTERNAL_ONLY';
  let dataPlaneLabel = rawDpStatus || 'UNKNOWN';
  if (!ovsConnected || bh.infrastructure?.ovs === false || (switchesCount !== null && switchesCount === 0)) {
    dataPlaneLabel = 'OFFLINE';
  } else if (dataPlaneLabel === 'READY' && (bh.infrastructure?.ovs_bridge_up === false || (physIngressRequired && bh.infrastructure?.bridge_port_attached === false))) {
    dataPlaneLabel = 'DEGRADED';
  }
  const dataPlaneTone = pickTone(dataPlaneLabel);
  const dataPlaneScore = pickNumber(bh.data_plane?.score);

  // Backend API badge
  let backendLabel = rawBackendStatus || 'UNKNOWN';
  let backendText = 'UNKNOWN';
  if (apiHealthyFlag === false || rawBackendStatus === 'CRITICAL' || rawBackendStatus === 'ERROR') {
    backendLabel = rawBackendStatus || 'ERROR';
    backendText = 'DEGRADED';
  } else if (rawBackendStatus === 'READY') {
    backendLabel = issues.length > 0 ? 'DEGRADED' : 'READY';
    backendText = issues.length > 0 ? 'DEGRADED' : 'ONLINE';
  } else if (rawBackendStatus === 'DEGRADED') {
    backendLabel = 'DEGRADED';
    backendText = 'DEGRADED';
  } else if (rawBackendStatus === 'DISCOVERING' || rawBackendStatus === 'BOOTING') {
    backendText = rawBackendStatus;
  } else if (rawBackendStatus) {
    backendText = rawBackendStatus;
  }
  const backendTone = pickTone(backendLabel);

  // Overall Health badge — never OPTIMAL/READY when any underlying domain/hydration/serializer/meter/DPI field is degraded/down/unknown/unauthenticated
  const rawOverallScore = pickNumber(bh.health_score);
  const hasCritical =
    rawBackendStatus === 'CRITICAL' ||
    rawBackendStatus === 'ERROR' ||
    enforcementStatus === 'CRITICAL' ||
    controlPlaneLabel === 'CRITICAL' ||
    controlPlaneLabel === 'OFFLINE' ||
    dataPlaneLabel === 'OFFLINE' ||
    onosHydrationCritical ||
    apiHealthyFlag === false;

  const hasSoftDegradation =
    rawBackendStatus === 'DEGRADED' ||
    rawBackendStatus === 'NOT_READY' ||
    rawBackendStatus === 'NOT READY' ||
    enforcementStatus === 'DEGRADED' ||
    controlPlaneLabel === 'DEGRADED' ||
    dataPlaneLabel === 'DEGRADED' ||
    onosHydrationSoftBad ||
    dpiBad ||
    (isFiniteNumber(meters.pendingMeterOps) && meters.pendingMeterOps > 0) ||
    (isFiniteNumber(meters.unreferencedMeters) && meters.unreferencedMeters > 0) ||
    (Array.isArray(bh.hard_failures) && bh.hard_failures.length > 0);

  const missingRequiredTruth =
    rawBackendStatus !== 'READY' ||
    controlPlaneLabel !== 'READY' ||
    dataPlaneLabel !== 'READY' ||
    rawOverallScore === null ||
    !onosConnected ||
    !ovsConnected ||
    !hasOnosDetails;

  let overallLabel;
  if (hasCritical) {
    overallLabel = rawBackendStatus === 'CRITICAL' || enforcementStatus === 'CRITICAL' || onosHydrationCritical ? 'CRITICAL' : 'DEGRADED';
  } else if (hasSoftDegradation) {
    overallLabel = 'DEGRADED';
  } else if (missingRequiredTruth || rawOverallScore < 80) {
    overallLabel = rawBackendStatus === 'DISCOVERING' ? 'DISCOVERING' : 'UNKNOWN';
  } else {
    overallLabel = 'OPTIMAL';
  }

  const overallTone = pickTone(overallLabel);
  const overallHealthy = overallLabel === 'OPTIMAL';

  return {
    isOffline: false,
    overallLabel,
    overallTone,
    overallScore: rawOverallScore,
    overallHealthy,
    controlPlaneLabel,
    controlPlaneTone,
    controlPlaneScore,
    dataPlaneLabel,
    dataPlaneTone,
    dataPlaneScore,
    backendLabel,
    backendTone,
    backendText,
    dpiLabel,
    dpiTone,
    onosDetails,
    meters,
    issues,
  };
};

export const getHostVerificationMeta = (host = {}) => {
  const isInfra = Boolean(
    host.is_infrastructure ||
    ['SWITCH', 'CONTROLLER', 'GATEWAY', 'INFRASTRUCTURE'].includes(normalizeUpper(host.role)) ||
    ['switch', 'controller', 'gateway', 'infrastructure'].includes(String(host.type || host.identity_type || '').toLowerCase()) ||
    String(host.primary_ip || host.ip || '').trim() === '10.10.10.1' ||
    String(host.mac_address || host.device_id || '').toLowerCase().trim() === '6e:8c:20:2a:6f:11'
  );

  const rawPolicy = host.policy_id || host.policy || host.trust_derived_policy || '';
  const policyUpper = normalizeUpper(rawPolicy);

  let policyLabel = 'UNKNOWN';
  if (policyUpper.includes('BLOCK') || policyUpper.includes('DROP')) policyLabel = 'BLOCK';
  else if (policyUpper.includes('ISOLATE') || policyUpper.includes('QUARANTINE')) policyLabel = 'ISOLATE';
  else if (policyUpper.includes('RATE') || policyUpper.includes('THROTTLE')) policyLabel = 'RATE_LIMIT';
  else if (policyUpper.includes('ALLOW') || policyUpper.includes('NORMAL') || policyUpper.includes('TRUST')) policyLabel = 'ALLOW';
  else if (policyUpper && policyUpper !== 'NONE') policyLabel = policyUpper.replace(/^POLICY_/, '').replace(/^MANUAL_/, '');

  const isManual = Boolean(
    host.manual_override === true ||
    host.manual_admin_lock === true ||
    host.is_manual === true ||
    String(host.policy_source || '').toUpperCase() === 'MANUAL' ||
    policyUpper.includes('MANUAL') ||
    (host.manual_override !== false && host.manual_action && String(host.manual_action).trim() !== '')
  );

  const rawVerify = normalizeUpper(host.verification_status);
  const rawLastTx = normalizeUpper(host.last_tx_status);
  const rawState = normalizeUpper(host.currentState || host.activity_state || host.status);

  let verificationState = 'UNKNOWN';
  if (isInfra) {
    verificationState = 'EXEMPT / NO POLICY';
  } else if (rawLastTx === 'CLEANUP_PENDING' || rawVerify === 'CLEANUP_PENDING') {
    verificationState = 'CLEANUP_PENDING';
  } else if (rawLastTx === 'OUTCOME_INDETERMINATE' || rawVerify === 'OUTCOME_INDETERMINATE') {
    verificationState = 'OUTCOME_INDETERMINATE';
  } else if (rawLastTx === 'FAILED' || rawVerify === 'FAILED' || rawLastTx === 'ROLLED_BACK' || rawVerify === 'ROLLED_BACK') {
    verificationState = 'FAILED';
  } else if (rawLastTx === 'ACCEPTED_PENDING' || rawLastTx === 'PENDING' || rawVerify === 'PENDING' || rawVerify === 'ACCEPTED_PENDING') {
    verificationState = 'PENDING';
  } else if (rawLastTx === 'OBSERVATION_ONLY' || rawVerify === 'OBSERVATION_ONLY') {
    verificationState = 'OBSERVATION_ONLY';
  } else if (rawVerify === 'NOT VERIFIED' || rawVerify === 'NOT_VERIFIED') {
    verificationState = 'NOT VERIFIED';
  } else if (rawVerify === 'VERIFIED') {
    verificationState = 'VERIFIED';
  } else if (rawVerify === 'OFFLINE' || rawState === 'OFFLINE') {
    verificationState = 'OFFLINE';
  } else if (rawVerify) {
    verificationState = rawVerify;
  }

  let verificationBadgeClass = 'text-slate-400 border-slate-500/30 bg-slate-500/10';
  if (verificationState === 'VERIFIED') {
    verificationBadgeClass = 'text-emerald-400 border-emerald-500/30 bg-emerald-500/10';
  } else if (verificationState === 'PENDING') {
    verificationBadgeClass = 'text-amber-300 border-amber-500/30 bg-amber-500/10';
  } else if (verificationState === 'CLEANUP_PENDING') {
    verificationBadgeClass = 'text-orange-300 border-orange-500/40 bg-orange-500/15 animate-pulse';
  } else if (verificationState === 'OUTCOME_INDETERMINATE') {
    verificationBadgeClass = 'text-orange-300 border-orange-500/40 bg-orange-500/15';
  } else if (verificationState === 'OBSERVATION_ONLY') {
    verificationBadgeClass = 'text-amber-300 border-amber-500/30 bg-amber-500/10';
  } else if (verificationState === 'FAILED' || verificationState === 'NOT VERIFIED') {
    verificationBadgeClass = 'text-rose-400 border-rose-500/30 bg-rose-500/10';
  } else if (verificationState === 'EXEMPT / NO POLICY') {
    verificationBadgeClass = 'text-slate-300 border-slate-500/30 bg-slate-500/10';
  }

  return {
    isInfra,
    policyLabel,
    isManual,
    sourceLabel: isInfra ? 'EXEMPT' : (isManual ? 'MANUAL' : 'AUTO'),
    verificationState,
    verificationBadgeClass,
    rateKbps: isFiniteNumber(host.rate_kbps) && host.rate_kbps > 0 ? host.rate_kbps : null,
  };
};

export const classifyActionResponse = (res, actionLabel = 'Action') => {
  const r = res && typeof res === 'object' ? res : {};
  const httpStatus = pickNumber(r.http_status, r.status);
  const statusUpper = normalizeUpper(r.status);
  const actionStatusUpper = normalizeUpper(r.action_status);
  const detail = r.detail || r.reason || r.error || r.message || '';

  if (httpStatus === 401) {
    return {
      kind: 'error',
      badge: '401 AUTH REQ',
      message: detail || 'Operator sign-in required (401)',
      httpStatus,
    };
  }
  if (httpStatus === 403) {
    return {
      kind: 'error',
      badge: '403 FORBIDDEN',
      message: detail || 'Authorization / explicit ticket required (403)',
      httpStatus,
    };
  }
  if (httpStatus === 409 || r.error_code === 'ERR_TRUST_UNKNOWN') {
    return {
      kind: 'error',
      badge: '409 CONFLICT',
      message: detail || 'Conflict — authoritative trust unknown (409)',
      httpStatus: httpStatus || 409,
    };
  }
  if (
    r.outcome_indeterminate ||
    statusUpper === 'OUTCOME_INDETERMINATE' ||
    actionStatusUpper === 'OUTCOME_INDETERMINATE'
  ) {
    return {
      kind: 'warning',
      badge: 'OUTCOME_INDETERMINATE',
      message: `${actionLabel} outcome indeterminate${detail ? `: ${detail}` : ' — verify switch state before retrying'}`,
      httpStatus,
    };
  }
  if (
    r.cleanup_pending ||
    statusUpper === 'CLEANUP_PENDING' ||
    actionStatusUpper === 'CLEANUP_PENDING'
  ) {
    return {
      kind: 'warning',
      badge: 'CLEANUP_PENDING',
      message: `${actionLabel} cleanup pending${detail ? `: ${detail}` : ' — awaiting controller cleanup confirmation'}`,
      httpStatus,
    };
  }
  if (
    httpStatus === 202 ||
    statusUpper === 'ACCEPTED_PENDING' ||
    statusUpper === 'PENDING' ||
    actionStatusUpper === 'PENDING' ||
    actionStatusUpper === 'ACCEPTED_PENDING' ||
    (r.ok === true && r.verified === false && statusUpper !== 'OBSERVATION_ONLY')
  ) {
    return {
      kind: 'pending',
      badge: 'PENDING',
      message: `${actionLabel} accepted (HTTP ${httpStatus || 202}) — awaiting switch verification`,
      httpStatus: httpStatus || 202,
    };
  }
  if (statusUpper === 'OBSERVATION_ONLY' || actionStatusUpper === 'OBSERVATION_ONLY') {
    return {
      kind: 'warning',
      badge: 'OBSERVATION_ONLY',
      message: `${actionLabel} recorded in observation-only mode (not verified on dataplane)`,
      httpStatus,
    };
  }
  const hasOk = Boolean(r.ok === true || r.success === true || statusUpper === 'SUCCESS' || actionStatusUpper === 'SUCCESS');
  if (hasOk && r.verified === true) {
    return {
      kind: r.response_lost ? 'warning' : 'success',
      badge: 'VERIFIED',
      message: r.response_lost
        ? `${actionLabel} verified on switch (HTTP response was lost; confirmed via controller journal)`
        : `${actionLabel} verified on switch`,
      httpStatus,
    };
  }
  if (hasOk) {
    return {
      kind: 'pending',
      badge: 'PENDING',
      message: r.response_lost
        ? `${actionLabel} accepted — HTTP response lost; awaiting switch verification`
        : `${actionLabel} accepted — verification not yet confirmed`,
      httpStatus,
    };
  }
  if (r.failure_kind === 'CLIENT_CANCELED') {
    return {
      kind: 'warning',
      badge: 'CANCELED',
      message: `${actionLabel} request canceled by client — verify switch state before retrying`,
      httpStatus,
    };
  }
  if (r.failure_kind === 'RESPONSE_LOST') {
    return {
      kind: 'warning',
      badge: 'UNKNOWN',
      message: `${actionLabel} HTTP response lost — enforcement outcome unknown; verify switch state before retrying`,
      httpStatus,
    };
  }
  return {
    kind: 'error',
    badge: statusUpper === 'ROLLED_BACK' ? 'ROLLED_BACK' : 'FAILED',
    message: detail || `${actionLabel} rejected by authority`,
    httpStatus,
  };
};
