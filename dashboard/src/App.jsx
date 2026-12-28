import { useState, useEffect, useCallback, useRef, useMemo } from 'react';
import Sidebar from './components/Sidebar';
import Header from './components/Header';
import StatGrid from './components/StatGrid';
import AlertPanel from './components/AlertPanel';
import HostMonitoring from './components/HostMonitoring';
import NetworkTopology from './components/NetworkTopology';
import FlowForensics from './components/FlowForensics';
import TrustScores from './components/TrustScores';
import Policies from './components/Policies';
import ZeroTrustDecision from './components/ZeroTrustDecision';
import ModelStats from './components/ModelStats';
import Settings from './components/Settings';
import MLPipeline from './components/MLPipeline';
import EnforcementTimeline from './components/EnforcementTimeline';
import { ApiService } from './services/ApiService';
import { filterVisibleDevices, isVisibleDevice } from './utils/deviceUtils';
import { evaluateHealthTruth, pickNumber, formatMetric } from './utils/truthfulness';
const normalizeId = (id = "") => {
  if (!id) return "";
  try {
    let prev = null;
    let result = String(id);
    // Recursive decode loop (Bug 5 Frontend Mirror)
    while (result !== prev) {
      prev = result;
      result = decodeURIComponent(result);
    }
    // Hard block against encoded leak
    if (result.includes('%')) return "";
    return result.trim().toLowerCase().replace(/[-.]/g, ':');
  } catch {
    return String(id).trim().toLowerCase().replace(/[-.]/g, ':');
  }
};

const App = () => {
  const [activeTab, setActiveTab] = useState('overview');
  const [enforcementLogs, setEnforcementLogs] = useState([]);
  const [dpiEvents, setDpiEvents] = useState([]);
  const [dpiSessions, setDpiSessions] = useState([]);
  const [dpiStats, setDpiStats] = useState({});
  const [dpiState, setDpiState] = useState({
    authRequired: true,
    forbidden: false,
    unavailable: false,
    error: 'Operator sign-in required (401)',
    loaded: false,
    status: 401,
  });
  
  // Timeline relies completely on fetchTimeline from the backend Execution Journal.
  const [health, setHealth] = useState({ status: 'connecting...', model_version: '...' });
  const [alerts, setAlerts] = useState([]);
  const [canonicalHostMap, setCanonicalHostMap] = useState({});
  const rawHosts = useMemo(() => Object.values(canonicalHostMap), [canonicalHostMap]);
  
  const [selectedDeviceId, setSelectedDeviceId] = useState(null);
  const [hoveredDeviceId, setHoveredDeviceId] = useState(null);
  const [showInfrastructure, setShowInfrastructure] = useState(false);
  const [operatorSession, setOperatorSession] = useState({ authenticated: false, operator: null, role: null });
  const operatorSessionRef = useRef(operatorSession);
  const activeTabRef = useRef(activeTab);
  const handleOperatorSessionChange = useCallback((nextSession) => {
    const normalized = nextSession?.authenticated
      ? { authenticated: true, operator: nextSession.operator, role: nextSession.role }
      : { authenticated: false, operator: null, role: null };
    operatorSessionRef.current = normalized;
    setOperatorSession(normalized);
    if (!normalized.authenticated) {
      setDpiEvents([]);
      setDpiSessions([]);
      setDpiStats({});
      setDpiState({
        authRequired: true,
        forbidden: false,
        unavailable: false,
        error: 'Operator sign-in required (401)',
        loaded: false,
        status: 401,
      });
    } else {
      setDpiState({
        authRequired: false,
        forbidden: false,
        unavailable: false,
        error: null,
        loaded: false,
        status: null,
      });
    }
  }, []);

  useEffect(() => {
    operatorSessionRef.current = operatorSession;
  }, [operatorSession]);
  useEffect(() => {
    activeTabRef.current = activeTab;
  }, [activeTab]);
  const [operatorTicket, setOperatorTicketState] = useState(() => ApiService.getTicket());

  const handleSetOperatorTicket = useCallback((val) => {
    ApiService.setTicket(val);
    setOperatorTicketState(val);
  }, []);

  const hosts = useMemo(() => {
     return rawHosts.filter(isVisibleDevice).map(h => {
         let role = h.role || 'UNKNOWN';
         const type = (h.type || h.identity_type || '').toLowerCase();
         const ip = h.primary_ip || h.ip || (Array.isArray(h.ips) ? h.ips[0] : '');
         const mac = String(h.mac || h.mac_address || h.device_id || '').toLowerCase();
         
         if (type.includes('controller') || h.name?.toLowerCase().includes('controller')) role = 'CONTROLLER';
         else if (type.includes('switch') || type.includes('ovs')) role = 'SWITCH';
         else if (type.includes('gateway') || ip === '10.10.10.1' || mac === '6e:8c:20:2a:6f:11') role = 'GATEWAY';
         else if (type.includes('validator') || h.name?.toLowerCase().includes('validator')) role = 'VALIDATOR';
         else if (type.includes('infrastructure')) role = 'INFRASTRUCTURE';
         else if (type === 'endpoint' || type === 'physical_endpoint' || type === 'host' || !!ip) role = 'ENDPOINT';
         
         const isInfra = Boolean(h.is_infrastructure || ['GATEWAY', 'SWITCH', 'CONTROLLER', 'INFRASTRUCTURE'].includes(role));
         return { ...h, role, is_infrastructure: isInfra };
     }).filter(h => {
         if (showInfrastructure) return true;
         if (['UNKNOWN', 'INFRASTRUCTURE'].includes(h.role)) return false;
         if (h.role === 'ENDPOINT' && (!h.primary_ip || h.primary_ip === 'No IP') && h.status === 'Offline') return false; 
         return true;
     });
  }, [rawHosts, showInfrastructure]);
  const [flows, setFlows] = useState([]);
  const avgTrust = useMemo(() => {
    const scored = hosts
      .map(h => h.trustScore ?? h.trust_score)
      .filter(v => typeof v === 'number' && Number.isFinite(v));
    if (!scored.length) return 0;
    return Math.round((scored.reduce((a, b) => a + b, 0) / scored.length) * 10) / 10;
  }, [hosts]);
  const [backendHealth, setBackendHealth] = useState({
      status: 'DISCOVERING',
      onos_connected: false,
      ovs_connected: false,
      hosts_synced: 0,
      switches: 0
  });

  // FIX 4: Poll Locking
  const lastActionTime = useRef(0);
  const lastWsPredictionRef = useRef(0);
  const wsRef = useRef(null);

  const lastSyncTimeRef = useRef(0);
  const [connectionStatus, setConnectionStatus] = useState('online'); // online, degraded, offline
  const [demoMode, setDemoMode] = useState(new URLSearchParams(window.location?.search || "").get('demo') === 'true');
  
  // Phase 7.1: SDN Discovery State
  const [onosStatus, setOnosStatus] = useState({ 
    state: 'INITIALIZING', 
    hosts: 0, 
    apps: [],
    is_ready: false 
  });
  
  const healthTruth = useMemo(
    () => evaluateHealthTruth(backendHealth, connectionStatus, dpiState, dpiStats),
    [backendHealth, connectionStatus, dpiState, dpiStats]
  );

  // Live stats derived from real API data (no fabricated zeros when fields missing or ONOS unavailable)
  const onosReadyForCounts = backendHealth?.onos_connected === true && connectionStatus !== 'offline';
  const stats = {
    flowCount: onosReadyForCounts ? pickNumber(backendHealth?.sdn_flows) : null,
    predictionCount: backendHealth?.runtime_telemetry?.predictions ?? flows.length,
    publishFailures: backendHealth?.runtime_telemetry?.publish_failures ?? 0,
    alertCount: alerts.length,
    hostCount: backendHealth?.host_breakdown?.total_hosts ?? hosts.length,
    hosts: hosts,
    avgTrust: avgTrust,
    latency: backendHealth?.inference_latency || '—',
    sdnFlows: onosReadyForCounts ? pickNumber(backendHealth?.sdn_flows) : null,
    pendingAddFlows: onosReadyForCounts ? pickNumber(backendHealth?.pending_add_flows) : null,
    activeVerifiedFlows: onosReadyForCounts ? pickNumber(backendHealth?.active_verified_flows) : null,
    activeVerifiedMeters: healthTruth.meters.activeVerifiedMeters,
    orphanMeters: healthTruth.meters.unreferencedMeters,
    meterMetrics: healthTruth.meters,
    connectionStatus: connectionStatus,
    backendState: backendHealth?.status || onosStatus.state,
    isSDNReady: healthTruth.overallHealthy,
    dropRules: onosReadyForCounts ? pickNumber(backendHealth?.drop_rules) : null,
    meterRules: healthTruth.meters.flowsWithMeters,
    mirrorRules: backendHealth?.mirror_check_ok === false ? null : pickNumber(backendHealth?.mirror_rules),
    mirrorCheckOk: backendHealth?.mirror_check_ok,
    verificationSuccess: pickNumber(backendHealth?.verification_success),
    verificationFailed: pickNumber(backendHealth?.verification_failed),
    historicalVerificationSuccess: pickNumber(backendHealth?.historical_verification_success, backendHealth?.verification_success),
    historicalVerificationFailed: pickNumber(backendHealth?.historical_verification_failed, backendHealth?.verification_failed),
  };

  const fetchDpiTelemetry = useCallback(async () => {
    if (!operatorSessionRef.current?.authenticated) {
      setDpiEvents([]);
      setDpiSessions([]);
      setDpiStats({});
      setDpiState({ authRequired: true, forbidden: false, unavailable: false, error: 'Operator sign-in required (401)', loaded: false, status: 401 });
      return;
    }
    const [evRes, sessRes, stRes] = await Promise.all([
      ApiService.getDpiEvents({ limit: 100 }),
      ApiService.getDpiSessions({ limit: 100 }),
      ApiService.getDpiStats(),
    ]);
    const authFail = [evRes, sessRes, stRes].find(r => r && (r.auth_required || r.status === 401));
    if (authFail) {
      setDpiEvents([]);
      setDpiSessions([]);
      setDpiStats({});
      setDpiState({ authRequired: true, forbidden: false, unavailable: false, error: authFail.error || 'Operator sign-in required (401)', loaded: false, status: 401 });
      return;
    }
    const forbFail = [evRes, sessRes, stRes].find(r => r && (r.forbidden || r.status === 403));
    if (forbFail) {
      setDpiEvents([]);
      setDpiSessions([]);
      setDpiStats({});
      setDpiState({ authRequired: false, forbidden: true, unavailable: false, error: forbFail.error || 'Forbidden (403)', loaded: false, status: 403 });
      return;
    }
    const unavailFail = [evRes, sessRes, stRes].find(r => !r || r.ok === false);
    if (unavailFail) {
      setDpiEvents([]);
      setDpiSessions([]);
      setDpiStats({});
      setDpiState({ authRequired: false, forbidden: false, unavailable: true, error: unavailFail?.error || 'DPI forensics API unavailable', loaded: false, status: unavailFail?.status ?? null });
      return;
    }
    setDpiEvents(Array.isArray(evRes?.events) ? evRes.events : []);
    setDpiSessions(Array.isArray(sessRes?.sessions) ? sessRes.sessions : []);
    setDpiStats(stRes || {});
    setDpiState({ authRequired: false, forbidden: false, unavailable: false, error: null, loaded: true, status: 200 });
  }, []);

  useEffect(() => {
    if (activeTab !== 'analytics' || !operatorSession?.authenticated) return undefined;
    const timer = setTimeout(() => {
      fetchDpiTelemetry();
    }, 0);
    return () => clearTimeout(timer);
  }, [activeTab, operatorSession?.authenticated, fetchDpiTelemetry]);


  // Polling for health and telemetry
  useEffect(() => {
    let isMounted = true;
    let consecutiveFailures = 0;
    let prevStatus = 'online';

    const fetchSession = async () => {
      try {
        const sess = await ApiService.getSession();
        if (isMounted && sess?.authenticated) {
          handleOperatorSessionChange({ authenticated: true, operator: sess.operator, role: sess.role });
        }
      } catch {
        // Ignore unauthenticated boot probe
      }
    };
    fetchSession();

    lastSyncTimeRef.current = Date.now();
    const fetchTimeline = async () => {
      try {
        const timelineData = await ApiService.getGlobalEnforcementHistory();
        if (timelineData && isMounted) {
          let logs = Array.isArray(timelineData) ? timelineData : (timelineData.history || timelineData.data || []);
          logs = logs.map(ev => {
            if (ev.data) {
                const rawSt = String(ev.data.status || '').toUpperCase();
                const evtType = String(ev.data.event_type || ev.type || '').toUpperCase();
                const normalizedStatus =
                  rawSt === 'SUCCESS' || rawSt === 'VERIFIED' || rawSt === 'COMPLETED' || rawSt === 'OVS_VERIFIED' || evtType === 'FLOW VERIFIED' || evtType === 'ACTION INSTALLED' ? 'SUCCESS' :
                  rawSt === 'INTERRUPTED_ON_RESTART' || evtType === 'INTERRUPTED_ON_RESTART' ? 'INTERRUPTED_ON_RESTART' :
                  rawSt === 'ROLLBACK_SKIPPED_UNVERIFIED' || evtType === 'ROLLBACK_SKIPPED_UNVERIFIED' ? 'ROLLBACK_SKIPPED_UNVERIFIED' :
                  rawSt === 'CLEANUP_PENDING' || evtType === 'CLEANUP_PENDING' ? 'CLEANUP_PENDING' :
                  rawSt === 'OUTCOME_INDETERMINATE' || evtType === 'OUTCOME_INDETERMINATE' ? 'OUTCOME_INDETERMINATE' :
                  rawSt === 'ROLLED_BACK' || rawSt === 'ROLLBACK' || evtType === 'ROLLBACK' || evtType === 'FLOW VERIFY FAILED' ? 'ROLLED_BACK' :
                  rawSt === 'REJECTED' ? 'REJECTED' :
                  rawSt === 'OBSERVATION_ONLY' || evtType === 'OBSERVATION_ONLY' ? 'OBSERVATION_ONLY' :
                  rawSt === 'FAILED' || rawSt === 'VERIFICATION_FAILED' || rawSt === 'ROLLBACK_FAILED' || evtType === 'ACTION FAILED' ? 'FAILED' : 'PENDING';
                return {
                    ...ev,
                    actionId: ev.data.tx_id,
                    targetMac: ev.data.mac,
                    targetIp: ev.data.ip,
                    action: (ev.data.action || '').toUpperCase(),
                    status: normalizedStatus
                };
            }
            return ev;
          });
          setEnforcementLogs(logs);
        }
      } catch (err) {
        console.error("Timeline fetch failed:", err);
      }
    };
    fetchTimeline();

    const fetchInitialFlows = async () => {
      try {
        const flowsData = await ApiService.getFlows();
        if (flowsData?.flows && isMounted) {
          const activeFlows = flowsData.flows.filter(f => !f.is_stale);
          setFlows(activeFlows);
        }
      } catch (err) {
        console.error("Initial flows fetch failed:", err);
      }
    };
    fetchInitialFlows();

    const fetchData = async () => {
      // Phase 7C: Skip poll if manual action was just applied (< 2s ago)
      if (Date.now() - lastActionTime.current < 2000) return;

      if (!isMounted) return;
      
      const healthStart = Date.now();
      let healthData = null;
      try {
        healthData = await ApiService.getHealth();
        const healthDuration = Date.now() - healthStart;
        console.log(`[API-LATENCY] /health took ${healthDuration} ms`);
      } catch (err) {
        console.error("Health fetch failed:", err);
      }

      if (!isMounted) return;

      if (healthData && healthData.status !== 'OFFLINE' && healthData.status !== 'offline') {
        consecutiveFailures = 0;
        if (prevStatus !== 'online') {
          console.log("[BACKEND-STATUS] OFFLINE -> ONLINE");
          setConnectionStatus('online');
          prevStatus = 'online';
        }
        
        setBackendHealth(healthData);
        console.log(`[DEBUG-OVS] Frontend Received - OVS Connected: ${healthData.infrastructure?.ovs}, ONOS Connected: ${healthData.infrastructure?.onos}`);

        const fetchTelemetry = async (name, apiCall, setter) => {
          const start = Date.now();
          try {
            const res = await apiCall();
            const duration = Date.now() - start;
            console.log(`[API-LATENCY] ${name} took ${duration} ms`);
            if (isMounted && res) {
              setter(res);
            }
          } catch (err) {
            console.error(`[API-ERROR] ${name} fetch failed:`, err);
          }
        };

        fetchTelemetry('/sdn/snapshot', () => ApiService.getSnapshot(), (snapshotData) => {
          setHealth({ ...healthData, snapshot: snapshotData });
          lastSyncTimeRef.current = Date.now();
          setOnosStatus(prev => ({
            ...prev,
            state: snapshotData.state || 'DISCONNECTED',
            is_ready: snapshotData.sdn_ready || false,
            safe_mode: snapshotData.safe_mode || false
          }));
        });

        // Hosts
        fetchTelemetry('/hosts', () => ApiService.getHosts(), (hostsData) => {
          const rawHosts = Array.isArray(hostsData) ? hostsData : (hostsData?.hosts || []);
          
          // Apply shared 10.10.10.0/24 visibility rule consistently without merging duplicate IPs
          const activeHosts = filterVisibleDevices(rawHosts);
          
          // Update the ONOS status counts to match EXACTLY the filtered visible devices
          setOnosStatus(prev => ({ ...prev, hosts: activeHosts.length }));
          
          setCanonicalHostMap(prev => {
            const next = {};
            let updated = false;
            if (activeHosts.length === 0 && Object.keys(prev).length > 0) return next;
            
            activeHosts.forEach(rawHost => {
                const id = normalizeId(rawHost.device_id || rawHost.mac);
                if (!id) return;
                // Exclusively use the current authoritative ONOS state for policy/trust, 
                // but preserve UI telemetry fields that ONOS doesn't track.
                const existing = prev[id];
                const merged = { 
                    ...rawHost, 
                    device_id: id,
                    telemetry_confidence: existing?.telemetry_confidence,
                    prediction_confidence: existing?.prediction_confidence,
                    anomaly_score: existing?.anomaly_score
                };
                next[id] = merged;
                
                if (!existing || JSON.stringify(existing) !== JSON.stringify(merged)) {
                    updated = true;
                }
            });
            
            // If host count changed (e.g. host removed), mark updated
            if (Object.keys(next).length !== Object.keys(prev).length) {
                updated = true;
            }
            
            return updated ? next : prev;
          });
        });

        // Alerts
        fetchTelemetry('/alerts', () => ApiService.getAlerts(), (alertsData) => {
          if (alertsData.alerts) {
            setAlerts(prev => JSON.stringify(prev) !== JSON.stringify(alertsData.alerts) ? alertsData.alerts : prev);
          }
        });

        // Timeline (Execution Journal)
        fetchTimeline();

        // Flows
        fetchTelemetry('/flows', () => ApiService.getFlows(), (flowsData) => {
          if (flowsData && flowsData.ok !== false && flowsData.flows) {
            const activeFlows = flowsData.flows.filter(f => !f.is_stale);
            if (activeFlows.length === 0) {
              // Preserve live WebSocket flows during transient ONOS proxy timeouts/empty windows
              const wsRecentlyActive = (Date.now() - lastWsPredictionRef.current) < 30000;
              if (flowsData.onos_reachable !== false && !wsRecentlyActive && flowsData.flows.length === 0) {
                setFlows([]);
              }
            } else {
              setFlows(prev => {
                  const newIds = new Set(activeFlows.map(f => f.prediction_id || f.flow_id));
                  const filtered = prev.filter(f => !newIds.has(f.prediction_id || f.flow_id));
                  const combined = [...activeFlows, ...filtered];
                  combined.sort((a, b) => {
                      const tA = a.time || a.timestamp || 0;
                      const tB = b.time || b.timestamp || 0;
                      return tB - tA;
                  });
                  return combined.slice(0, 50);
              });
            }
          }
        });

        // OnosConsole
        fetchTelemetry('/telemetry/onos_console', () => ApiService.getOnosConsole(), (onosData) => {
          setHealth(prev => ({ ...prev, onos: onosData }));
        });

        // A1.3.1 Auth- & tab-gated DPI Forensics polling (prevents unauthenticated 401 spam)
        if (operatorSessionRef.current?.authenticated && activeTabRef.current === 'analytics') {
          fetchDpiTelemetry();
        }

      } else {
        consecutiveFailures += 1;
        console.warn(`[HEALTH-FAIL] Health check failed. Consecutive failures: ${consecutiveFailures}`);
        if (consecutiveFailures >= 3 && prevStatus === 'online') {
          console.log("[BACKEND-STATUS] ONLINE -> OFFLINE");
          setConnectionStatus('offline');
          prevStatus = 'offline';
        }
      }
    };

    // Phase 7C: Heartbeat Watchdog (10s)
    const watchdog = setInterval(() => {
        if (Date.now() - lastSyncTimeRef.current > 10000) {
            if (prevStatus === 'online') {
              console.log("[BACKEND-STATUS] ONLINE -> OFFLINE");
              setConnectionStatus('offline');
              prevStatus = 'offline';
            }
            console.warn("⚠️ HEARTBEAT LOST: Backend unreachable for 10s");
        }
    }, 5000);

    fetchData();
    const interval = setInterval(fetchData, 2000); // 2s Polling (Phase 7C)

    return () => {
      isMounted = false;
      clearInterval(interval);
      clearInterval(watchdog);
    };
  }, [fetchDpiTelemetry, handleOperatorSessionChange]);

  // Authenticated WebSocket Integration (DEC-P2-02: relies on same-origin HttpOnly cookie; no URL query secrets)
  const isWsAuthenticated = Boolean(operatorSession?.authenticated);
  useEffect(() => {
    if (!isWsAuthenticated) {
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
      return;
    }

    let isMounted = true;
    let ws;
    let reconnectTimeout;
    let reconnectDelay = 1000;
    const MAX_RECONNECT_DELAY = 30000;

    const connectWS = () => {
      if (!isMounted) return;

      const wsProto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      console.log(`🔌 Connecting to authenticated WebSocket (Delay: ${reconnectDelay}ms)...`);
      ws = new WebSocket(`${wsProto}//${window.location.host}/ws`);
      wsRef.current = ws;

      ws.onopen = () => {
        console.log("✅ WebSocket Connected");
        reconnectDelay = 1000; // Reset delay on success
      };

      ws.onmessage = (event) => {
        try {
          const msg = JSON.parse(event.data);

          if (msg.type === "TELEMETRY_UPDATE") {
              const payload = msg.host;
              if (!payload || !payload.device_id) return;
              setCanonicalHostMap(prev => {
                  const id = normalizeId(payload.device_id);
                  const existing = prev[id];
                  if (!existing) return prev; // WS Guard

                  // Only merge telemetry fields, bypass ONOS version guard (it applies to security state)
                  return {
                      ...prev,
                      [id]: {
                          ...existing,
                          vendor: payload.vendor !== undefined ? payload.vendor : existing.vendor,
                          os: payload.os !== undefined ? payload.os : existing.os,
                          last_seen: payload.last_seen !== undefined ? payload.last_seen : existing.last_seen,
                          switch_id: payload.switch_id !== undefined ? payload.switch_id : existing.switch_id,
                          switch_port: payload.switch_port !== undefined ? payload.switch_port : existing.switch_port,
                          telemetry_confidence: payload.telemetry_confidence !== undefined ? payload.telemetry_confidence : existing.telemetry_confidence,
                          telemetry_seq: payload.telemetry_seq !== undefined ? payload.telemetry_seq : existing.telemetry_seq,
                          prediction_confidence: payload.prediction_confidence !== undefined ? payload.prediction_confidence : existing.prediction_confidence,
                          anomaly_score: payload.anomaly_score !== undefined ? payload.anomaly_score : existing.anomaly_score,
                          attack_streak: payload.attack_streak !== undefined ? payload.attack_streak : existing.attack_streak,
                          enforcement_reason: payload.enforcement_reason !== undefined ? payload.enforcement_reason : existing.enforcement_reason
                      }
                  };
              });
              return;
          }

          if (msg.type === "PREDICTION_EVENT") {
              const data = msg.data;
              if (!data) return;
              lastWsPredictionRef.current = Date.now();
              const tsMs = (data.timestamp && data.timestamp < 1e12) ? data.timestamp * 1000 : (data.timestamp || Date.now());

              const newFlow = {
                  prediction_id: data.prediction_id,
                  flow_id: data.flow_id,
                  source_ip: data.src_ip,
                  destination_ip: data.dst_ip,
                  host: data.host || data.src_ip,
                  protocol: data.protocol,
                  src_port: data.src_port,
                  dst_port: data.dst_port,
                  time: tsMs,
                  timestamp: tsMs,
                  prediction: data.prediction,
                  confidence: data.confidence,
                  anomaly_score: data.if_score,
                  if_score: data.if_score,
                  features: data.features,
                  feature_count: data.feature_count,
                  is_final: data.is_final,
                  is_stale: false,
                  action: data.action || "RECEIVED",
                  mac: data.mac
              };

              setFlows(prev => {
                  const updated = [newFlow, ...prev.filter(f => (f.prediction_id || f.flow_id) !== (newFlow.prediction_id || newFlow.flow_id))];
                  return updated.slice(0, 50); // Phase 7 Telemetry Window
              });
              return;
          }

          if (msg.type === "ENFORCEMENT_EVENT") {
              const data = msg.data;
              if (!data) return;
              setEnforcementLogs(prev => {
                  const updated = [data, ...prev];
                  return updated.slice(0, 100);
              });
              return;
          }
        } catch (e) {
          console.error("WS parse error:", e);
        }
      };

      ws.onclose = (closeEv) => {
        if (!isMounted) return;
        wsRef.current = null;
        if (closeEv?.code === 1008) {
          console.warn("🔒 WebSocket closed due to missing/expired session authentication (1008).");
          return;
        }
        console.warn("❌ WebSocket Disconnected. Reconnecting...");
        reconnectTimeout = setTimeout(() => {
          reconnectDelay = Math.min(reconnectDelay * 2, MAX_RECONNECT_DELAY);
          connectWS();
        }, reconnectDelay);
      };

      ws.onerror = (err) => {
        console.error("WS Error:", err);
        ws.close();
      };
    };

    connectWS();

    return () => {
      isMounted = false;
      if (reconnectTimeout) clearTimeout(reconnectTimeout);
      if (ws) ws.close();
      wsRef.current = null;
    };
  }, [isWsAuthenticated]);

  // PHASE 6: Debug Logging
  console.log("HOSTS RECEIVED", hosts);
  const visibleHosts = hosts.filter(h => h && (h.device_id || h.ip));
  console.log("VISIBLE HOSTS", visibleHosts.length);

  const refreshHosts = useCallback(async () => {
    try {
      const [hostsData, alertsData, flowsData] = await Promise.all([
        ApiService.getHosts(),
        ApiService.getAlerts(),
        ApiService.getFlows()
      ]);
      const rawHosts = filterVisibleDevices(Array.isArray(hostsData) ? hostsData : (hostsData?.hosts || []));
      setCanonicalHostMap(prev => {
        const next = { ...prev };
        let updated = false;
        if (rawHosts.length === 0 && Object.keys(next).length > 0) return next;
        rawHosts.forEach(rawHost => {
          const id = normalizeId(rawHost.device_id || rawHost.mac_address);
          if (!id) return;
          const existing = next[id];
          const newVersion = rawHost.version || 0;
          const currentVersion = existing?.version || 0;
          const canUpdate = !existing || rawHost.version == null || newVersion >= currentVersion;
          if (canUpdate) {
            const merged = { ...(existing || {}), ...rawHost, device_id: id, version: newVersion || currentVersion || 1 };
            if (!existing || JSON.stringify(existing) !== JSON.stringify(merged)) {
              next[id] = merged;
              updated = true;
            }
          }
        });
        return updated ? next : prev;
      });
      if (alertsData.alerts) {
        setAlerts(prev => JSON.stringify(prev) !== JSON.stringify(alertsData.alerts) ? alertsData.alerts : prev);
      }
      if (flowsData.flows) {
        const activeFlows = flowsData.flows.filter(f => !f.is_stale);
        setFlows(activeFlows.slice(0, 20));
      }
    } catch (err) {
      console.error("Refresh hosts failed:", err);
    }
  }, []);

  const handleAction = useCallback(async () => {
    lastActionTime.current = Date.now();
    try {
      await refreshHosts();
    } catch (err) {
      console.error('[ACTION-REFRESH] Failed:', err);
    }
  }, [refreshHosts]);

  const handleRegister = useCallback(async (data) => {
    const result = await ApiService.registerDevice(data);
    if (result.success || result.status === 'success') {
      const [hostsData, alertsData, flowsData] = await Promise.all([
        ApiService.getHosts(),
        ApiService.getAlerts(),
        ApiService.getFlows()
      ]);
      const rawHosts = filterVisibleDevices(Array.isArray(hostsData) ? hostsData : (hostsData?.hosts || []));
      setCanonicalHostMap(prev => {
        const next = { ...prev };
        let updated = false;

        // Transient empty protection
        if (rawHosts.length === 0 && Object.keys(next).length > 0) return next;

        rawHosts.forEach(rawHost => {
          const id = normalizeId(rawHost.device_id || rawHost.mac_address);
          if (!id) return;

          const existing = next[id];
          const newVersion = rawHost.version || 0;
          const currentVersion = existing?.version || 0;
          
          if (!existing || rawHost.version == null || newVersion >= currentVersion) {
            const merged = { ...(existing || {}), ...rawHost, device_id: id, version: newVersion || currentVersion || 1 };
            if (!existing || JSON.stringify(existing) !== JSON.stringify(merged)) {
              next[id] = merged;
              updated = true;
            }
          }
        });
        return updated ? next : prev;
      });
      if (alertsData.alerts) setAlerts(alertsData.alerts);
      if (flowsData.flows) {
        const activeFlows = flowsData.flows.filter(f => !f.is_stale);
        setFlows(activeFlows);
      }
    }
    return result;
  }, []);

  return (
    <div className="flex h-screen bg-[#020617] overflow-hidden font-sans text-slate-200">
        <Sidebar activeTab={activeTab} setActiveTab={setActiveTab} health={backendHealth} healthTruth={healthTruth} />

        <div className="flex-1 flex flex-col min-w-0 overflow-y-auto p-6 custom-scrollbar relative z-10">
          <Header
            health={health}
            healthTruth={healthTruth}
            stats={stats}
            demoMode={demoMode}
            setDemoMode={setDemoMode}
            operatorSession={operatorSession}
            setOperatorSession={handleOperatorSessionChange}
            operatorTicket={operatorTicket}
            setOperatorTicket={handleSetOperatorTicket}
          />

          {/* Phase 6.4: Dual-Domain System Readiness Panel (no fabricated scores/latency/ONLINE badges) */}
          {(() => {
            const badgeCls = (tone) =>
              tone === 'ok'
                ? 'bg-emerald-500/20 text-emerald-400 border border-emerald-500/30'
                : tone === 'error'
                ? 'bg-rose-500/20 text-rose-400 border border-rose-500/30'
                : tone === 'unknown'
                ? 'bg-slate-500/20 text-slate-300 border border-slate-500/30'
                : 'bg-amber-500/20 text-amber-400 border border-amber-500/30';
            const badgeText = (tone, label) => (tone === 'ok' ? `✓ ${label}` : tone === 'error' ? `✗ ${label}` : tone === 'unknown' ? `? ${label}` : `⚠ ${label}`);
            return (
              <div className="mx-8 mt-4 p-5 bg-[#0b1329] border border-white/5 rounded-3xl shadow-2xl grid grid-cols-2 md:grid-cols-4 gap-4">
                {/* Control Plane */}
                <div className="p-3.5 bg-white/5 rounded-2xl border border-white/5 flex flex-col justify-between">
                  <div className="flex items-center justify-between">
                    <span className="text-white/40 text-[9px] font-black uppercase tracking-wider">Control Plane</span>
                    <div className={`px-2 py-0.5 rounded text-[8px] font-black uppercase ${badgeCls(healthTruth.controlPlaneTone)}`}>
                      {badgeText(healthTruth.controlPlaneTone, healthTruth.controlPlaneLabel)}
                    </div>
                  </div>
                  <div className="flex items-baseline justify-between mt-2">
                    <div className="flex items-baseline gap-1">
                      <span className="text-xl font-black text-white font-mono">{formatMetric(healthTruth.controlPlaneScore)}</span>
                      <span className="text-white/40 text-xs font-bold">/100</span>
                    </div>
                    <div className="flex flex-col items-end">
                      <span className="text-[8px] text-slate-500 font-bold uppercase tracking-widest">Heartbeat</span>
                      <span className="text-[10px] text-brand font-mono">
                        {typeof backendHealth.metrics?.onos_response_time_ms === 'number' && Number.isFinite(backendHealth.metrics.onos_response_time_ms)
                          ? `${backendHealth.metrics.onos_response_time_ms.toFixed(0)} ms`
                          : '—'}
                      </span>
                    </div>
                  </div>
                </div>

                {/* Data Plane */}
                <div className="p-3.5 bg-white/5 rounded-2xl border border-white/5 flex flex-col justify-between">
                  <div className="flex items-center justify-between">
                    <span className="text-white/40 text-[9px] font-black uppercase tracking-wider">Data Plane</span>
                    <div className={`px-2 py-0.5 rounded text-[8px] font-black uppercase ${badgeCls(healthTruth.dataPlaneTone)}`}>
                      {badgeText(healthTruth.dataPlaneTone, healthTruth.dataPlaneLabel)}
                    </div>
                  </div>
                  <div className="flex items-baseline justify-between mt-2">
                    <div className="flex items-baseline gap-1">
                      <span className="text-xl font-black text-white font-mono">{formatMetric(healthTruth.dataPlaneScore)}</span>
                      <span className="text-white/40 text-xs font-bold">/100</span>
                    </div>
                    <div className="flex flex-col items-end">
                      <span className="text-[8px] text-slate-500 font-bold uppercase tracking-widest">OVS Sync</span>
                      <span className="text-[10px] text-brand font-mono">{backendHealth.timestamp ? new Date(backendHealth.timestamp * 1000).toLocaleTimeString('en-US', { hour12: false }) : '—'}</span>
                    </div>
                  </div>
                </div>

                {/* Backend */}
                <div className="p-3.5 bg-white/5 rounded-2xl border border-white/5 flex flex-col justify-between">
                  <div className="flex items-center justify-between">
                    <span className="text-white/40 text-[9px] font-black uppercase tracking-wider">Backend API</span>
                    <div className={`px-2 py-0.5 rounded text-[8px] font-black uppercase ${badgeCls(healthTruth.backendTone)}`}>
                      {badgeText(healthTruth.backendTone, healthTruth.backendLabel)}
                    </div>
                  </div>
                  <div className="flex items-baseline justify-between mt-2">
                    <div className="flex items-baseline gap-1">
                      <span className={`text-xl font-black font-mono ${healthTruth.backendTone === 'ok' ? 'text-emerald-400' : healthTruth.backendTone === 'error' ? 'text-rose-400' : healthTruth.backendTone === 'unknown' ? 'text-slate-300' : 'text-amber-400'}`}>
                        {healthTruth.backendText}
                      </span>
                      <span className="text-white/40 text-[9px] font-bold uppercase">{backendHealth?.version || '—'}</span>
                    </div>
                    <div className="flex flex-col items-end">
                      <span className="text-[8px] text-slate-500 font-bold uppercase tracking-widest">Last Sync</span>
                      <span className="text-[10px] text-slate-300 font-mono">{backendHealth.timestamp ? new Date(backendHealth.timestamp * 1000).toLocaleTimeString('en-US', { hour12: false }) : '—'}</span>
                    </div>
                  </div>
                </div>

                {/* Overall Health */}
                <div className="group relative p-3.5 bg-gradient-to-br from-brand/10 to-transparent rounded-2xl border border-brand/20 flex flex-col justify-between shadow-[0_0_15px_rgba(59,130,246,0.05)] cursor-help">
                  <div className="flex items-center justify-between">
                    <span className="text-brand text-[9px] font-black uppercase tracking-wider">Overall Health</span>
                    <div className={`px-2 py-0.5 rounded text-[8px] font-black uppercase ${badgeCls(healthTruth.overallTone)}`}>
                      {badgeText(healthTruth.overallTone, healthTruth.overallLabel)}
                    </div>
                  </div>
                  <div className="flex items-baseline justify-between mt-2">
                    <div className="flex items-baseline gap-1">
                      <span className="text-xl font-black text-white font-mono">{formatMetric(healthTruth.overallScore)}</span>
                      <span className="text-white/40 text-xs font-bold">/100</span>
                    </div>
                    <div className="flex flex-col items-end">
                      <span className="text-[8px] text-slate-500 font-bold uppercase tracking-widest">DPI</span>
                      <span className={`text-[10px] font-mono font-bold ${healthTruth.dpiTone === 'ok' ? 'text-emerald-400' : healthTruth.dpiTone === 'error' ? 'text-rose-400' : healthTruth.dpiTone === 'unknown' ? 'text-slate-400' : 'text-amber-400'}`}>
                        {healthTruth.dpiLabel}
                      </span>
                    </div>
                  </div>

                  {/* Breakdown + Truthfulness Issues Tooltip */}
                  {(backendHealth.overall_breakdown || healthTruth.issues.length > 0) && (
                    <div className="absolute left-1/2 -translate-x-1/2 top-full mt-2 w-64 p-3 bg-slate-900/95 border border-white/10 rounded-xl shadow-2xl backdrop-blur-xl hidden group-hover:block z-50">
                      {backendHealth.overall_breakdown && (
                        <>
                          <div className="font-black text-white text-[9px] uppercase tracking-wider mb-2 pb-1 border-b border-white/10">
                            Score Breakdown
                          </div>
                          <div className="space-y-1 font-mono text-[9px] mb-2">
                            {Object.entries(backendHealth.overall_breakdown).map(([key, val]) => (
                              <div key={key} className="flex justify-between">
                                <span className="text-slate-400">{key}</span>
                                <span className={val < 0 ? 'text-red-400 font-bold' : 'text-emerald-400 font-bold'}>
                                  {val > 0 ? '+' : ''}{val}
                                </span>
                              </div>
                            ))}
                          </div>
                        </>
                      )}
                      {healthTruth.issues.length > 0 && (
                        <>
                          <div className="font-black text-amber-300 text-[9px] uppercase tracking-wider mb-1 pt-1 border-t border-white/10">
                            Active Conditions
                          </div>
                          <div className="space-y-0.5 font-mono text-[9px] text-amber-200">
                            {healthTruth.issues.map((issue, idx) => (
                              <div key={idx}>• {issue}</div>
                            ))}
                          </div>
                        </>
                      )}
                    </div>
                  )}
                </div>
              </div>
            );
          })()}

          {/* Compact Infrastructure Status Strip */}
          <div className="mx-8 mt-3 px-5 py-2.5 bg-[#0b1329]/80 border border-white/5 rounded-2xl flex flex-wrap items-center justify-between gap-4">
              <div className="flex items-center gap-2.5">
                  <div className={`w-2.5 h-2.5 rounded-full ${
                    healthTruth.overallTone === 'ok'
                      ? 'bg-emerald-500 shadow-[0_0_8px_#10b981]'
                      : healthTruth.overallTone === 'error'
                      ? 'bg-rose-500'
                      : healthTruth.overallTone === 'unknown'
                      ? 'bg-slate-400'
                      : 'bg-amber-500 animate-pulse'
                  }`}></div>
                  <span className="text-white text-xs font-black uppercase tracking-wider">SDN Engine: {healthTruth.overallLabel}</span>
                  <span className="text-white/30 text-[10px] font-bold">{formatMetric(backendHealth.hosts_synced)} Hosts | {formatMetric(backendHealth.switches)} Switches</span>
              </div>
              <div className="flex flex-wrap items-center gap-3">
                  {[
                      { key: 'api_healthy', label: 'API', val: connectionStatus === 'offline' ? false : backendHealth.infrastructure?.api_healthy },
                      { key: 'onos', label: 'ONOS', val: backendHealth.onos_connected === false ? false : (healthTruth.controlPlaneTone === 'ok' ? backendHealth.infrastructure?.onos : (healthTruth.controlPlaneTone === 'unknown' ? null : false)) },
                      { key: 'ovs', label: 'OVS', val: backendHealth.ovs_connected === false ? false : (healthTruth.dataPlaneTone === 'ok' ? backendHealth.infrastructure?.ovs : (healthTruth.dataPlaneTone === 'unknown' ? null : false)) },
                      { key: 'controller_connected', label: 'SDN', val: healthTruth.controlPlaneTone === 'ok' ? backendHealth.infrastructure?.controller_connected : (healthTruth.controlPlaneTone === 'unknown' ? null : false) },
                      { key: 'nat', label: 'Gateway', val: backendHealth.infrastructure?.nat },
                      { key: 'internet', label: 'Internet', val: backendHealth.infrastructure?.internet },
                  ].map((comp) => {
                      const isUp = comp.val === true;
                      const isUnknown = comp.val === undefined || comp.val === null;
                      return (
                          <div key={comp.key} className="flex items-center gap-1">
                              <span className={`text-[10px] font-black ${isUp ? 'text-emerald-400' : isUnknown ? 'text-slate-400' : 'text-rose-400'}`}>{isUp ? '✓' : isUnknown ? '?' : '✗'}</span>
                              <span className={`text-[10px] font-bold uppercase tracking-wider ${isUp ? 'text-emerald-400/80' : isUnknown ? 'text-slate-400' : 'text-rose-400/80'}`}>{comp.label}</span>
                          </div>
                      );
                  })}
                  <div className="flex items-center gap-1">
                      <span className={`text-[10px] font-black ${healthTruth.dpiTone === 'ok' ? 'text-emerald-400' : healthTruth.dpiTone === 'unknown' ? 'text-slate-400' : healthTruth.dpiTone === 'error' ? 'text-rose-400' : 'text-amber-400'}`}>
                        {healthTruth.dpiTone === 'ok' ? '✓' : healthTruth.dpiTone === 'unknown' ? '?' : healthTruth.dpiTone === 'error' ? '✗' : '!'}
                      </span>
                      <span className={`text-[10px] font-bold uppercase tracking-wider ${healthTruth.dpiTone === 'ok' ? 'text-emerald-400/80' : healthTruth.dpiTone === 'unknown' ? 'text-slate-400' : healthTruth.dpiTone === 'error' ? 'text-rose-400/80' : 'text-amber-400/80'}`}>
                        DPI: {healthTruth.dpiLabel}
                      </span>
                  </div>
              </div>
          </div>



        {stats.connectionStatus === 'offline' ? (
          <div className="flex-grow flex flex-col items-center justify-center p-12 text-center my-auto">
            <div className="w-16 h-16 rounded-full bg-red-500/10 border border-red-500/30 flex items-center justify-center mb-6 animate-pulse">
              <div className="w-4 h-4 rounded-full bg-red-500 shadow-[0_0_20px_#ef4444]" />
            </div>
            <h3 className="text-3xl font-black text-white tracking-tighter uppercase italic mb-2">BACKEND OFFLINE</h3>
            <p className="text-slate-400 text-sm max-w-md font-medium">
              The threat intelligence security server is currently unreachable. Real-time network telemetry, zero-trust enforcement actions, and flow forensics are temporarily suspended.
            </p>
          </div>
        ) : (
        <div className="max-w-[1920px] mx-auto space-y-6 animate-in fade-in duration-700">

          {/* TOP ROW: Controller Activity & AI Decision */}
          <div className="grid grid-cols-12 gap-6">
            <div className="col-span-12 xl:col-span-7">
              <StatGrid stats={stats} />
            </div>
            <div className="col-span-12 xl:col-span-5">
              <ZeroTrustDecision latestFlow={flows[0] || null} hosts={canonicalHostMap} />
            </div>
          </div>

          {activeTab === 'overview' && (
            <>
              {/* MIDDLE ROW: Identity Mesh + ML Pipeline */}
              <div className="grid grid-cols-12 gap-6" style={{ minHeight: '800px' }}>
                <div className="col-span-12 xl:col-span-7 glass-card p-6 flex flex-col relative overflow-hidden group">
                  <div className="flex justify-between items-center mb-4 relative z-10">
                    <div>
                      <h3 className="font-black text-sm uppercase tracking-[0.2em] text-white">Zero-Trust Identity Mesh</h3>
                      <p className="text-[11px] text-slate-400 font-bold uppercase mt-1">Real-time Network Topology</p>
                    </div>
                    <div className="flex items-center gap-3">
                        {/* Legend */}
                        <div className="flex items-center gap-3">
                          <div className="flex items-center gap-1"><div className="w-2 h-2 rounded-full bg-emerald-400" /><span className="text-[10px] font-bold text-slate-400">Trusted</span></div>
                          <div className="flex items-center gap-1"><div className="w-2 h-2 rounded-full bg-amber-400" /><span className="text-[10px] font-bold text-slate-400">Monitor</span></div>
                          <div className="flex items-center gap-1"><div className="w-2 h-2 rounded-full bg-purple-400" /><span className="text-[10px] font-bold text-slate-400">Isolated</span></div>
                          <div className="flex items-center gap-1"><div className="w-2 h-2 rounded-full bg-red-400" /><span className="text-[10px] font-bold text-slate-400">Blocked</span></div>
                        </div>
                        <div className="flex items-center gap-2 px-3 py-1 bg-brand/10 border border-brand/20 rounded-full">
                            <div className="w-1.5 h-1.5 bg-brand rounded-full animate-pulse" />
                            <span className="text-[10px] font-black text-brand uppercase">Engine Active</span>
                        </div>
                    </div>
                  </div>
                  <div className="flex-grow bg-black/40 rounded-3xl border border-white/5 relative overflow-hidden">
                    <NetworkTopology 
                        hosts={hosts} 
                        flows={flows} 
                        onosStatus={onosStatus} 
                        demoMode={demoMode} 
                        selectedDeviceId={selectedDeviceId}
                        hoveredDeviceId={hoveredDeviceId}
                        onDeviceSelect={setSelectedDeviceId}
                        onDeviceHover={setHoveredDeviceId}
                    />
                  </div>
                </div>

                <div className="col-span-12 xl:col-span-5 glass-card p-6 flex flex-col overflow-y-auto custom-scrollbar">
                  <MLPipeline health={health} backendHealth={backendHealth} />
                </div>
              </div>

              {/* BOTTOM ROW: Monitoring & Alerts */}
              <div className="grid grid-cols-12 gap-6">
                <div className="col-span-12 xl:col-span-8 glass-card p-8">
                  <div className="flex justify-between items-center mb-8">
                    <div className="flex items-center gap-4">
                      <h3 className="font-black text-sm uppercase tracking-[0.2em] text-white">Device Integrity Monitor</h3>
                      {demoMode && (
                        <span className="px-2 py-0.5 bg-purple-500/20 text-purple-400 border border-purple-500/40 rounded text-[9px] font-black uppercase">Demo Mode</span>
                      )}
                      
                      <div className="flex items-center gap-2 ml-4">
                          <span className="text-[10px] text-slate-500 font-bold uppercase tracking-widest">
                             Hidden Devices: {rawHosts.length - hosts.length}
                          </span>
                          <button 
                             onClick={() => setShowInfrastructure(!showInfrastructure)}
                             className={`px-3 py-1 rounded border text-[9px] font-black uppercase tracking-wider transition-all ${
                                 showInfrastructure 
                                     ? 'bg-brand/20 border-brand/40 text-brand' 
                                     : 'bg-white/5 border-white/10 text-slate-400 hover:text-white'
                             }`}
                          >
                             {showInfrastructure ? 'Hide Infrastructure' : 'Show All Devices'}
                          </button>
                      </div>
                    </div>
                    <button className="text-[10px] font-bold text-brand border-b border-brand/40 pb-0.5 hover:text-white hover:border-white transition-all">Export Report</button>
                  </div>
                  <div className="overflow-hidden">
                    <HostMonitoring 
                      hosts={hosts} 
                      flows={flows}
                      onAction={handleAction} 
                      onRegister={handleRegister} 
                      compact={true} 
                      demoMode={demoMode}
                      selectedDeviceId={selectedDeviceId}
                      hoveredDeviceId={hoveredDeviceId}
                      onDeviceSelect={setSelectedDeviceId}
                      onDeviceHover={setHoveredDeviceId}
                    />
                  </div>
                </div>

                <div className="col-span-12 xl:col-span-4 flex flex-col gap-6">
                  <div className="flex-[3] min-h-[400px]">
                    <AlertPanel flows={flows} alerts={alerts} />
                  </div>
                  <div className="flex-[2] min-h-[300px]">
                    <EnforcementTimeline 
                       events={enforcementLogs} 
                       hosts={hosts}
                       selectedDeviceId={selectedDeviceId}
                       hoveredDeviceId={hoveredDeviceId}
                       onDeviceSelect={setSelectedDeviceId}
                       onDeviceHover={setHoveredDeviceId}
                    />
                  </div>
                </div>
              </div>
            </>
          )}

          {activeTab === 'analytics' && (
             <div className="glass-card p-8 animate-in slide-in-from-bottom-4 duration-500">
                <div className="flex justify-between items-end mb-8">
                    <div>
                        <h3 className="text-3xl font-black text-white tracking-tighter italic uppercase">Deep Packet Forensics</h3>
                        <p className="text-slate-500 text-xs font-bold uppercase tracking-widest mt-2">Real L2–L7 DPI Metadata ({dpiState.loaded && operatorSession?.authenticated && dpiStats?.capture_interface ? dpiStats.capture_interface : '—'}) • Separate 40-Feature ML Predictions</p>
                    </div>
                    <div className="flex gap-2">
                        <div className="px-4 py-2 bg-white/5 border border-white/10 rounded-xl text-[10px] font-bold text-slate-400">
                          DPI EVENTS: {dpiState.loaded && operatorSession?.authenticated ? dpiEvents.length : '—'}
                        </div>
                        <div className={`px-4 py-2 rounded-xl text-[10px] font-bold border ${
                          (dpiState.authRequired || !operatorSession?.authenticated)
                            ? 'bg-amber-500/20 border-amber-500/40 text-amber-300'
                            : (dpiState.forbidden || dpiState.unavailable)
                            ? 'bg-rose-500/20 border-rose-500/40 text-rose-300'
                            : dpiState.loaded && dpiStats?.pipeline_active === true
                            ? 'bg-emerald-500/20 border-emerald-500/40 text-emerald-300'
                            : 'bg-amber-500/20 border-amber-500/40 text-amber-300'
                        }`}>
                          {(dpiState.authRequired || !operatorSession?.authenticated)
                            ? 'AUTH REQUIRED (401)'
                            : dpiState.forbidden
                            ? 'FORBIDDEN (403)'
                            : dpiState.unavailable
                            ? 'DPI UNAVAILABLE'
                            : dpiState.loaded && dpiStats?.pipeline_active === true
                            ? 'LIVE MIRROR DPI'
                            : dpiState.loaded
                            ? 'DPI INACTIVE'
                            : 'DPI UNKNOWN'}
                        </div>
                    </div>
                </div>
                <FlowForensics
                  flows={flows}
                  hosts={canonicalHostMap}
                  dpiEvents={dpiEvents}
                  dpiSessions={dpiSessions}
                  dpiStats={dpiStats}
                  dpiState={dpiState}
                  isAuthenticated={Boolean(operatorSession?.authenticated)}
                  onLoginSuccess={(res) => {
                    handleOperatorSessionChange({ authenticated: true, operator: res.operator, role: res.role });
                  }}
                />
             </div>
          )}

          {activeTab === 'zerotrust' && (
            <div className="animate-in slide-in-from-bottom-4 duration-500">
               <HostMonitoring 
                   hosts={hosts} 
                   flows={flows}
                   onAction={handleAction} 
                   onRegister={handleRegister} 
                   selectedDeviceId={selectedDeviceId}
                   hoveredDeviceId={hoveredDeviceId}
                   onDeviceSelect={setSelectedDeviceId}
                   onDeviceHover={setHoveredDeviceId}
               />
            </div>
          )}

          {activeTab === 'trustscores' && (
            <div className="animate-in slide-in-from-bottom-4 duration-500">
               <TrustScores hosts={hosts} />
            </div>
          )}

          {activeTab === 'policies' && (
            <div className="animate-in slide-in-from-bottom-4 duration-500">
               <Policies hosts={hosts} onAction={handleAction} />
            </div>
          )}

          {activeTab === 'modelstats' && (
            <div className="animate-in slide-in-from-bottom-4 duration-500">
               <ModelStats modelInfo={health} healthData={health} />
            </div>
          )}

          {activeTab === 'settings' && (
            <div className="animate-in slide-in-from-bottom-4 duration-500">
               <Settings />
            </div>
          )}

        </div>
        )}

        {/* FOOTER (Phase 7.4: Authoritative Connection Status) */}
        <footer className="mt-12 py-6 border-t border-white/5 flex justify-between items-center text-[10px] font-bold text-slate-500 uppercase tracking-[0.3em]">
           <div className="flex items-center gap-6">
              <div className="flex items-center gap-2">
                 <div className={`w-1.5 h-1.5 rounded-full ${
                   healthTruth.overallTone === 'ok' ? 'bg-emerald-500' : healthTruth.overallTone === 'error' ? 'bg-rose-500' : healthTruth.overallTone === 'unknown' ? 'bg-slate-400' : 'bg-amber-500 animate-pulse'
                 }`} />
                 {healthTruth.overallLabel}
              </div>
              <div>VERSION: {backendHealth?.version || 'unknown'}</div>
           </div>
           <div>SDN SENTINEL • ZERO-TRUST IDS/IPS ENSEMBLE</div>
        </footer>
        </div>
    </div>
  );
};

export default App;
