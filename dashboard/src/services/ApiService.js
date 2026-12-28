import axios from 'axios';

// Use same-origin relative URL in Vite dev/proxy environments so HttpOnly session cookies
// and WebSocket auth stay on one origin; fall back to localhost:5000 outside browser.
const API_BASE_URL = (typeof window !== 'undefined' && window.location?.origin)
  ? ''
  : 'http://localhost:5000';

const STORAGE_KEYS = {
  token: 'sentinel_auth_token',
  operator: 'sentinel_auth_operator',
  role: 'sentinel_auth_role',
  ticket: 'sentinel_operator_ticket',
};

const readStorage = (key) => {
  try {
    return typeof window !== 'undefined' && window.sessionStorage
      ? window.sessionStorage.getItem(key) || ''
      : '';
  } catch {
    return '';
  }
};

const writeStorage = (key, val) => {
  try {
    if (typeof window !== 'undefined' && window.sessionStorage) {
      if (val) window.sessionStorage.setItem(key, val);
      else window.sessionStorage.removeItem(key);
    }
  } catch {
    // Ignore storage errors in restricted environments
  }
};

const extractApiError = (error, fallback = 'Request failed') => {
  const status = error?.response?.status;
  const data = error?.response?.data;
  const detail = (typeof data === 'string' && data.trim())
    ? data
    : (data?.detail || data?.reason || data?.error || data?.message || error?.message || fallback);
  if (status === 401) {
    return detail && detail !== fallback ? `Operator sign-in required (401): ${detail}` : 'Operator sign-in required (401)';
  }
  if (status === 403) {
    return detail && detail !== fallback ? `Authorization / explicit ticket required (403): ${detail}` : 'Authorization / explicit ticket required (403)';
  }
  return detail;
};

const api = axios.create({
  baseURL: API_BASE_URL,
  withCredentials: true,
  headers: {
    'Content-Type': 'application/json'
  }
});

api.interceptors.request.use((config) => {
  const token = readStorage(STORAGE_KEYS.token);
  const ticket = readStorage(STORAGE_KEYS.ticket);
  config.headers = config.headers || {};
  if (token) {
    config.headers.Authorization = `Bearer ${token}`;
  }
  if (ticket) {
    config.headers['X-Operator-Ticket'] = ticket;
  }
  return config;
});

export const ApiService = {
  // 1. Health Status
  getHealth: async () => {
    try {
      const response = await api.get('/health');
      return response.data;
    } catch (error) {
      console.error('API Health check failed:', error);
      return { status: 'offline', models_loaded: false, ok: false, error: extractApiError(error, 'Health check failed') };
    }
  },

  // 2. Model Metrics
  getMetrics: async () => {
    try {
      const response = await api.get('/metrics');
      return response.data;
    } catch (error) {
      console.error('Failed to fetch metrics:', error);
      return null;
    }
  },

  getEngineHealth: async () => {
    try {
      const response = await api.get('/telemetry/engine_health');
      return response.data;
    } catch (error) {
      console.error('Failed to fetch engine health:', error);
      return null;
    }
  },

  getOnosConsole: async () => {
    try {
      const response = await api.get('/telemetry/onos_console');
      return response.data;
    } catch (error) {
      console.error('Failed to fetch ONOS console:', error);
      return null;
    }
  },

  // 3. Model Info (Features, etc.)
  getModelInfo: async () => {
    try {
      const response = await api.get('/model_info');
      return response.data;
    } catch (error) {
      console.error('Failed to fetch model info:', error);
      return null;
    }
  },

  // 4. Real-time Prediction
  predictFlow: async (flowData) => {
    try {
      const response = await api.post('/predict', flowData);
      return response.data;
    } catch (error) {
      console.error('Prediction request failed:', error);
      throw error;
    }
  },

  // 5. SOC Telemetry: Get Hosts
  getHosts: async () => {
    try {
      const response = await api.get('/hosts');
      return response.data;
    } catch (error) {
      console.error('Failed to fetch hosts:', error);
      return { hosts: [], count: 0 };
    }
  },

  // 6. SOC Telemetry: Get Alerts
  getAlerts: async (params = {}) => {
    try {
      const response = await api.get('/alerts', { params });
      return response.data;
    } catch (error) {
      console.error('Failed to fetch alerts:', error);
      return { alerts: [], count: 0 };
    }
  },

  archiveAlert: async (alert_id) => {
    try {
      const response = await api.post(`/alerts/${encodeURIComponent(alert_id)}/archive`);
      return response.data;
    } catch (error) {
      console.error('Failed to archive alert:', error);
      return { success: false, status: error?.response?.status, error: extractApiError(error, 'Failed to archive alert') };
    }
  },

  clearResolvedAlerts: async () => {
    try {
      const response = await api.post('/alerts/clear-resolved');
      return response.data;
    } catch (error) {
      console.error('Failed to clear resolved alerts:', error);
      return { success: false, status: error?.response?.status, error: extractApiError(error, 'Failed to clear resolved alerts') };
    }
  },

  // Auth & Operator Session (Section 7 & DEC-P2-02 — same-origin HttpOnly session cookie, zero query-param secrets)
  login: async (username, password) => {
    try {
      const response = await api.post('/api/auth/login', { username, password }, { baseURL: '' });
      const data = response.data || {};
      if (data.token || data.authenticated) {
        if (data.token) writeStorage(STORAGE_KEYS.token, data.token);
        writeStorage(STORAGE_KEYS.operator, data.operator || username);
        writeStorage(STORAGE_KEYS.role, data.role || 'OPERATOR');
      }
      return data;
    } catch (error) {
      return {
        ok: false,
        authenticated: false,
        status: error?.response?.status,
        error: extractApiError(error, 'Authentication failed'),
      };
    }
  },

  logout: async () => {
    try {
      await api.post('/api/auth/logout', undefined, { baseURL: '' });
    } catch {
      // Ignore logout transport failure; clear local session state unconditionally
    }
    writeStorage(STORAGE_KEYS.token, '');
    writeStorage(STORAGE_KEYS.operator, '');
    writeStorage(STORAGE_KEYS.role, '');
    return { ok: true, authenticated: false };
  },

  getSession: async () => {
    try {
      const response = await api.get('/api/auth/session', { baseURL: '' });
      const data = response.data || {};
      if (data.authenticated) {
        writeStorage(STORAGE_KEYS.operator, data.operator || '');
        writeStorage(STORAGE_KEYS.role, data.role || '');
      } else {
        writeStorage(STORAGE_KEYS.operator, '');
        writeStorage(STORAGE_KEYS.role, '');
      }
      return data;
    } catch {
      return { authenticated: false, operator: null, role: null };
    }
  },

  getTicket: () => readStorage(STORAGE_KEYS.ticket),
  setTicket: (ticket) => writeStorage(STORAGE_KEYS.ticket, (ticket || '').trim()),

  // 7. Policy Enforcement: Apply Action (REST Authoritative with Structured Errors & HTTP 202 preservation)
  applyAction: async (device_id, action, rate_kbps = 0, ticket = null) => {
    try {
      const resolvedTicket = (ticket ?? readStorage(STORAGE_KEYS.ticket) ?? '').trim();
      const response = await api.post('/actions', { device_id, action, rate_kbps, ticket: resolvedTicket || undefined });
      const data = response.data && typeof response.data === 'object' ? response.data : {};
      return { ...data, http_status: response.status };
    } catch (error) {
      console.error('Action application failed:', error);
      const errMsg = extractApiError(error, 'Action rejected');
      const status = error?.response?.status;
      const data = error?.response?.data && typeof error.response.data === 'object' ? error.response.data : {};
      return {
        ok: false,
        success: false,
        status: data.status ?? status,
        http_status: status,
        cleanup_pending: Boolean(data.cleanup_pending),
        outcome_indeterminate: Boolean(data.outcome_indeterminate),
        error: errMsg,
        message: errMsg,
        error_code: data.error_code,
      };
    }
  },

  applyActionRest: async (mac, ip, action, rate_kbps = 0, ticket = null, options = {}) => {
    const clientRequestId = (
      typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
        ? `req-${crypto.randomUUID()}`
        : `req-${Date.now()}-${Math.random().toString(16).slice(2, 10)}`
    );
    const submittedAtMs = Date.now();
    try {
      const resolvedTicket = (ticket ?? readStorage(STORAGE_KEYS.ticket) ?? '').trim();
      const response = await api.post(
        '/api/action',
        {
          target: mac,
          mac,
          ip,
          action,
          rate_kbps,
          client_request_id: clientRequestId,
          ticket: resolvedTicket || undefined,
        },
        {
          headers: { 'X-Request-ID': clientRequestId },
          signal: options?.signal,
        }
      );
      const data = response.data && typeof response.data === 'object' ? response.data : {};
      return { ...data, http_status: response.status, client_request_id: data.client_request_id || clientRequestId };
    } catch (error) {
      const isCanceled = Boolean(
        error?.code === 'ERR_CANCELED' || error?.name === 'CanceledError' || error?.name === 'AbortError'
      );
      const hasResponse = Boolean(error?.response);
      const failureKind = isCanceled
        ? 'CLIENT_CANCELED'
        : (hasResponse ? 'BACKEND_ERROR' : 'RESPONSE_LOST');
      console.error(`REST Action failed (${failureKind}, req_id=${clientRequestId}):`, error?.code || error?.name || 'ERR');
      const errMsg = extractApiError(error, 'REST action rejected');
      const status = error?.response?.status;
      const data = error?.response?.data && typeof error.response.data === 'object' ? error.response.data : {};
      const baseResult = {
        ok: false,
        success: false,
        status: data.status ?? status,
        http_status: status,
        failure_kind: failureKind,
        client_request_id: clientRequestId,
        cleanup_pending: Boolean(data.cleanup_pending),
        outcome_indeterminate: Boolean(data.outcome_indeterminate),
        error: errMsg,
        message: errMsg,
        error_code: data.error_code,
      };
      if (failureKind === 'RESPONSE_LOST') {
        // Reconcile against authoritative backend journal/timeline so a committed ONOS/OVS action
        // whose HTTP response dropped is never falsely reported as FAILED.
        const reconciled = await ApiService.reconcileActionOutcome(mac, clientRequestId, action, submittedAtMs);
        if (reconciled) {
          return { ...baseResult, ...reconciled, client_request_id: clientRequestId, response_lost: true };
        }
      }
      return baseResult;
    }
  },

  reconcileActionOutcome: async (mac, clientRequestId, action, submittedAtMs) => {
    try {
      const resp = await api.get('/api/v1/forensics/timeline?limit=50');
      const items = Array.isArray(resp?.data) ? resp.data : (resp?.data?.history || resp?.data?.data || []);
      const macLower = String(mac || '').trim().toLowerCase();
      const actLower = String(action || '').trim().toLowerCase();
      const actionAliases = {
        allow: ['allow', 'normal', 'trust', 'verify'],
        restore: ['restore', 'normal', 'unblock', 'release'],
        block: ['block', 'blocked', 'drop'],
        isolate: ['isolate', 'isolated', 'quarantine'],
        rate_limit: ['rate_limit', 'throttle'],
      };
      const allowedActions = actionAliases[actLower] || [actLower];
      const matches = items.filter((item) => {
        const d = item?.data || item || {};
        if (clientRequestId && d.client_request_id === clientRequestId) return true;
        const itemMac = String(d.mac || d.host || '').trim().toLowerCase();
        const itemAct = String(d.action || '').trim().toLowerCase();
        const tsMs = Date.parse(d.last_updated || d.timestamp || item?.timestamp || '');
        return itemMac === macLower
          && allowedActions.includes(itemAct)
          && Number.isFinite(tsMs)
          && tsMs >= submittedAtMs - 2000;
      });
      if (matches.length === 0) return null;
      const statusRank = (it) => {
        const st = String((it?.data || it || {}).status || '').toUpperCase();
        if (st === 'COMPLETED' || st === 'OVS_VERIFIED' || st === 'VERIFIED' || st === 'SUCCESS') return 3;
        if (st === 'CLEANUP_PENDING' || st === 'OUTCOME_INDETERMINATE') return 2;
        if (st === 'PENDING' || st === 'ACCEPTED_PENDING' || st === 'REQUESTED' || st === 'ONOS_APPLIED' || st === 'PENDING_ADD') return 1;
        return 0;
      };
      matches.sort((a, b) => statusRank(b) - statusRank(a));
      const match = matches[0];
      const d = match?.data || match || {};
      const st = String(d.status || '').toUpperCase();
      if (st === 'COMPLETED' || st === 'OVS_VERIFIED' || st === 'VERIFIED' || st === 'SUCCESS') {
        return {
          ok: true,
          verified: true,
          status: 'VERIFIED',
          action_status: 'success',
          reconciled_from_journal: true,
          tx_id: d.tx_id,
        };
      }
      if (st === 'PENDING' || st === 'ACCEPTED_PENDING' || st === 'REQUESTED' || st === 'ONOS_APPLIED' || st === 'PENDING_ADD') {
        return {
          ok: true,
          verified: false,
          status: 'ACCEPTED_PENDING',
          action_status: 'pending',
          reconciled_from_journal: true,
          tx_id: d.tx_id,
        };
      }
      if (st === 'CLEANUP_PENDING' || st === 'OUTCOME_INDETERMINATE') {
        return {
          ok: false,
          verified: false,
          cleanup_pending: true,
          outcome_indeterminate: st === 'OUTCOME_INDETERMINATE',
          status: st,
          reconciled_from_journal: true,
          tx_id: d.tx_id,
        };
      }
      return null;
    } catch {
      return null;
    }
  },

  // 8. Device Enrollment (Hardenend)
  getEnforcementHistory: async (deviceId) => {
    try {
      const response = await api.get(`/hosts/${encodeURIComponent(deviceId)}/enforcement_history`);
      return response.data;
    } catch (error) {
      console.error(`Failed to fetch enforcement history for ${deviceId}:`, error);
      return { success: false, history: [] };
    }
  },
  getGlobalEnforcementHistory: async (limit = 50) => {
    try {
      const response = await api.get(`/api/v1/forensics/timeline?limit=${limit}`);
      return response.data;
    } catch (error) {
      console.error(`Failed to fetch global enforcement history:`, error);
      return { success: false, history: [] };
    }
  },
  registerDevice: async (data) => {
    try {
      const resolvedTicket = (data?.ticket ?? readStorage(STORAGE_KEYS.ticket) ?? '').trim();
      const response = await api.post('/enroll-device', data, {
        headers: resolvedTicket ? { 'X-Operator-Ticket': resolvedTicket } : undefined,
      });
      return response.data;
    } catch (error) {
      console.error('Device enrollment failed:', error);
      return { success: false, status: error?.response?.status, error: extractApiError(error, 'Device enrollment failed') };
    }
  },

  // 9. Forensics: Get Recent Flows
  getFlows: async () => {
    try {
      const response = await api.get('/flows');
      let flowsArray = [];
      if (Array.isArray(response.data)) {
        flowsArray = response.data;
      } else if (response.data && Array.isArray(response.data.flows)) {
        flowsArray = response.data.flows;
      }
      return {
        flows: flowsArray,
        onos_reachable: response.data?.onos_reachable ?? true,
        ok: true,
      };
    } catch (error) {
      console.error('Failed to fetch flows:', error);
      return { flows: [], onos_reachable: false, ok: false };
    }
  },

  // 10. Device Details
  getDeviceDetails: async (device_id) => {
    try {
      console.log("Fetching device details:", device_id);
      const encodedId = encodeURIComponent(device_id);
      const response = await api.get(`/hosts/${encodedId}`);
      console.log("Device Details Response:", response.data);
      return response.data;
    } catch (error) {
      console.error('Failed to fetch device details:', error);
      return error.response?.data || { success: false, error: error.message };
    }
  },

  // 10.5 Update Device Metadata (Phase A: Alias, Owner, Tag, Notes, Favorite, Pinned)
  updateDeviceMetadata: async (device_id, metadata) => {
    try {
      const encodedId = encodeURIComponent(device_id);
      const response = await api.post(`/api/v1/hosts/${encodedId}/metadata`, metadata);
      return response.data;
    } catch (error) {
      console.error('Failed to update device metadata:', error);
      return { success: false, status: error?.response?.status, error: extractApiError(error, 'Failed to update device metadata') };
    }
  },

  // 11. Remove Device
  removeDevice: async (device_id, ticket = null) => {
    try {
      const resolvedTicket = (ticket ?? readStorage(STORAGE_KEYS.ticket) ?? '').trim();
      const response = await api.post('/remove-device', { device_id, ticket: resolvedTicket || undefined });
      return response.data;
    } catch (error) {
      console.error('Failed to remove device:', error);
      const errMsg = extractApiError(error, 'Failed to remove device');
      return { success: false, status: error?.response?.status, error: errMsg, reason: errMsg };
    }
  },

  deleteDevice: async (device_id, ticket = null) => {
    try {
      const resolvedTicket = (ticket ?? readStorage(STORAGE_KEYS.ticket) ?? '').trim();
      const encodedId = encodeURIComponent(device_id);
      const response = await api.delete(`/api/device/${encodedId}`, {
        headers: resolvedTicket ? { 'X-Operator-Ticket': resolvedTicket } : undefined,
      });
      return response.data;
    } catch (error) {
      console.error('Failed to delete device:', error);
      const errMsg = extractApiError(error, 'Failed to delete device');
      return { success: false, status: error?.response?.status, error: errMsg, reason: errMsg };
    }
  },

  purgeDevice: async (device_id, ticket = null) => {
    try {
      const resolvedTicket = (ticket ?? readStorage(STORAGE_KEYS.ticket) ?? '').trim();
      const encodedId = encodeURIComponent(device_id);
      const response = await api.delete(`/api/device/${encodedId}/purge`, {
        headers: resolvedTicket ? { 'X-Operator-Ticket': resolvedTicket } : undefined,
      });
      return response.data;
    } catch (error) {
      console.error('Failed to purge device:', error);
      const errMsg = extractApiError(error, 'Failed to purge device');
      return { success: false, status: error?.response?.status, error: errMsg, reason: errMsg };
    }
  },

  // 12. Config
  getConfig: async () => {
    try {
      const response = await api.get('/config');
      return response.data;
    } catch (error) {
      console.error('Failed to fetch config:', error);
      return error.response?.data || { success: false, error: error.message };
    }
  },

  updateConfig: async (configData, ticket = null) => {
    try {
      const resolvedTicket = (ticket ?? readStorage(STORAGE_KEYS.ticket) ?? '').trim();
      const response = await api.post('/config', configData, {
        headers: resolvedTicket ? { 'X-Operator-Ticket': resolvedTicket } : undefined,
      });
      return response.data;
    } catch (error) {
      console.error('Failed to update config:', error);
      return { success: false, status: error?.response?.status, error: extractApiError(error, 'Failed to update config') };
    }
  },

  getSnapshot: async (options = {}) => {
    try {
      const response = await api.get('/sdn/snapshot', options);
      return response.data;
    } catch (error) {
      console.error('Failed to fetch SDN snapshot:', error);
      return null;
    }
  },

  // A1.3 Real DPI Forensics endpoints (preserve 401/403/unavailable states honestly)
  getDpiEvents: async (params = {}) => {
    try {
      const response = await api.get('/api/dpi/events', { params });
      const data = response.data && typeof response.data === 'object' ? response.data : {};
      return { ok: true, http_status: response.status, ...data };
    } catch (error) {
      const status = error?.response?.status;
      console.error('Failed to fetch DPI events:', error);
      return {
        ok: false,
        status,
        http_status: status,
        auth_required: status === 401,
        forbidden: status === 403,
        unavailable: status !== 401 && status !== 403,
        error: extractApiError(error, 'DPI events unavailable'),
        events: [],
        count: 0,
        pipeline_active: null,
      };
    }
  },

  getDpiSessions: async (params = {}) => {
    try {
      const response = await api.get('/api/dpi/sessions', { params });
      const data = response.data && typeof response.data === 'object' ? response.data : {};
      return { ok: true, http_status: response.status, ...data };
    } catch (error) {
      const status = error?.response?.status;
      console.error('Failed to fetch DPI sessions:', error);
      return {
        ok: false,
        status,
        http_status: status,
        auth_required: status === 401,
        forbidden: status === 403,
        unavailable: status !== 401 && status !== 403,
        error: extractApiError(error, 'DPI sessions unavailable'),
        sessions: [],
        count: 0,
      };
    }
  },

  getDpiStats: async () => {
    try {
      const response = await api.get('/api/dpi/stats');
      const data = response.data && typeof response.data === 'object' ? response.data : {};
      return { ok: true, http_status: response.status, ...data };
    } catch (error) {
      const status = error?.response?.status;
      console.error('Failed to fetch DPI stats:', error);
      return {
        ok: false,
        status,
        http_status: status,
        auth_required: status === 401,
        forbidden: status === 403,
        unavailable: status !== 401 && status !== 403,
        error: extractApiError(error, 'DPI stats unavailable'),
        pipeline_active: null,
      };
    }
  },

  // A1.3 Multi-layer reconciliation diagnostic
  getReconcileStatus: async () => {
    try {
      const response = await api.get('/api/reconcile/status');
      return response.data;
    } catch (error) {
      console.error('Failed to fetch reconcile status:', error);
      return null;
    }
  }
};
