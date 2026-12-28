import { useState, useEffect, useMemo, useRef } from 'react';
import { Search, Filter, X, Plus } from 'lucide-react';
import { ApiService } from '../services/ApiService';
import DeviceDetailsModal from './DeviceDetailsModal';
import { getDeviceDisplayName, getDeviceOnlineStatus, isVisibleDevice } from '../utils/deviceUtils';
import { getHostVerificationMeta, classifyActionResponse } from '../utils/truthfulness';

const INVALID_MACS = new Set(["ff:ff:ff:ff:ff:ff", "00:00:00:00:00:00", "00:00:00:00:00:01", "unknown_identity"]);

const normalizeId = (id = "") => {
  if (!id) return "";
  try {
    let prev = null;
    let result = String(id);
    while (result !== prev) {
      prev = result;
      result = decodeURIComponent(result);
    }
    if (result.includes('%')) return "";
    return result.trim().toLowerCase().replace(/[-.]/g, ':');
  } catch {
    return String(id).trim().toLowerCase().replace(/[-.]/g, ':');
  }
};

// --- Enrollment Modal Component ---
const EnrollDeviceModal = ({ onClose, onEnroll }) => {
  const [formData, setFormData] = useState({ name: '', mac: '', ip: '', vendor: 'Generic', device_type: 'Endpoint' });
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    try {
      const res = await ApiService.registerDevice(formData);
      if (res.success || res.status === 'success') {
        onEnroll();
      } else {
        setError(res.error || res.message || 'Enrollment failed');
      }
    } catch (err) {
      setError(err?.message || 'Network error');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/80 backdrop-blur-sm p-4" onClick={onClose}>
      <div className="bg-slate-900 border border-white/10 p-6 rounded-2xl w-full max-w-md shadow-2xl relative" onClick={e => e.stopPropagation()}>
        <button onClick={onClose} className="absolute top-4 right-4 text-slate-500 hover:text-white"><X size={18} /></button>
        <h2 className="text-xl font-black text-white uppercase italic tracking-tighter mb-4">Manual Device Enrollment</h2>

        {error && <div className="mb-4 p-3 bg-red-500/10 border border-red-500/20 text-red-500 text-xs font-bold rounded-xl">{error}</div>}

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-[10px] font-bold text-slate-400 uppercase tracking-widest mb-1">Friendly Name</label>
            <input type="text" value={formData.name} onChange={e => setFormData({ ...formData, name: e.target.value })} className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-sm text-white" />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-[10px] font-bold text-slate-400 uppercase tracking-widest mb-1">IP Address *</label>
              <input type="text" required value={formData.ip} onChange={e => setFormData({ ...formData, ip: e.target.value })} className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-sm text-white" />
            </div>
            <div>
              <label className="block text-[10px] font-bold text-slate-400 uppercase tracking-widest mb-1">MAC Address</label>
              <input type="text" value={formData.mac} onChange={e => setFormData({ ...formData, mac: e.target.value })} className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-sm text-white" />
            </div>
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-[10px] font-bold text-slate-400 uppercase tracking-widest mb-1">Vendor</label>
              <input type="text" value={formData.vendor} onChange={e => setFormData({ ...formData, vendor: e.target.value })} className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-sm text-white" />
            </div>
            <div>
              <label className="block text-[10px] font-bold text-slate-400 uppercase tracking-widest mb-1">Type</label>
              <input type="text" value={formData.device_type} onChange={e => setFormData({ ...formData, device_type: e.target.value })} className="w-full bg-black/40 border border-white/10 rounded-xl px-3 py-2 text-sm text-white" />
            </div>
          </div>

          <button disabled={loading} type="submit" className={`w-full mt-4 py-3 rounded-xl font-black uppercase tracking-widest text-xs transition-all ${loading ? 'bg-slate-700 text-slate-400' : 'bg-brand text-white hover:bg-brand/80'}`}>
            {loading ? 'Enrolling...' : 'Enroll Device'}
          </button>
        </form>
      </div>
    </div>
  );
};

const HostMonitoring = ({ hosts = [], flows = [], onAction, onRegister, compact = false, demoMode, onEnforcementEvent, selectedDeviceId, hoveredDeviceId, onDeviceSelect, onDeviceHover }) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [statusFilter, setStatusFilter] = useState('All');

  const [loadingActions, setLoadingActions] = useState({});
  const [actionFeedback, setActionFeedback] = useState({});
  const [toast, setToast] = useState(null);
  const toastTimerRef = useRef(null);

  const [enrollModalOpen, setEnrollModalOpen] = useState(false);
  const [detailsDeviceId, setDetailsDeviceId] = useState(null);

  const [debouncedSearch, setDebouncedSearch] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedSearch(searchTerm), 150);
    return () => clearTimeout(timer);
  }, [searchTerm]);

  useEffect(() => {
    const handleEsc = (e) => {
      if (e.key === 'Escape') {
        setEnrollModalOpen(false);
        setDetailsDeviceId(null);
      }
    };
    window.addEventListener('keydown', handleEsc);
    return () => window.removeEventListener('keydown', handleEsc);
  }, []);

  useEffect(() => () => {
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
  }, []);

  const showToast = (type, msg, durationMs = 4500) => {
    if (toastTimerRef.current) clearTimeout(toastTimerRef.current);
    setToast({ type, msg });
    toastTimerRef.current = setTimeout(() => {
      setToast(null);
      toastTimerRef.current = null;
    }, durationMs);
  };

  const cleanHosts = useMemo(() => {
    return hosts.filter(h => {
      if (!h) return false;
      const mac = normalizeId(h.device_id || h.mac || '');
      if (h.runtime_role === 'Infrastructure' && !demoMode) return false;
      if (INVALID_MACS.has(mac)) return false;
      if (!isVisibleDevice(h)) return false;
      return true;
    });
  }, [hosts, demoMode]);

  const canonicalStatus = (raw) => {
    const s = String(raw || '').trim().toUpperCase();
    if (s === 'BLOCKED' || s === 'BLOCK' || s === 'DROP') return 'BLOCK';
    if (s === 'ISOLATED' || s === 'ISOLATE' || s === 'QUARANTINE') return 'ISOLATE';
    if (s === 'RATE_LIMIT' || s === 'RATE_LIMITED' || s === 'THROTTLE' || s === 'THROTTLED') return 'RATE_LIMIT';
    if (s === 'TRUSTED' || s === 'ALLOW' || s === 'NORMAL' || s === 'VERIFY' || s === 'MONITOR' || s === 'OBSERVE' || s === 'DEFAULT_MONITORED') return 'ALLOW';
    if (s === 'OFFLINE') return 'OFFLINE';
    return 'INITIALIZING';
  };

  const filteredHosts = cleanHosts.filter(h => {
    if (statusFilter !== 'All' && canonicalStatus(h.status) !== statusFilter) return false;
    if (!debouncedSearch) return true;
    const term = debouncedSearch.toLowerCase();
    return (h.device_name || '').toLowerCase().includes(term) ||
           (h.mac_address || '').toLowerCase().includes(term) ||
           (h.primary_ip || '').toLowerCase().includes(term) ||
           (Array.isArray(h.ips) ? h.ips.join(' ') : '').toLowerCase().includes(term) ||
           (h.vendor || '').toLowerCase().includes(term) ||
           (h.alias || '').toLowerCase().includes(term) ||
           (h.owner || '').toLowerCase().includes(term) ||
           (h.tag || '').toLowerCase().includes(term) ||
           (h.notes || '').toLowerCase().includes(term);
  }).sort((a, b) => {
    if (b.pinned !== a.pinned) return (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0);
    if (b.favorite !== a.favorite) return (b.favorite ? 1 : 0) - (a.favorite ? 1 : 0);
    const nameA = (a.alias || a.device_name || a.mac_address || '').toLowerCase();
    const nameB = (b.alias || b.device_name || b.mac_address || '').toLowerCase();
    return nameA.localeCompare(nameB);
  });

  const getTrustColor = (score) => {
    if (score >= 80) return 'text-emerald-500';
    if (score >= 50) return 'text-brand';
    if (score >= 30) return 'text-amber-500';
    return 'text-red-500';
  };

  const handleActionClick = async (deviceId, action, rate_kbps = 0, label = null) => {
    if (loadingActions[deviceId]) return;
    const displayLabel = label || (rate_kbps ? `${action.toUpperCase()} ${rate_kbps >= 1000 ? `${rate_kbps / 1000}M` : `${rate_kbps}K`}` : action.toUpperCase());
    setLoadingActions(prev => ({ ...prev, [deviceId]: true }));

    try {
      const mac = normalizeId(deviceId);
      if (!mac) throw new Error("Invalid device identity");

      if (action === 'Remove') {
        const res = await ApiService.removeDevice(mac);
        if (res.success) {
          showToast('success', `Device ${mac} removed`);
          if (onAction) onAction(mac, 'remove');
        } else {
          showToast('error', res.error || 'Removal failed', 7000);
        }
      } else if (action === 'Delete' || action === 'Purge') {
        const confirmMsg = action === 'Purge'
          ? `Are you sure you want to PURGE device ${mac}? This will delete all historical telemetry, alerts, and enforcement records.`
          : `Are you sure you want to delete device ${mac}?`;
        if (!window.confirm(confirmMsg)) return;

        const res = action === 'Purge'
          ? await ApiService.purgeDevice(mac)
          : await ApiService.deleteDevice(mac);

        if (res.success) {
          showToast('success', `Device ${mac} ${action.toLowerCase()}d`);
          if (onAction) onAction(mac, 'delete');
        } else {
          showToast('error', res.error || res.reason || `${action} failed`, 7000);
        }
      } else {
        const targetHost = hosts.find(h => normalizeId(h.mac_address || h.device_id) === mac) || {};
        const ip = targetHost.primary_ip || targetHost.ip || (Array.isArray(targetHost.ips) && targetHost.ips.length > 0 ? targetHost.ips[0] : '');

        // Ensure an explicit non-auto operator ticket is provided (never bypass backend 403 ticket auth).
        let ticket = (ApiService.getTicket() || '').trim();
        if (!ticket || /^auto-/i.test(ticket)) {
          const entered = window.prompt(
            `Enter non-auto operator ticket for ${displayLabel} on ${ip || mac} (e.g. INC-1042):`,
            'INC-1042'
          );
          if (entered === null) return;
          ticket = entered.trim();
          if (!ticket || /^auto-/i.test(ticket)) {
            showToast('error', 'Explicit non-auto operator ticket is required (e.g. INC-1042)', 7000);
            return;
          }
          ApiService.setTicket(ticket);
        }

        setActionFeedback(prev => ({
          ...prev,
          [mac]: { kind: 'pending', badge: 'PENDING', message: `${displayLabel} submitted — awaiting authority` }
        }));

        const res = await ApiService.applyActionRest(mac, ip, action.toLowerCase(), rate_kbps, ticket);
        const outcome = classifyActionResponse(res, displayLabel);

        setActionFeedback(prev => ({ ...prev, [mac]: outcome }));
        showToast(outcome.kind, outcome.message, outcome.kind === 'success' ? 4000 : 8000);

        if (outcome.kind === 'success' || outcome.kind === 'pending' || outcome.kind === 'warning') {
          if (onAction) onAction(mac, action);
        }
      }
    } catch (e) {
      console.error("Action error:", e?.code || e?.name || 'ERR');
      const errMsg = e?.message || 'Unexpected error during action execution';
      showToast('error', errMsg, 7000);
      if (onEnforcementEvent) {
        onEnforcementEvent({ id: Date.now().toString(), timestamp: Date.now(), type: 'UNKNOWN', reason: 'Client exception — verify switch state' });
      }
    } finally {
      setLoadingActions(prev => ({ ...prev, [deviceId]: false }));
    }
  };

  const toastToneClass = (type) => {
    if (type === 'success') return 'bg-emerald-500/90 border-emerald-400 text-white';
    if (type === 'pending') return 'bg-amber-500/90 border-amber-400 text-slate-950';
    if (type === 'warning') return 'bg-orange-500/90 border-orange-400 text-white';
    return 'bg-red-500/90 border-red-400 text-white';
  };

  const feedbackBadgeClass = (kind) => {
    if (kind === 'success') return 'bg-emerald-500/15 border-emerald-500/30 text-emerald-300';
    if (kind === 'pending') return 'bg-amber-500/15 border-amber-500/30 text-amber-300';
    if (kind === 'warning') return 'bg-orange-500/15 border-orange-500/40 text-orange-300';
    return 'bg-rose-500/15 border-rose-500/30 text-rose-300';
  };

  return (
    <div className={`flex flex-col h-full relative ${compact ? '' : 'glass-card p-8'}`}>

      {toast && (
        <div className={`absolute top-0 right-1/2 translate-x-1/2 -mt-4 px-4 py-2 rounded-xl border text-[10px] font-bold uppercase tracking-widest z-50 shadow-2xl animate-in slide-in-from-top-2 max-w-xl text-center ${toastToneClass(toast.type)}`}>
          {toast.msg}
        </div>
      )}

      {!compact && (
        <div className="flex justify-between items-end mb-8">
          <div>
            <h3 className="text-3xl font-black text-white tracking-tighter uppercase italic">Device Integrity Monitor</h3>
            <p className="text-slate-500 text-xs font-bold uppercase tracking-widest mt-2">Zero-Trust Enforcement Layer</p>
          </div>
          <div className="flex gap-4">
            <button onClick={() => setEnrollModalOpen(true)} className="flex items-center gap-2 px-4 py-2 bg-brand/20 border border-brand/40 text-brand text-[10px] font-black uppercase rounded-xl hover:bg-brand hover:text-white transition-all">
              <Plus size={14} /> Enroll
            </button>
            <div className="flex items-center gap-3 px-4 py-2 bg-white/5 border border-white/5 rounded-xl">
              <Search size={16} className="text-slate-500" />
              <input
                type="text"
                placeholder="Search Identity..."
                value={searchTerm}
                onChange={(e) => setSearchTerm(e.target.value)}
                className="bg-transparent border-none outline-none text-xs text-white w-48 font-bold uppercase tracking-widest"
              />
            </div>
            <div className="relative group">
              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                className="appearance-none bg-white/5 border border-white/5 rounded-xl px-4 py-2 text-[10px] font-black text-slate-400 uppercase tracking-widest hover:text-white transition-all cursor-pointer pr-8"
              >
                <option value="All">All Status</option>
                <option value="ALLOW">Allow</option>
                <option value="RATE_LIMIT">Rate Limit</option>
                <option value="ISOLATE">Isolate</option>
                <option value="BLOCK">Blocked</option>
                <option value="INITIALIZING">Initializing</option>
              </select>
              <Filter size={14} className="absolute right-3 top-1/2 -translate-y-1/2 text-slate-500 pointer-events-none" />
            </div>
          </div>
        </div>
      )}

      <div className="flex-grow overflow-auto custom-scrollbar">
        <table className="w-full text-left border-separate border-spacing-y-3">
          <thead className="sticky top-0 bg-[#020617] z-10">
            <tr className="text-[10px] font-black text-slate-500 uppercase tracking-[0.2em]">
              <th className="text-left text-[10px] font-black uppercase tracking-[0.2em] text-slate-400 p-4 border-b border-white/5">Host</th>
              <th className="text-left text-[10px] font-black uppercase tracking-[0.2em] text-slate-400 p-4 border-b border-white/5">State</th>
              <th className="text-center text-[10px] font-black uppercase tracking-[0.2em] text-slate-400 p-4 border-b border-white/5 w-24">Trust</th>
              <th className="text-left text-[10px] font-black uppercase tracking-[0.2em] text-slate-400 p-4 border-b border-white/5">Prediction</th>
              <th className="text-left text-[10px] font-black uppercase tracking-[0.2em] text-slate-400 p-4 border-b border-white/5">Policy & Verification</th>
              <th className="text-right text-[10px] font-black uppercase tracking-[0.2em] text-slate-400 p-4 border-b border-white/5">Actions</th>
            </tr>
          </thead>
          <tbody>
            {filteredHosts.map((h) => {
              const safeId = normalizeId(h.device_id);
              const primaryIp = h.primary_ip && h.primary_ip !== 'No IP' ? h.primary_ip : (Array.isArray(h.ips) && h.ips.length > 0 ? h.ips[0] : (h.ip || 'No IP'));
              const onlineStatus = getDeviceOnlineStatus(h);
              const trustScoreVal = h.trustScore ?? h.trust_score;
              const trustScore = (trustScoreVal !== undefined && trustScoreVal !== null && !isNaN(Number(trustScoreVal))) ? Math.round(Number(trustScoreVal)) : undefined;
              const trustColor = trustScore !== undefined ? getTrustColor(trustScore) : 'text-slate-500';
              const canonSt = canonicalStatus(h.status);

              const hostFlows = (flows || []).filter(f => normalizeId(f.mac) === safeId);
              hostFlows.sort((a, b) => (b.time || 0) - (a.time || 0));
              const latestFlow = hostFlows[0];
              const predictionLabel = latestFlow?.prediction || h.prediction_label || 'Unknown';
              const predColor = (predictionLabel.toUpperCase() === 'BENIGN' || predictionLabel.toUpperCase() === 'NORMAL') ? 'text-emerald-500' : (predictionLabel.toUpperCase() === 'UNKNOWN' || predictionLabel.toUpperCase() === 'N/A') ? 'text-slate-500' : 'text-red-500';

              const meta = getHostVerificationMeta(h);
              const policyStyle =
                meta.policyLabel === 'BLOCK' ? 'bg-red-500/10 text-red-400 border-red-500/20' :
                meta.policyLabel === 'ISOLATE' ? 'bg-purple-500/10 text-purple-400 border-purple-500/20' :
                meta.policyLabel === 'RATE_LIMIT' ? 'bg-amber-500/10 text-amber-400 border-amber-500/20' :
                meta.policyLabel === 'ALLOW' ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/20' :
                'bg-slate-500/10 text-slate-400 border-slate-500/20';
              const sourceStyle =
                meta.sourceLabel === 'MANUAL' ? 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30' :
                meta.sourceLabel === 'EXEMPT' ? 'bg-slate-500/15 text-slate-300 border-slate-500/30' :
                'bg-white/5 text-slate-400 border-white/10';
              const rowFeedback = actionFeedback[safeId];
              const isVerifiedAllow = canonSt === 'ALLOW' && meta.verificationState === 'VERIFIED';
              const isVerifiedIsolate = canonSt === 'ISOLATE' && meta.verificationState === 'VERIFIED';
              const isVerifiedBlock = canonSt === 'BLOCK' && meta.verificationState === 'VERIFIED';
              const isVerifiedRate = (kbps) => canonSt === 'RATE_LIMIT' && meta.verificationState === 'VERIFIED' && meta.rateKbps === kbps;
              const showRestore =
                meta.isManual ||
                !['normal', 'monitor', 'allow', ''].includes(String(h.enforcement_state || '').toLowerCase()) ||
                ['CLEANUP_PENDING', 'OUTCOME_INDETERMINATE', 'OBSERVATION_ONLY', 'FAILED', 'NOT VERIFIED', 'PENDING'].includes(meta.verificationState);

              return (
                <tr
                  key={safeId}
                  onClick={() => { setDetailsDeviceId(safeId); if (onDeviceSelect) onDeviceSelect(safeId); }}
                  onMouseEnter={() => { if (onDeviceHover) onDeviceHover(safeId); }}
                  onMouseLeave={() => { if (onDeviceHover) onDeviceHover(null); }}
                  className={`group transition-all cursor-pointer ${
                    selectedDeviceId === safeId ? 'bg-brand/10 border-brand/40 shadow-[inset_0_0_20px_rgba(0,212,255,0.1)]' :
                    hoveredDeviceId === safeId ? 'bg-white/[0.08]' : 'hover:bg-white/[0.04]'
                  } ${loadingActions[safeId] ? 'opacity-60 pointer-events-none' : ''}`}
                >
                  <td className="py-4 pl-4 bg-white/5 rounded-l-2xl border-y border-l border-white/5 group-hover:border-brand/20">
                    <div className="flex items-center gap-3">
                      <div className="w-8 h-8 rounded-full bg-[#14263A] border border-white/10 flex items-center justify-center shrink-0 group-hover:border-brand/40 group-hover:shadow-[0_0_15px_rgba(0,212,255,0.2)] transition-all">
                        <span className="text-lg">{h.icon || '💻'}</span>
                      </div>
                      <div>
                        <div className="text-[11px] font-black text-white uppercase tracking-wider">{h.name || h.label || getDeviceDisplayName(h)}</div>
                        <div className="text-[9px] text-brand font-mono mt-0.5">IP: {primaryIp}</div>
                        <div className="text-[9px] text-slate-400 font-mono mt-0.5">MAC: {safeId}</div>
                      </div>
                    </div>
                  </td>
                  <td className="py-4 bg-white/5 border-y border-white/5 group-hover:border-brand/20">
                    <div className="flex items-center gap-2">
                      <div className={`w-2 h-2 rounded-full ${onlineStatus.status === 'Offline' ? 'bg-slate-500' : onlineStatus.status === 'Unknown' ? 'bg-slate-400' : 'bg-emerald-400'}`}></div>
                      <span className="text-[10px] font-bold text-slate-300 uppercase tracking-widest">{onlineStatus.status}</span>
                    </div>
                  </td>
                  <td className="py-4 bg-white/5 border-y border-white/5 group-hover:border-brand/20 text-center px-4 w-32">
                    <div className="flex flex-col gap-1 items-center w-full">
                      <div className="flex items-center justify-between w-full">
                        <span className={`text-[11px] font-black font-mono ${trustColor}`}>
                          {trustScore !== undefined ? `${trustScore}%` : '—'}
                        </span>
                        <span className={`text-[8px] font-black uppercase tracking-wider ${trustColor}`}>
                          {canonSt === 'RATE_LIMIT' ? 'RATE LIMIT' : canonSt}
                        </span>
                      </div>
                      <div className="w-full bg-slate-800/50 rounded-full h-1.5 border border-white/5 overflow-hidden">
                        <div
                          className={`h-full rounded-full transition-all duration-1000 ease-out bg-current ${trustColor.replace('text-', 'bg-').replace('text-current', 'bg-slate-500')} ${trustScore !== undefined ? 'opacity-80 shadow-[0_0_10px_currentColor]' : 'opacity-20'}`}
                          style={{ width: `${trustScore !== undefined ? trustScore : 0}%` }}
                        />
                      </div>
                    </div>
                  </td>
                  <td className="py-4 bg-white/5 border-y border-white/5 group-hover:border-brand/20">
                    <span className={`text-[10px] font-bold uppercase tracking-widest ${predColor}`}>
                      {predictionLabel}
                    </span>
                  </td>
                  <td className="py-4 bg-white/5 border-y border-white/5 group-hover:border-brand/20">
                    <div className="flex flex-col gap-1 min-w-[155px]">
                      <div className="flex items-center gap-1">
                        <span className={`flex-1 px-2 py-0.5 rounded border ${policyStyle} text-[9px] font-black uppercase tracking-wider text-center`}>
                          {meta.policyLabel}{meta.rateKbps ? ` (${meta.rateKbps >= 1000 ? `${meta.rateKbps / 1000}M` : `${meta.rateKbps}K`})` : ''}
                        </span>
                        <span className={`px-1.5 py-0.5 rounded border ${sourceStyle} text-[8px] font-black uppercase tracking-wider`}>
                          {meta.sourceLabel}
                        </span>
                      </div>
                      <span className={`px-2 py-0.5 rounded border ${meta.verificationBadgeClass} text-[8px] font-black uppercase tracking-wider text-center`}>
                        {meta.verificationState}
                      </span>
                      {rowFeedback && (
                        <span
                          title={rowFeedback.message}
                          className={`px-2 py-0.5 rounded border text-[8px] font-black uppercase tracking-wider text-center ${feedbackBadgeClass(rowFeedback.kind)}`}
                        >
                          LAST: {rowFeedback.badge}
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="py-4 pr-4 bg-white/5 rounded-r-2xl border-y border-r border-white/5 group-hover:border-brand/20 text-right">
                    <div className="flex flex-wrap justify-end gap-1.5 relative">
                      {meta.isInfra ? (
                        <span className="px-2.5 py-1 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-emerald-400 text-[10px] font-black uppercase tracking-wider">
                          INFRA EXEMPT
                        </span>
                      ) : (
                        <>
                          <button
                            disabled={isVerifiedAllow}
                            onClick={(e) => { e.stopPropagation(); handleActionClick(safeId, 'allow', 0, 'ALLOW'); }}
                            className={`px-2 py-1 border text-[9px] font-black uppercase rounded-lg transition-all ${
                              isVerifiedAllow
                                ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/30 opacity-60 cursor-not-allowed'
                                : 'bg-emerald-500/10 border-emerald-500/20 text-emerald-400 hover:bg-emerald-500 hover:text-white'
                            }`}
                          >
                            Allow
                          </button>
                          {[
                            { rate: 5000, label: '5M' },
                            { rate: 1000, label: '1M' },
                            { rate: 512, label: '512K' },
                          ].map(({ rate, label }) => {
                            const disabled = isVerifiedRate(rate);
                            return (
                              <button
                                key={rate}
                                disabled={disabled}
                                onClick={(e) => { e.stopPropagation(); handleActionClick(safeId, 'rate_limit', rate, label); }}
                                className={`px-2 py-1 border text-[9px] font-black uppercase rounded-lg transition-all ${
                                  disabled
                                    ? 'bg-amber-500/25 text-amber-200 border-amber-500/40 opacity-60 cursor-not-allowed'
                                    : 'bg-amber-500/10 border-amber-500/20 text-amber-400 hover:bg-amber-500 hover:text-white'
                                }`}
                              >
                                {label}
                              </button>
                            );
                          })}
                          <button
                            disabled={isVerifiedIsolate}
                            onClick={(e) => { e.stopPropagation(); handleActionClick(safeId, 'isolate', 0, 'ISOLATE'); }}
                            className={`px-2 py-1 border text-[9px] font-black uppercase rounded-lg transition-all ${
                              isVerifiedIsolate
                                ? 'bg-orange-500/25 text-orange-200 border-orange-500/40 opacity-60 cursor-not-allowed'
                                : 'bg-orange-500/10 border-orange-500/20 text-orange-400 hover:bg-orange-500 hover:text-white'
                            }`}
                          >
                            Isolate
                          </button>
                          <button
                            disabled={isVerifiedBlock}
                            onClick={(e) => { e.stopPropagation(); handleActionClick(safeId, 'block', 0, 'BLOCK'); }}
                            className={`px-2 py-1 border text-[9px] font-black uppercase rounded-lg transition-all ${
                              isVerifiedBlock
                                ? 'bg-red-500/25 text-red-200 border-red-500/40 opacity-60 cursor-not-allowed'
                                : 'bg-red-500/10 border-red-500/20 text-red-400 hover:bg-red-500 hover:text-white'
                            }`}
                          >
                            Block
                          </button>
                          {showRestore && (
                            <button
                              onClick={(e) => { e.stopPropagation(); handleActionClick(safeId, 'restore', 0, 'RESTORE'); }}
                              className="px-2 py-1 bg-slate-500/15 border border-slate-500/30 text-slate-300 text-[9px] font-black uppercase rounded-lg hover:bg-slate-500 hover:text-white transition-all"
                            >
                              Restore
                            </button>
                          )}
                          <div className="w-px h-5 bg-white/10 mx-0.5 my-auto"></div>
                          <button
                            onClick={(e) => { e.stopPropagation(); handleActionClick(safeId, 'Delete'); }}
                            className="px-2 py-1 bg-red-900/20 border border-red-500/30 text-red-400 text-[9px] font-black uppercase rounded-lg hover:bg-red-600 hover:text-white transition-all"
                          >
                            Delete
                          </button>
                          <button
                            onClick={(e) => { e.stopPropagation(); handleActionClick(safeId, 'Purge'); }}
                            title="Delete device and wipe all historical records"
                            className="px-2 py-1 bg-purple-900/20 border border-purple-500/30 text-purple-400 text-[9px] font-black uppercase rounded-lg hover:bg-purple-600 hover:text-white transition-all"
                          >
                            Purge
                          </button>
                        </>
                      )}
                    </div>
                  </td>
                </tr>
              );
            })}
            {filteredHosts.length === 0 && (
              <tr>
                <td colSpan="6" className="py-12 text-center text-slate-500 text-xs font-bold uppercase tracking-widest border-y border-white/5">
                  No devices found matching current filters
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {enrollModalOpen && (
        <EnrollDeviceModal onClose={() => setEnrollModalOpen(false)} onEnroll={() => {
          setEnrollModalOpen(false);
          if (onRegister) onRegister();
          showToast('success', 'Device successfully enrolled');
        }} />
      )}

      {detailsDeviceId && (
        <DeviceDetailsModal deviceId={detailsDeviceId} host={hosts.find(h => normalizeId(h.device_id || h.mac) === detailsDeviceId)} onClose={() => setDetailsDeviceId(null)} />
      )}
    </div>
  );
};

export default HostMonitoring;
