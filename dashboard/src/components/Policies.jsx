import { useState, useMemo } from 'react';
import { ApiService } from '../services/ApiService';
import { isVisibleDevice } from '../utils/deviceUtils';
import { classifyActionResponse, getHostVerificationMeta } from '../utils/truthfulness';

/**
 * Policies Page — Shows active enforcement policies, allows manual
 * policy review and removal. Displays policy rule history.
 */
export default function Policies({ hosts = [], onAction }) {
  const [filter, setFilter] = useState('all');
  const [manualMac, setManualMac] = useState('');
  const [manualAction, setManualAction] = useState('block');
  const [throttleRate, setThrottleRate] = useState(1000);
  const [actionLoading, setActionLoading] = useState(false);
  const [releasingRows, setReleasingRows] = useState({});
  const [actionMessage, setActionMessage] = useState(null);

  const isInfraHost = (dev) => {
    if (!dev) return false;
    const ip = String(dev.primary_ip || dev.ip || '').trim();
    const mac = String(dev.mac || dev.mac_address || dev.device_id || '').toLowerCase().trim();
    const role = String(dev.role || '').toUpperCase();
    const type = String(dev.type || dev.identity_type || '').toLowerCase();
    return Boolean(
      dev.is_infrastructure ||
      ip === '10.10.10.1' ||
      mac === '6e:8c:20:2a:6f:11' ||
      ['GATEWAY', 'SWITCH', 'CONTROLLER', 'INFRASTRUCTURE'].includes(role) ||
      ['gateway', 'switch', 'controller', 'infrastructure'].includes(type)
    );
  };

  const handleManualActionSubmit = async (e) => {
    e.preventDefault();
    if (!manualMac) return;
    setActionLoading(true);
    setActionMessage(null);
    try {
      const macClean = manualMac.trim().toLowerCase();
      const actionToSend = manualAction.toLowerCase();
      const targetHost = hosts.find(
        h => String(h.mac || h.mac_address || h.device_id || '').toLowerCase().trim() === macClean
      );
      if (isInfraHost(targetHost) || macClean === '6e:8c:20:2a:6f:11' || macClean === '10.10.10.1') {
        setActionMessage({ kind: 'error', text: 'Error: Protected gateway / infrastructure is immune from policy modifications' });
        return;
      }
      const ip = targetHost ? (targetHost.primary_ip || targetHost.ip || (Array.isArray(targetHost.ips) && targetHost.ips.length > 0 ? targetHost.ips[0] : '')) : '';
      const rateToSend = actionToSend === 'throttle' ? Number(throttleRate) : 0;
      const label = rateToSend ? `${actionToSend.toUpperCase()} (${rateToSend} kbps)` : actionToSend.toUpperCase();
      const res = await ApiService.applyActionRest(macClean, ip, actionToSend, rateToSend);
      const outcome = classifyActionResponse(res, label);
      setActionMessage({ kind: outcome.kind, text: `${outcome.badge}: ${outcome.message} (${macClean})` });
      if (outcome.kind === 'success') {
        setManualMac('');
      }
      if (outcome.kind === 'success' || outcome.kind === 'pending' || outcome.kind === 'warning') {
        if (onAction) onAction(macClean, actionToSend);
      }
    } catch (err) {
      setActionMessage({ kind: 'error', text: `Error: ${err?.message || 'Network failure'}` });
    } finally {
      setActionLoading(false);
    }
  };

  const normEnf = (raw) => {
    const s = String(raw || 'normal').toLowerCase();
    if (s === 'block' || s === 'blocked' || s === 'drop') return 'blocked';
    if (s === 'isolate' || s === 'isolated' || s === 'quarantine') return 'isolate';
    if (s === 'rate_limit' || s === 'rate_limited' || s === 'throttle' || s === 'throttled') return 'rate_limit';
    if (s === 'monitor' || s === 'monitored') return 'monitor';
    return 'normal';
  };

  const visibleHosts = useMemo(() => (hosts || []).filter(isVisibleDevice), [hosts]);

  const enforcedDevices = visibleHosts.filter(h => {
    const state = normEnf(h.enforcement_state);
    if (filter === 'all') return state !== 'normal';
    return state === filter;
  });

  const policyCounts = {
    blocked: visibleHosts.filter(h => normEnf(h.enforcement_state) === 'blocked').length,
    isolated: visibleHosts.filter(h => normEnf(h.enforcement_state) === 'isolate').length,
    rate_limited: visibleHosts.filter(h => normEnf(h.enforcement_state) === 'rate_limit').length,
    monitored: visibleHosts.filter(h => normEnf(h.enforcement_state) === 'monitor').length,
    normal: visibleHosts.filter(h => normEnf(h.enforcement_state) === 'normal').length,
  };

  const stateConfig = {
    blocked: { icon: '🚫', color: '#ef4444', label: 'BLOCKED' },
    isolate: { icon: '🔒', color: '#f97316', label: 'ISOLATED' },
    isolated: { icon: '🔒', color: '#f97316', label: 'ISOLATED' },
    rate_limit: { icon: '⏱️', color: '#f59e0b', label: 'RATE LIMITED' },
    rate_limited: { icon: '⏱️', color: '#f59e0b', label: 'RATE LIMITED' },
    monitor: { icon: '👁️', color: '#3b82f6', label: 'MONITORED' },
    quarantine: { icon: '☣️', color: '#dc2626', label: 'QUARANTINED' },
  };

  const handleRelease = async (dev) => {
    const mac = dev.mac || dev.device_id;
    if (!mac) return;
    const rowKey = String(mac).toLowerCase();
    if (releasingRows[rowKey]) return;
    if (isInfraHost(dev)) {
      setActionMessage({ kind: 'error', text: 'Error: Protected gateway / infrastructure is immune from policy modifications' });
      return;
    }
    setReleasingRows(prev => ({ ...prev, [rowKey]: true }));
    try {
      const ip = dev.primary_ip || dev.ip || (Array.isArray(dev.ips) && dev.ips.length > 0 ? dev.ips[0] : '');
      const res = await ApiService.applyActionRest(mac, ip, 'restore');
      const outcome = classifyActionResponse(res, 'RESTORE');
      setActionMessage({ kind: outcome.kind, text: `${outcome.badge}: ${outcome.message} (${mac})` });
      if (outcome.kind === 'success' || outcome.kind === 'pending' || outcome.kind === 'warning') {
        if (onAction) onAction(mac, 'restore');
      }
    } catch (err) {
      setActionMessage({ kind: 'error', text: `Error: ${err?.message || 'Restore request failed'}` });
    } finally {
      setReleasingRows(prev => {
        const next = { ...prev };
        delete next[rowKey];
        return next;
      });
    }
  };

  return (
    <div style={{ padding: '24px' }}>
      <h2 style={{ margin: '0 0 6px', fontSize: '1.5rem', fontWeight: 700 }}>📜 Active Policies</h2>
      <p style={{ color: '#94a3b8', margin: '0 0 20px', fontSize: '0.875rem' }}>
        Real-time view of SDN enforcement rules applied via ONOS OpenFlow
      </p>

      {/* Manual Block/Unblock Form (Requirement 6) */}
      <div style={{ background: '#1e293b', borderRadius: '12px', padding: '18px', marginBottom: '24px', border: '1px solid rgba(255,255,255,0.05)' }}>
        <h3 style={{ margin: '0 0 12px', fontSize: '0.95rem', color: '#e2e8f0', fontWeight: 700 }}>⚡ Manual Zero-Trust Enforcement</h3>
        <form onSubmit={handleManualActionSubmit} style={{ display: 'flex', gap: '12px', alignItems: 'center', flexWrap: 'wrap' }}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
            <input
              type="text"
              placeholder="MAC Address (e.g. aa:bb:cc:dd:ee:ff)"
              value={manualMac}
              required
              onChange={e => setManualMac(e.target.value)}
              style={{
                background: 'rgba(0,0,0,0.4)', border: '1px solid rgba(255,255,255,0.1)',
                borderRadius: '8px', padding: '8px 12px', color: '#fff', fontSize: '0.85rem',
                minWidth: '280px', outline: 'none'
              }}
            />
          </div>
          <select
            value={manualAction}
            onChange={e => setManualAction(e.target.value)}
            style={{
              background: '#334155', border: 'none', borderRadius: '8px',
              padding: '8px 12px', color: '#fff', fontSize: '0.85rem', cursor: 'pointer',
              outline: 'none'
            }}
          >
            <option value="trust">Trust Device</option>
            <option value="verify">Verify Device</option>
            <option value="throttle">Rate Limit (Throttle)</option>
            <option value="isolate">Isolate Device</option>
            <option value="block">Block Device</option>
            <option value="restore">Restore Traffic</option>
            <option value="reset">Reset State</option>
          </select>
          {manualAction === 'throttle' && (
            <select
              value={throttleRate}
              onChange={e => setThrottleRate(Number(e.target.value))}
              aria-label="Throttle rate preset"
              style={{
                background: '#334155', border: '1px solid #f59e0b55', borderRadius: '8px',
                padding: '8px 12px', color: '#fde68a', fontSize: '0.85rem', cursor: 'pointer',
                outline: 'none'
              }}
            >
              <option value={512}>512 Kbps (Trust 55)</option>
              <option value={1000}>1 Mbps (Trust 65)</option>
              <option value={5000}>5 Mbps (Trust 75)</option>
            </select>
          )}
          <button
            type="submit"
            disabled={actionLoading}
            style={{
              background: ['block', 'isolate'].includes(manualAction) ? '#ef4444' : manualAction === 'throttle' ? '#f59e0b' : '#10b981',
              color: '#fff', border: 'none', borderRadius: '8px',
              padding: '8px 16px', fontSize: '0.85rem', fontWeight: 700,
              cursor: 'pointer', opacity: actionLoading ? 0.5 : 1,
              transition: 'background 0.2s'
            }}
          >
            {actionLoading ? 'Applying...' : 'Apply Action'}
          </button>
        </form>
        {actionMessage && (
          <div style={{
            marginTop: '10px',
            fontSize: '0.8rem',
            fontWeight: 600,
            color:
              actionMessage.kind === 'success' ? '#10b981' :
              actionMessage.kind === 'pending' ? '#fbbf24' :
              actionMessage.kind === 'warning' ? '#fb923c' : '#ef4444'
          }}>
            {actionMessage.text}
          </div>
        )}
      </div>

      {/* Policy Summary Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: '12px', marginBottom: '24px' }}>
        <PolicyCard label="Blocked" count={policyCounts.blocked} color="#ef4444" icon="🚫" />
        <PolicyCard label="Isolated" count={policyCounts.isolated} color="#f97316" icon="🔒" />
        <PolicyCard label="Rate Limited" count={policyCounts.rate_limited} color="#f59e0b" icon="⏱️" />
        <PolicyCard label="Monitored" count={policyCounts.monitored} color="#3b82f6" icon="👁️" />
        <PolicyCard label="Normal" count={policyCounts.normal} color="#10b981" icon="✅" />
      </div>

      {/* Filter Buttons */}
      <div style={{ display: 'flex', gap: '8px', marginBottom: '16px', flexWrap: 'wrap' }}>
        {[
          { key: 'all', label: 'All Enforced' },
          { key: 'blocked', label: 'Blocked' },
          { key: 'isolate', label: 'Isolated' },
          { key: 'rate_limit', label: 'Rate Limited' },
          { key: 'monitor', label: 'Monitored' },
        ].map(f => (
          <button key={f.key} onClick={() => setFilter(f.key)} style={{
            padding: '6px 14px', borderRadius: '6px', border: 'none', cursor: 'pointer',
            fontSize: '0.78rem', fontWeight: 600,
            background: filter === f.key ? '#3b82f6' : '#334155',
            color: filter === f.key ? '#fff' : '#94a3b8',
          }}>
            {f.label}
          </button>
        ))}
      </div>

      {/* Policy Enforcement Rules */}
      <div style={{ background: '#1e293b', borderRadius: '12px', overflow: 'hidden' }}>
        {enforcedDevices.length === 0 ? (
          <div style={{ padding: '40px', textAlign: 'center', color: '#64748b' }}>
            <div style={{ fontSize: '2rem', marginBottom: '8px' }}>✅</div>
            <div>No active enforcement policies. All devices operating normally.</div>
          </div>
        ) : (
          <div>
            {enforcedDevices.map((dev, i) => {
              const state = dev.enforcement_state || 'normal';
              const config = stateConfig[state] || { icon: '❓', color: '#64748b', label: state.toUpperCase() };
              const meta = getHostVerificationMeta(dev);
              return (
                <div key={dev.device_id || i} style={{
                  display: 'flex', alignItems: 'center', justifyContent: 'space-between',
                  padding: '14px 18px',
                  borderBottom: i < enforcedDevices.length - 1 ? '1px solid #334155' : 'none',
                  background: i % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.015)'
                }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: '14px', flex: 1 }}>
                    <span style={{ fontSize: '1.3rem' }}>{config.icon}</span>
                    <div>
                      <div style={{ color: '#e2e8f0', fontWeight: 600, fontSize: '0.85rem' }}>
                        {dev.primary_ip || dev.device_id || 'Unknown'}
                      </div>
                      <div style={{ color: '#64748b', fontSize: '0.72rem', fontFamily: 'monospace' }}>
                        {dev.mac || dev.device_id || ''}
                      </div>
                    </div>
                  </div>

                  <div style={{ display: 'flex', alignItems: 'center', gap: '12px', flexWrap: 'wrap', justifyContent: 'flex-end' }}>
                    <span style={{
                      padding: '4px 10px', borderRadius: '4px',
                      background: `${config.color}22`, color: config.color,
                      fontSize: '0.72rem', fontWeight: 700
                    }}>
                      {config.label}
                    </span>

                    <span style={{
                      padding: '3px 8px', borderRadius: '4px',
                      background: meta.sourceLabel === 'MANUAL' ? 'rgba(34,211,238,0.15)' : 'rgba(148,163,184,0.15)',
                      color: meta.sourceLabel === 'MANUAL' ? '#67e8f9' : '#94a3b8',
                      fontSize: '0.68rem', fontWeight: 700
                    }}>
                      {meta.sourceLabel}
                    </span>

                    <span className={`px-2 py-1 rounded border text-[10px] font-black uppercase tracking-wider ${meta.verificationBadgeClass}`}>
                      {meta.verificationState}
                    </span>

                    <div style={{ textAlign: 'right' }}>
                      <div className="font-mono text-sm font-bold text-white tracking-wider">
                        {typeof dev.trustScore === 'number' && Number.isFinite(dev.trustScore) ? dev.trustScore.toFixed(1) : '—'}
                      </div>
                      <div style={{ color: '#64748b', fontSize: '0.68rem' }}>trust</div>
                    </div>

                    <button
                      disabled={Boolean(releasingRows[String(dev.mac || dev.device_id || '').toLowerCase()])}
                      onClick={() => handleRelease(dev)}
                      style={{
                        padding: '6px 14px', borderRadius: '6px',
                        border: '1px solid #334155', background: 'transparent',
                        color: '#94a3b8', fontSize: '0.75rem',
                        cursor: releasingRows[String(dev.mac || dev.device_id || '').toLowerCase()] ? 'wait' : 'pointer',
                        opacity: releasingRows[String(dev.mac || dev.device_id || '').toLowerCase()] ? 0.6 : 1,
                        transition: 'all 0.2s'
                      }}
                      onMouseEnter={e => { e.target.style.background = '#334155'; e.target.style.color = '#e2e8f0'; }}
                      onMouseLeave={e => { e.target.style.background = 'transparent'; e.target.style.color = '#94a3b8'; }}
                    >
                      {releasingRows[String(dev.mac || dev.device_id || '').toLowerCase()] ? 'Restoring...' : 'Release'}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Policy Rules Reference */}
      <div style={{ background: '#1e293b', borderRadius: '12px', padding: '18px', marginTop: '20px' }}>
        <h3 style={{ margin: '0 0 12px', fontSize: '0.95rem', color: '#e2e8f0' }}>📋 Policy Rules Reference</h3>
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.8rem' }}>
          <thead>
            <tr style={{ borderBottom: '1px solid #334155' }}>
              <th style={{ padding: '8px 12px', textAlign: 'left', color: '#94a3b8' }}>Trust Range</th>
              <th style={{ padding: '8px 12px', textAlign: 'left', color: '#94a3b8' }}>Tier</th>
              <th style={{ padding: '8px 12px', textAlign: 'left', color: '#94a3b8' }}>Action</th>
              <th style={{ padding: '8px 12px', textAlign: 'left', color: '#94a3b8' }}>OpenFlow Priority</th>
              <th style={{ padding: '8px 12px', textAlign: 'left', color: '#94a3b8' }}>Description</th>
            </tr>
          </thead>
          <tbody>
            {[
              { range: '80 – 100', tier: 'TRUSTED', action: 'Allow (Normal)', priority: '—', desc: 'Standard forwarding, no enforcement', color: '#10b981' },
              { range: '70 – 79', tier: 'MEDIUM HIGH', action: 'Rate Limit (5 Mbps)', priority: '22000', desc: 'Metered forwarding at 5000 Kbps (HIGH)', color: '#f59e0b' },
              { range: '60 – 69', tier: 'MEDIUM', action: 'Rate Limit (1 Mbps)', priority: '22000', desc: 'Metered forwarding at 1000 Kbps (MEDIUM)', color: '#f59e0b' },
              { range: '50 – 59', tier: 'ELEVATED RISK', action: 'Rate Limit (512 Kbps)', priority: '22000', desc: 'Metered forwarding at 512 Kbps (LOW)', color: '#f97316' },
              { range: '30 – 49', tier: 'HIGH RISK', action: 'Isolate', priority: '40000', desc: 'Controller-only output (quarantine)', color: '#ea580c' },
              { range: '0 – 29', tier: 'CRITICAL', action: 'Block', priority: '40000', desc: 'DROP all traffic from device', color: '#ef4444' },
            ].map((r, i) => (
              <tr key={i} style={{ borderBottom: '1px solid #1e293b' }}>
                <td style={{ padding: '8px 12px', color: r.color, fontWeight: 600 }}>{r.range}</td>
                <td style={{ padding: '8px 12px', color: '#cbd5e1' }}>{r.tier}</td>
                <td style={{ padding: '8px 12px', color: '#e2e8f0', fontWeight: 600 }}>{r.action}</td>
                <td style={{ padding: '8px 12px', color: '#94a3b8', fontFamily: 'monospace' }}>{r.priority}</td>
                <td style={{ padding: '8px 12px', color: '#64748b' }}>{r.desc}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function PolicyCard({ label, count, color, icon }) {
  return (
    <div style={{
      background: '#1e293b', borderRadius: '10px', padding: '14px',
      borderLeft: `3px solid ${color}`,
      opacity: count > 0 ? 1 : 0.5
    }}>
      <div style={{ fontSize: '0.72rem', color: '#94a3b8', marginBottom: '4px' }}>{icon} {label}</div>
      <div style={{ fontSize: '1.5rem', fontWeight: 800, color }}>{count}</div>
    </div>
  );
}
