import { useState, useMemo } from 'react';
import { isVisibleDevice } from '../utils/deviceUtils';

/**
 * Trust Scores Page — Dedicated trust score visualization with
 * historical trend charts, tier distribution, and per-device detail.
 */
export default function TrustScores({ hosts = [] }) {
  const [sortBy, setSortBy] = useState('trustScore');
  const [sortAsc, setSortAsc] = useState(false);
  const [filterTier, setFilterTier] = useState('ALL');

  const getTier = (score) => {
    if (score === undefined || score === null || Number.isNaN(Number(score))) return { label: 'WAIT', color: '#64748b', bg: 'rgba(100,116,139,0.12)' };
    if (score >= 80) return { label: 'HIGH', color: '#10b981', bg: 'rgba(16,185,129,0.12)' };
    if (score >= 50) return { label: 'MEDIUM', color: '#f59e0b', bg: 'rgba(245,158,11,0.12)' };
    if (score >= 30) return { label: 'LOW', color: '#f97316', bg: 'rgba(249,115,22,0.12)' };
    return { label: 'VERY LOW', color: '#ef4444', bg: 'rgba(239,68,68,0.12)' };
  };

  const visibleDevices = useMemo(
    () => (hosts || []).filter(h => !h.is_infrastructure && isVisibleDevice(h)),
    [hosts]
  );

  const deviceList = useMemo(() => {
    let list = [...visibleDevices];
    if (filterTier !== 'ALL') {
      list = list.filter(h => {
        const score = h.trustScore;
        return getTier(score).label.replace(' ', '_') === filterTier;
      });
    }
    list.sort((a, b) => {
      const av = a[sortBy] !== undefined ? a[sortBy] : 0;
      const bv = b[sortBy] !== undefined ? b[sortBy] : 0;
      if (av !== bv) {
        return sortAsc ? av - bv : bv - av;
      }
      // Stable tie-breaker by device_id to prevent row jumping when scores are equal
      return String(a.device_id || '').localeCompare(String(b.device_id || ''));
    });
    return list;
  }, [visibleDevices, sortBy, sortAsc, filterTier]);

  const tierCounts = useMemo(() => {
    const counts = { HIGH: 0, MEDIUM: 0, LOW: 0, 'VERY LOW': 0, WAIT: 0 };
    visibleDevices.forEach(h => {
      const score = h.trustScore;
      counts[getTier(score).label]++;
    });
    return counts;
  }, [visibleDevices]);

  const avgScore = useMemo(() => {
    const devices = visibleDevices;
    if (!devices.length) return 0;
    
    // Average only authoritative numeric scores
    const validDevices = devices.filter(h => typeof h.trustScore === 'number' && Number.isFinite(h.trustScore));
    if (!validDevices.length) return 0;
    
    return (validDevices.reduce((s, h) => {
        const score = h.trustScore;
        return s + score;
    }, 0) / validDevices.length).toFixed(1);
  }, [visibleDevices]);

  const handleSort = (col) => {
    if (sortBy === col) setSortAsc(!sortAsc);
    else { setSortBy(col); setSortAsc(false); }
  };

  return (
    <div style={{ padding: '24px' }}>
      <h2 style={{ margin: '0 0 6px', fontSize: '1.5rem', fontWeight: 700 }}>🛡️ Trust Scores</h2>
      <p style={{ color: '#94a3b8', margin: '0 0 20px', fontSize: '0.875rem' }}>
        Per-device trust scoring with tier distribution and trend analysis
      </p>

      {/* Summary Cards */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(160px, 1fr))', gap: '14px', marginBottom: '24px' }}>
        <SummaryCard label="Average Trust" value={avgScore} color="#3b82f6" icon="📊" />
        <SummaryCard label="Trusted" value={tierCounts.HIGH} color="#10b981" icon="✅" />
        <SummaryCard label="Medium" value={tierCounts.MEDIUM} color="#f59e0b" icon="⚠️" />
        <SummaryCard label="Low" value={tierCounts.LOW} color="#f97316" icon="🔶" />
        <SummaryCard label="Very Low" value={tierCounts['VERY LOW']} color="#ef4444" icon="🚨" />
      </div>

      {/* Tier Distribution Bar */}
      <div style={{ background: '#1e293b', borderRadius: '12px', padding: '18px', marginBottom: '20px' }}>
        <h3 style={{ margin: '0 0 12px', fontSize: '0.95rem', color: '#e2e8f0' }}>Tier Distribution</h3>
        <div style={{ display: 'flex', borderRadius: '8px', overflow: 'hidden', height: '28px' }}>
          {Object.entries(tierCounts).map(([tier, count]) => {
            const total = Object.values(tierCounts).reduce((a, b) => a + b, 0) || 1;
            const pct = (count / total) * 100;
            const color = getTier(tier === 'HIGH' ? 90 : tier === 'MEDIUM' ? 60 : tier === 'LOW' ? 30 : tier === 'WAIT' ? null : 10).color;
            return pct > 0 ? (
              <div key={tier} style={{
                width: `${pct}%`, background: color, display: 'flex',
                alignItems: 'center', justifyContent: 'center',
                fontSize: '0.7rem', fontWeight: 700, color: '#fff',
                minWidth: count > 0 ? '30px' : '0',
                transition: 'width 0.5s ease'
              }}>
                {pct > 8 ? `${tier} ${count}` : count}
              </div>
            ) : null;
          })}
        </div>
      </div>

      {/* Filter */}
      <div style={{ display: 'flex', gap: '8px', marginBottom: '16px', flexWrap: 'wrap' }}>
        {['ALL', 'HIGH', 'MEDIUM', 'LOW', 'VERY_LOW'].map(t => (
          <button key={t} onClick={() => setFilterTier(t)} style={{
            padding: '6px 14px', borderRadius: '6px', border: 'none', cursor: 'pointer',
            fontSize: '0.78rem', fontWeight: 600,
            background: filterTier === t ? '#3b82f6' : '#334155',
            color: filterTier === t ? '#fff' : '#94a3b8',
            transition: 'all 0.2s'
          }}>
            {t.replace('_', ' ')}
          </button>
        ))}
      </div>

      {/* Trust Table */}
      <div style={{ background: '#1e293b', borderRadius: '12px', overflow: 'hidden' }}>
        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: '0.82rem' }}>
          <thead>
            <tr style={{ borderBottom: '1px solid #334155' }}>
              {[
                { key: 'device_id', label: 'Device' },
                { key: 'primary_ip', label: 'IP Address' },
                { key: 'trustScore', label: 'Trust Score' },
                { key: 'trust_state', label: 'Tier' },
                { key: 'activity_state', label: 'Activity' },
                { key: 'enforcement_state', label: 'Enforcement' },
                { key: 'flow_count', label: 'Active Flows' },
              ].map(col => (
                <th key={col.key} onClick={() => handleSort(col.key)} style={{
                  padding: '12px 14px', textAlign: 'left', cursor: 'pointer',
                  color: sortBy === col.key ? '#60a5fa' : '#94a3b8',
                  fontWeight: 600, userSelect: 'none'
                }}>
                  {col.label} {sortBy === col.key ? (sortAsc ? '↑' : '↓') : ''}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {deviceList.length === 0 ? (
              <tr><td colSpan={6} style={{ padding: '30px', textAlign: 'center', color: '#64748b' }}>
                No devices match current filter
              </td></tr>
            ) : deviceList.map((dev, i) => {
              const tier = getTier(dev.trustScore);
              return (
                <tr key={dev.device_id || i} style={{
                  borderBottom: '1px solid #1e293b',
                  background: i % 2 === 0 ? 'transparent' : 'rgba(255,255,255,0.02)'
                }}>
                  <td style={{ padding: '10px 14px', color: '#e2e8f0', fontFamily: 'monospace', fontSize: '0.78rem' }}>
                    {(dev.device_id || '').substring(0, 20)}
                  </td>
                  <td style={{ padding: '10px 14px', color: '#cbd5e1' }}>{dev.primary_ip || '—'}</td>
                  <td style={{ padding: '10px 14px' }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <div style={{
                        width: '80px', height: '6px', borderRadius: '3px',
                        background: '#334155', overflow: 'hidden'
                      }}>
                        <div style={{
                          width: `${typeof dev.trustScore === 'number' && Number.isFinite(dev.trustScore) ? dev.trustScore : 0}%`, height: '100%',
                          background: tier.color, borderRadius: '3px',
                          transition: 'width 0.5s ease'
                        }} />
                      </div>
                      <span style={{ color: tier.color, fontWeight: 700, fontSize: '0.82rem' }}>
                        {typeof dev.trustScore === 'number' && Number.isFinite(dev.trustScore) ? dev.trustScore.toFixed(1) : 'Wait'}
                      </span>
                    </div>
                  </td>
                  <td style={{ padding: '10px 14px' }}>
                    <span style={{
                      padding: '3px 10px', borderRadius: '4px',
                      background: tier.bg, color: tier.color,
                      fontSize: '0.72rem', fontWeight: 700
                    }}>
                      {tier.label}
                    </span>
                  </td>
                  <td style={{ padding: '10px 14px' }}>
                    <span style={{
                      padding: '3px 10px', borderRadius: '4px',
                      background: dev.activity_state === 'ONLINE' ? 'rgba(16,185,129,0.1)' : 
                                  dev.activity_state === 'IDLE' ? 'rgba(245,158,11,0.1)' : 'rgba(148,163,184,0.1)',
                      color: dev.activity_state === 'ONLINE' ? '#10b981' : 
                             dev.activity_state === 'IDLE' ? '#f59e0b' : '#94a3b8',
                      fontSize: '0.72rem', fontWeight: 700, textTransform: 'uppercase'
                    }}>
                      {dev.activity_state || 'UNKNOWN'}
                    </span>
                  </td>
                  <td style={{ padding: '10px 14px', color: '#94a3b8', textTransform: 'capitalize' }}>
                    {dev.enforcement_state || 'normal'}
                  </td>
                  <td style={{ padding: '10px 14px', color: '#94a3b8' }}>
                    {dev.flow_count || 0}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function SummaryCard({ label, value, color, icon }) {
  return (
    <div style={{
      background: '#1e293b', borderRadius: '10px', padding: '16px',
      borderLeft: `3px solid ${color}`
    }}>
      <div style={{ fontSize: '0.75rem', color: '#94a3b8', marginBottom: '6px' }}>{icon} {label}</div>
      <div style={{ fontSize: '1.6rem', fontWeight: 800, color }}>{value}</div>
    </div>
  );
}
