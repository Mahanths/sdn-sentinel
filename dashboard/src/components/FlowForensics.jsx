import { useState, Fragment, memo } from 'react';
import { ChevronDown, ChevronUp, Zap, Activity, Lock, Layers, Network, AlertTriangle, KeyRound, ShieldAlert } from 'lucide-react';
import { getPredictedClassConfidence } from '../utils/mlUtils';
import { ApiService } from '../services/ApiService';
import { isFiniteNumber } from '../utils/truthfulness';

const PROTO_COLORS = {
  DNS: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  HTTP: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
  TLS: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
  DHCP: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
  ARP: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
  ICMP: 'bg-pink-500/15 text-pink-300 border-pink-500/30',
  ICMPv6: 'bg-pink-500/15 text-pink-300 border-pink-500/30',
};

const SEV_COLORS = {
  HIGH: 'bg-red-500/20 text-red-400 border-red-500/40',
  MEDIUM: 'bg-amber-500/20 text-amber-400 border-amber-500/40',
  LOW: 'bg-sky-500/20 text-sky-400 border-sky-500/40',
  INFO: 'bg-slate-500/15 text-slate-400 border-white/10',
};

const FlowForensics = ({
  flows = [],
  hosts = {},
  dpiEvents = [],
  dpiSessions = [],
  dpiStats = {},
  dpiState = {},
  isAuthenticated = false,
  onLoginSuccess,
}) => {
  const [viewMode, setViewMode] = useState('dpi_events'); // 'dpi_events' | 'dpi_sessions' | 'ml_flows'
  const [expandedRow, setExpandedRow] = useState(null);
  const [protoFilter, setProtoFilter] = useState('ALL');
  const [threatOnly, setThreatOnly] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [loginBusy, setLoginBusy] = useState(false);
  const [loginError, setLoginError] = useState('');

  const handleDpiLogin = async (e) => {
    e.preventDefault();
    setLoginBusy(true);
    setLoginError('');
    try {
      const res = await ApiService.login(username.trim(), password);
      if (res?.authenticated) {
        setUsername('');
        setPassword('');
        if (onLoginSuccess) onLoginSuccess(res);
      } else {
        setLoginError(res?.error || 'Operator authentication failed');
      }
    } finally {
      setLoginBusy(false);
    }
  };

  const getPredictionStyle = (pred) => {
    const p = String(pred).toUpperCase();
    switch (p) {
      case 'BENIGN': return 'bg-emerald-500/10 text-emerald-500 border-emerald-500/20';
      case 'SUSPICIOUS': return 'bg-amber-500/10 text-amber-500 border-amber-500/20';
      case 'ATTACK': return 'bg-red-500/10 text-red-500 border-red-500/20 neon-border-red';
      default: return 'bg-slate-500/10 text-slate-500 border-slate-500/20';
    }
  };

  const toggleRow = (id) => setExpandedRow(expandedRow === id ? null : id);

  const filteredDpiEvents = dpiEvents.filter((ev) => {
    if (protoFilter !== 'ALL' && String(ev.app_protocol || '').toUpperCase() !== protoFilter) return false;
    if (threatOnly && (!ev.threats || ev.threats.length === 0)) return false;
    return true;
  });

  const filteredSessions = dpiSessions.filter((s) => {
    if (protoFilter !== 'ALL' && !(s.protocols || []).map(p => String(p).toUpperCase()).includes(protoFilter)) return false;
    if (threatOnly && (!s.threats || s.threats.length === 0)) return false;
    return true;
  });

  const protoOptions = ['ALL', 'DNS', 'HTTP', 'TLS', 'DHCP', 'ARP', 'ICMP', 'TCP', 'UDP'];
  const authRequired = Boolean(dpiState?.authRequired || !isAuthenticated);
  const forbidden = Boolean(!authRequired && dpiState?.forbidden);
  const unavailable = Boolean(!authRequired && !forbidden && dpiState?.unavailable);
  const statsLoaded = Boolean(!authRequired && !forbidden && !unavailable && dpiState?.loaded);
  const pipeActiveKnown = statsLoaded && typeof dpiStats?.pipeline_active === 'boolean';
  const pipeActive = pipeActiveKnown && dpiStats.pipeline_active === true;

  const engineStatusLabel = authRequired
    ? 'AUTH REQUIRED (401)'
    : forbidden
    ? 'FORBIDDEN (403)'
    : unavailable
    ? 'UNAVAILABLE'
    : !pipeActiveKnown
    ? 'UNKNOWN'
    : pipeActive
    ? `LIVE (${dpiStats?.capture_interface || 'mirror0'})`
    : 'INACTIVE';

  const engineStatusClass = authRequired || forbidden
    ? 'text-amber-300'
    : unavailable
    ? 'text-rose-400'
    : !pipeActiveKnown
    ? 'text-slate-400'
    : pipeActive
    ? 'text-emerald-400'
    : 'text-amber-400';

  const pktProcessed = statsLoaded && isFiniteNumber(dpiStats?.packets_processed) ? dpiStats.packets_processed : '—';
  const pktDropped = statsLoaded && isFiniteNumber(dpiStats?.packets_dropped) ? dpiStats.packets_dropped : '—';
  const parseErrors = statsLoaded && isFiniteNumber(dpiStats?.parse_errors) ? dpiStats.parse_errors : '—';
  const queueDepth = statsLoaded && isFiniteNumber(dpiStats?.queue_depth) ? dpiStats.queue_depth : '—';
  const queueCap = statsLoaded && isFiniteNumber(dpiStats?.queue_capacity) ? dpiStats.queue_capacity : '—';
  const avgLatency = statsLoaded && isFiniteNumber(dpiStats?.avg_parse_latency_us) ? `${dpiStats.avg_parse_latency_us.toFixed(0)}µs` : '—';
  const storedThreats = statsLoaded && isFiniteNumber(dpiStats?.stored_threat_events) ? dpiStats.stored_threat_events : '—';

  const renderDpiGate = () => {
    if (authRequired) {
      return (
        <div className="p-8 rounded-2xl bg-amber-500/5 border border-amber-500/30 flex flex-col items-center text-center gap-4">
          <div className="w-12 h-12 rounded-2xl bg-amber-500/15 border border-amber-500/30 flex items-center justify-center text-amber-300">
            <KeyRound size={22} />
          </div>
          <div>
            <h4 className="text-sm font-black text-white uppercase tracking-widest">Operator Sign-In Required (401)</h4>
            <p className="text-xs text-slate-300 mt-1 max-w-md">
              {dpiState?.error || 'DPI Forensics endpoints (/api/dpi/events, /api/dpi/sessions, /api/dpi/stats) require an authenticated operator session. No live packet data is shown until signed in.'}
            </p>
          </div>
          <form onSubmit={handleDpiLogin} className="flex flex-wrap items-center justify-center gap-2 w-full max-w-lg">
            <input
              type="text"
              placeholder="Operator username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              className="px-3 py-2 rounded-xl bg-black/40 border border-white/10 text-xs text-white outline-none"
            />
            <input
              type="password"
              placeholder="Password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              required
              className="px-3 py-2 rounded-xl bg-black/40 border border-white/10 text-xs text-white outline-none"
            />
            <button
              type="submit"
              disabled={loginBusy}
              className="px-4 py-2 rounded-xl bg-brand text-white text-xs font-black uppercase tracking-wider hover:bg-brand/80 disabled:opacity-50"
            >
              {loginBusy ? 'Signing In...' : 'Sign In'}
            </button>
          </form>
          {loginError && <div className="text-xs font-bold text-rose-400">{loginError}</div>}
        </div>
      );
    }
    if (forbidden) {
      return (
        <div className="p-8 rounded-2xl bg-rose-500/5 border border-rose-500/30 flex flex-col items-center text-center gap-3">
          <ShieldAlert size={26} className="text-rose-400" />
          <h4 className="text-sm font-black text-white uppercase tracking-widest">Access Forbidden (403)</h4>
          <p className="text-xs text-slate-300 max-w-md">{dpiState?.error || 'Your operator role is not authorized to view DPI forensics data.'}</p>
        </div>
      );
    }
    if (unavailable) {
      return (
        <div className="p-8 rounded-2xl bg-white/[0.02] border border-rose-500/20 flex flex-col items-center text-center gap-3">
          <AlertTriangle size={26} className="text-rose-400" />
          <h4 className="text-sm font-black text-white uppercase tracking-widest">DPI Forensics Unavailable</h4>
          <p className="text-xs text-slate-300 max-w-md">{dpiState?.error || 'Unable to load DPI events, sessions, or stats from the backend API.'}</p>
        </div>
      );
    }
    return null;
  };

  return (
    <div className="flex flex-col h-full overflow-hidden gap-4">
      {/* Live DPI Observability Strip */}
      <div className="grid grid-cols-2 md:grid-cols-6 gap-3">
        <div className="p-3 rounded-xl bg-black/30 border border-white/10">
          <div className="text-[9px] font-black text-slate-500 uppercase tracking-widest">DPI Engine</div>
          <div className={`text-xs font-black mt-1 ${engineStatusClass}`}>
            {engineStatusLabel}
          </div>
        </div>
        <div className="p-3 rounded-xl bg-black/30 border border-white/10">
          <div className="text-[9px] font-black text-slate-500 uppercase tracking-widest">Packets Inspected</div>
          <div className="text-xs font-mono font-bold text-white mt-1">{pktProcessed}</div>
        </div>
        <div className="p-3 rounded-xl bg-black/30 border border-white/10">
          <div className="text-[9px] font-black text-slate-500 uppercase tracking-widest">Drops / Parse Err</div>
          <div className={`text-xs font-mono font-bold mt-1 ${statsLoaded && ((dpiStats?.packets_dropped || 0) > 0 || (dpiStats?.parse_errors || 0) > 0) ? 'text-amber-400' : (statsLoaded ? 'text-emerald-400' : 'text-slate-400')}`}>
            {pktDropped} / {parseErrors}
          </div>
        </div>
        <div className="p-3 rounded-xl bg-black/30 border border-white/10">
          <div className="text-[9px] font-black text-slate-500 uppercase tracking-widest">Queue / Latency</div>
          <div className="text-xs font-mono font-bold text-white mt-1">
            {queueDepth}/{queueCap} • {avgLatency}
          </div>
        </div>
        <div className="p-3 rounded-xl bg-black/30 border border-white/10">
          <div className="text-[9px] font-black text-slate-500 uppercase tracking-widest">DPI Threats</div>
          <div className={`text-xs font-mono font-bold mt-1 ${statsLoaded && (dpiStats?.stored_threat_events || 0) > 0 ? 'text-red-400' : 'text-slate-300'}`}>
            {storedThreats}
          </div>
        </div>
        <div className="p-3 rounded-xl bg-black/30 border border-white/10">
          <div className="text-[9px] font-black text-slate-500 uppercase tracking-widest">Encrypted Scope</div>
          <div className="text-[10px] font-bold text-violet-300 mt-1 flex items-center gap-1">
            <Lock size={11} /> Metadata Only
          </div>
        </div>
      </div>

      {/* View Switcher & Filters */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 bg-black/30 p-1 rounded-xl border border-white/10">
          {[
            { id: 'dpi_events', label: `DPI Events (${statsLoaded ? dpiEvents.length : '—'})`, icon: Layers },
            { id: 'dpi_sessions', label: `DPI Sessions (${statsLoaded ? dpiSessions.length : '—'})`, icon: Network },
            { id: 'ml_flows', label: `ML Flow Predictions (${flows.length})`, icon: Activity },
          ].map((tab) => (
            <button
              key={tab.id}
              onClick={() => { setViewMode(tab.id); setExpandedRow(null); }}
              className={`px-3 py-1.5 rounded-lg text-[10px] font-black uppercase tracking-wider flex items-center gap-1.5 transition-all ${
                viewMode === tab.id ? 'bg-brand text-white shadow' : 'text-slate-400 hover:text-white hover:bg-white/5'
              }`}
            >
              <tab.icon size={12} /> {tab.label}
            </button>
          ))}
        </div>

        {viewMode !== 'ml_flows' && statsLoaded && (
          <div className="flex flex-wrap items-center gap-2">
            <select
              value={protoFilter}
              onChange={(e) => setProtoFilter(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-black/40 border border-white/10 text-[10px] font-bold text-slate-200 outline-none"
            >
              {protoOptions.map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
            <button
              onClick={() => setThreatOnly(v => !v)}
              className={`px-2.5 py-1.5 rounded-lg border text-[10px] font-black uppercase tracking-wider flex items-center gap-1 ${
                threatOnly ? 'bg-red-500/20 border-red-500/40 text-red-300' : 'bg-black/30 border-white/10 text-slate-400'
              }`}
            >
              <AlertTriangle size={11} /> Threats Only
            </button>
          </div>
        )}
      </div>

      {/* TAB 1: REAL DPI PACKET EVENTS */}
      {viewMode === 'dpi_events' && (authRequired || forbidden || unavailable ? renderDpiGate() : (
        <div className="overflow-auto custom-scrollbar">
          <table className="w-full text-left border-separate border-spacing-y-2">
            <thead className="sticky top-0 bg-[#081120] z-10">
              <tr className="text-[11px] font-black text-slate-400 uppercase tracking-[0.15em]">
                <th className="pb-3 pl-4 w-8"></th>
                <th className="pb-3">Time / Session</th>
                <th className="pb-3">Endpoints</th>
                <th className="pb-3 text-center">Protocol</th>
                <th className="pb-3 text-center">Visibility</th>
                <th className="pb-3">Extracted Metadata</th>
                <th className="pb-3 pr-4 text-center">Severity / Threats</th>
              </tr>
            </thead>
            <tbody>
              {filteredDpiEvents.map((ev) => {
                const isExpanded = expandedRow === `ev-${ev.id}`;
                const tsMs = ev.timestamp ? ev.timestamp * 1000 : 0;
                const pStyle = PROTO_COLORS[ev.app_protocol] || 'bg-slate-500/15 text-slate-300 border-white/10';
                const sStyle = SEV_COLORS[ev.severity] || SEV_COLORS.INFO;
                return (
                  <Fragment key={`ev-${ev.id}`}>
                    <tr
                      onClick={() => toggleRow(`ev-${ev.id}`)}
                      className={`cursor-pointer border-y border-white/5 transition-all ${isExpanded ? 'bg-white/5' : 'hover:bg-white/[0.03]'}`}
                    >
                      <td className="py-2.5 pl-4 rounded-l-xl border-l border-white/5">
                        {isExpanded ? <ChevronUp size={13} className="text-brand" /> : <ChevronDown size={13} className="text-slate-500" />}
                      </td>
                      <td className="py-2.5">
                        <div className="text-[11px] font-mono text-slate-300">{tsMs ? new Date(tsMs).toLocaleTimeString() : '—'}</div>
                        <div className="text-[9px] font-mono text-slate-500">{ev.session_id || 'no-session'}</div>
                      </td>
                      <td className="py-2.5">
                        <div className="text-[11px] font-mono text-white">
                          {ev.src_ip || ev.src_mac}{ev.src_port ? `:${ev.src_port}` : ''} → {ev.dst_ip || ev.dst_mac}{ev.dst_port ? `:${ev.dst_port}` : ''}
                        </div>
                        <div className="text-[9px] font-mono text-slate-500">{ev.l3_protocol}/{ev.l4_protocol} • {ev.packet_length}B</div>
                      </td>
                      <td className="py-2.5 text-center">
                        <span className={`px-2 py-0.5 rounded border text-[10px] font-black uppercase ${pStyle}`}>
                          {ev.app_protocol}
                        </span>
                        <div className="text-[8px] text-slate-500 uppercase mt-0.5">{ev.identification_method}</div>
                      </td>
                      <td className="py-2.5 text-center">
                        {ev.encrypted_payload ? (
                          <span className="px-2 py-0.5 rounded bg-violet-500/15 border border-violet-500/30 text-violet-300 text-[9px] font-bold">
                            Encrypted Meta
                          </span>
                        ) : (
                          <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/20 text-emerald-300 text-[9px] font-bold">
                            {ev.payload_inspected ? 'Plaintext Meta' : 'Header Only'}
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 text-[11px] font-mono text-slate-200 max-w-md truncate" title={ev.summary}>
                        {ev.summary || '—'}
                      </td>
                      <td className="py-2.5 pr-4 rounded-r-xl border-r border-white/5 text-center">
                        <span className={`px-2 py-0.5 rounded border text-[9px] font-black uppercase ${sStyle}`}>
                          {ev.threats?.length ? `${ev.severity} (${ev.threats.length})` : 'INFO'}
                        </span>
                      </td>
                    </tr>
                    {isExpanded && (
                      <tr>
                        <td colSpan="7" className="p-4 bg-black/40 border-x border-b border-white/5 rounded-b-xl">
                          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-[11px]">
                            <div className="p-3 bg-white/5 rounded-lg border border-white/5">
                              <div className="text-[9px] font-black text-slate-400 uppercase tracking-widest mb-2">Decoded Protocol Metadata</div>
                              <pre className="text-[10px] font-mono text-slate-200 whitespace-pre-wrap break-all">
                                {JSON.stringify(ev.metadata || {}, null, 2)}
                              </pre>
                            </div>
                            <div className="p-3 bg-white/5 rounded-lg border border-white/5">
                              <div className="text-[9px] font-black text-slate-400 uppercase tracking-widest mb-2">Threat Indicators & Scope</div>
                              <div className="text-[10px] text-slate-400 mb-2">
                                Payload Decrypted: <span className="font-mono text-white">false</span> • Raw Sensitive Payload Stored: <span className="font-mono text-emerald-400">false</span>
                              </div>
                              {ev.threats?.length ? (
                                <ul className="space-y-1.5">
                                  {ev.threats.map((t, ti) => (
                                    <li key={ti} className="p-2 rounded bg-red-500/10 border border-red-500/20 text-[10px]">
                                      <span className="font-black text-red-300">{t.code}</span> ({t.severity}): <span className="text-slate-200">{t.detail}</span>
                                    </li>
                                  ))}
                                </ul>
                              ) : (
                                <div className="text-[10px] text-emerald-400">No rule-based DPI anomalies triggered for this frame.</div>
                              )}
                            </div>
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
              {filteredDpiEvents.length === 0 && (
                <tr>
                  <td colSpan="7" className="py-16 text-center text-xs text-slate-400">
                    {!statsLoaded
                      ? 'Loading real DPI events from backend API...'
                      : pipeActive
                      ? 'No DPI events match the selected filter yet.'
                      : 'DPI agent (mirror0) is not currently publishing events to packet_forensics.db.'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      ))}

      {/* TAB 2: RECONSTRUCTED DPI SESSIONS */}
      {viewMode === 'dpi_sessions' && (authRequired || forbidden || unavailable ? renderDpiGate() : (
        <div className="overflow-auto custom-scrollbar">
          <table className="w-full text-left border-separate border-spacing-y-2">
            <thead className="sticky top-0 bg-[#081120] z-10">
              <tr className="text-[11px] font-black text-slate-400 uppercase tracking-[0.15em]">
                <th className="pb-3 pl-4">Session ID</th>
                <th className="pb-3">5-Tuple</th>
                <th className="pb-3 text-center">Protocols</th>
                <th className="pb-3 text-center">Pkts / Bytes</th>
                <th className="pb-3">SNI / DNS / HTTP Hosts</th>
                <th className="pb-3 pr-4 text-center">Threats</th>
              </tr>
            </thead>
            <tbody>
              {filteredSessions.map((s) => (
                <tr key={s.session_id} className="bg-white/[0.02] border-y border-white/5 text-[11px]">
                  <td className="py-2.5 pl-4 rounded-l-xl font-mono text-brand">{s.session_id}</td>
                  <td className="py-2.5 font-mono text-white">
                    {s.src_ip}:{s.src_port} ↔ {s.dst_ip}:{s.dst_port}
                    <div className="text-[9px] text-slate-500">{s.l4_protocol} • {(s.duration_ms || 0).toFixed(1)}ms</div>
                  </td>
                  <td className="py-2.5 text-center">
                    <div className="flex flex-wrap justify-center gap-1">
                      {(s.protocols || []).map((p) => (
                        <span key={p} className={`px-1.5 py-0.5 rounded border text-[9px] font-black ${PROTO_COLORS[p] || 'bg-slate-500/15 text-slate-300 border-white/10'}`}>{p}</span>
                      ))}
                    </div>
                  </td>
                  <td className="py-2.5 text-center font-mono text-slate-200">{s.packet_count} / {s.byte_count}B</td>
                  <td className="py-2.5 font-mono text-[10px] text-slate-300 max-w-sm truncate">
                    {[...(s.sni_list || []), ...(s.dns_names || []), ...(s.http_hosts || [])].slice(0, 4).join(', ') || '—'}
                  </td>
                  <td className="py-2.5 pr-4 rounded-r-xl text-center">
                    {s.threats?.length ? (
                      <span className="px-2 py-0.5 rounded bg-red-500/20 border border-red-500/40 text-red-300 text-[9px] font-black">{s.threats.join(', ')}</span>
                    ) : <span className="text-slate-500 text-[10px]">None</span>}
                  </td>
                </tr>
              ))}
              {filteredSessions.length === 0 && (
                <tr><td colSpan="6" className="py-16 text-center text-xs text-slate-400">{statsLoaded ? 'No reconstructed DPI sessions match the current filter.' : 'Loading reconstructed DPI sessions...'}</td></tr>
              )}
            </tbody>
          </table>
        </div>
      ))}

      {/* TAB 3: ML FLOW PREDICTIONS (Explicitly separated from DPI) */}
      {viewMode === 'ml_flows' && (
        <div className="overflow-auto custom-scrollbar">
          <div className="mb-3 p-2.5 rounded-xl bg-blue-500/10 border border-blue-500/20 text-[10px] text-blue-200">
            <strong>Note:</strong> This tab shows 40-feature Isolation Forest → XGBoost <strong>ML flow predictions</strong>, distinct from packet-level L2–L7 DPI metadata in the DPI Events/Sessions tabs.
          </div>
          <table className="w-full text-left border-separate border-spacing-y-2">
            <thead className="sticky top-0 bg-[#081120] z-10">
              <tr className="text-[11px] font-black text-slate-400 uppercase tracking-[0.15em]">
                <th className="pb-4 pl-4 w-10"></th>
                <th className="pb-4">Flow</th>
                <th className="pb-4 text-center">Protocol</th>
                <th className="pb-4 text-center">Features</th>
                <th className="pb-4 text-center">IF Score</th>
                <th className="pb-4 text-center">Prediction</th>
                <th className="pb-4 text-center">Confidence</th>
                <th className="pb-4 text-center">Trust</th>
                <th className="pb-4 text-center">Policy</th>
                <th className="pb-4 pr-4 text-center">Verification</th>
              </tr>
            </thead>
            <tbody>
              {flows.map((flow, i) => {
                const rawTs = flow.time || flow.timestamp || 0;
                const tsMs = rawTs && rawTs < 1e12 ? rawTs * 1000 : rawTs;
                const flowId = flow.prediction_id || flow.flow_id || `${tsMs}-${i}`;
                const isExpanded = expandedRow === flowId;
                const featureCount = flow.feature_count ?? (flow.features ? Object.keys(flow.features).length : 0);
                const predictionRaw = flow.prediction ?? flow.prediction_label;
                const prediction = (predictionRaw !== null && predictionRaw !== '') ? String(predictionRaw).toUpperCase() : "UNKNOWN";
                const isAttack = prediction === 'ATTACK' || flow.is_attack;
                const isSuspicious = prediction === 'SUSPICIOUS';
                const rowGlow = isAttack ? 'shadow-[0_0_15px_rgba(239,68,68,0.2)] border-red-500/30' :
                                isSuspicious ? 'shadow-[0_0_10px_rgba(245,158,11,0.1)] border-amber-500/20' :
                                'border-white/5';
                const anomaly = flow.anomaly_score ?? flow.isolation_forest_score ?? 0;
                let rawConf = flow.confidence ?? flow.ensemble_confidence;
                let confidenceDisplay = '—';
                let numConf = 0;
                if (rawConf !== undefined && rawConf !== null) {
                  let attackProbability = typeof rawConf === 'string' ? parseFloat(rawConf) || 0 : rawConf;
                  if (attackProbability > 1.5) attackProbability = attackProbability / 100;
                  numConf = getPredictedClassConfidence(prediction, attackProbability) * 100;
                  confidenceDisplay = `${numConf.toFixed(1)}%`;
                }
                const flowMac = (flow.mac || '').toLowerCase();
                const flowIp = flow.host || flow.source_ip || flow.src_ip;
                const matchedHost = hosts[flowMac] || Object.values(hosts).find(h => h.primary_ip === flowIp) || null;
                const displayTrust = matchedHost?.trustScore ?? matchedHost?.trust_score;
                let displayAction = matchedHost?.policy || 'ALLOW';
                const normAction = String(displayAction).toUpperCase();
                if (normAction.includes('BLOCK') || normAction.includes('DROP')) displayAction = 'BLOCK';
                else if (normAction.includes('ISOLATE') || normAction.includes('QUARANTINE')) displayAction = 'ISOLATE';
                else if (normAction.includes('RATE') || normAction.includes('THROTTLE')) displayAction = 'RATE_LIMIT';
                else displayAction = 'ALLOW';
                const displayVerify = flow.ovs_verification ?? matchedHost?.verification_status ?? null;

                return (
                  <Fragment key={flowId}>
                    <tr className={`group transition-all cursor-pointer ${isExpanded ? 'bg-white/5' : 'hover:bg-white/[0.02]'} ${rowGlow} border-y`} onClick={() => toggleRow(flowId)}>
                      <td className="py-3 pl-4 rounded-l-xl border-l">{isExpanded ? <ChevronUp size={14} className="text-brand" /> : <ChevronDown size={14} className="text-slate-500" />}</td>
                      <td className="py-3">
                        <div className="text-xs font-mono text-slate-400">{tsMs ? new Date(tsMs).toLocaleTimeString() : '—'}</div>
                        <div className="text-xs font-bold text-white">{flow.source_ip || flow.src_ip} <span className="text-slate-500">→</span> <span className="text-slate-300">{flow.destination_ip || flow.dst_ip}</span></div>
                      </td>
                      <td className="py-3 text-center"><span className="text-[10px] px-2 py-0.5 bg-black/30 rounded border border-white/10 text-slate-300 font-black">{flow.protocol || flow.proto || 'TCP'}</span></td>
                      <td className="py-3 text-center text-xs font-mono text-slate-300">{featureCount || '—'}</td>
                      <td className="py-3 text-center text-xs font-mono font-bold text-emerald-400">{Number(anomaly).toFixed(2)}</td>
                      <td className="py-3 text-center"><span className={`px-3 py-1 rounded-full border text-[10px] font-black uppercase ${getPredictionStyle(prediction)}`}>{prediction}</span></td>
                      <td className="py-3 text-center text-xs font-black text-white">{confidenceDisplay}</td>
                      <td className="py-3 text-center text-xs font-black text-slate-200">{displayTrust !== undefined && displayTrust !== null ? `${Number(displayTrust).toFixed(1)}%` : '—'}</td>
                      <td className="py-3 text-center"><span className="px-2 py-0.5 rounded border border-white/10 text-[10px] font-black">{displayAction}</span></td>
                      <td className="py-3 pr-4 border-r rounded-r-xl text-center text-[10px] font-black text-slate-300">{displayVerify || '—'}</td>
                    </tr>
                    {isExpanded && (
                      <tr>
                        <td colSpan="10" className="p-4 bg-black/40 border-x border-b border-white/5 rounded-b-2xl">
                          <div className="grid grid-cols-2 sm:grid-cols-4 md:grid-cols-6 gap-2 max-h-[160px] overflow-y-auto custom-scrollbar">
                            {flow.features ? Object.entries(flow.features).map(([k, v]) => (
                              <div key={k} className="p-1.5 rounded bg-black/30 border border-white/5">
                                <div className="text-[7px] text-slate-500 uppercase truncate">{k}</div>
                                <div className="text-[9px] font-mono text-slate-200 truncate">{typeof v === 'number' ? v.toFixed(2) : String(v)}</div>
                              </div>
                            )) : <div className="text-xs text-slate-500">No feature vector available.</div>}
                          </div>
                        </td>
                      </tr>
                    )}
                  </Fragment>
                );
              })}
              {flows.length === 0 && (
                <tr><td colSpan="10" className="py-16 text-center text-xs text-slate-500"><Zap size={20} className="mx-auto mb-2" /> No ML flow predictions received yet.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};

export default memo(FlowForensics);
