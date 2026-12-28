import { useState, useEffect } from 'react';
import { Clock, Activity, Cpu, ShieldCheck, Brain, KeyRound, LogOut, Ticket } from 'lucide-react';
import { ApiService } from '../services/ApiService';
import { formatMetric } from '../utils/truthfulness';

const Header = ({ stats, healthTruth, demoMode, setDemoMode, operatorSession, setOperatorSession, operatorTicket, setOperatorTicket }) => {
  const [time, setTime] = useState(new Date());
  const [showLogin, setShowLogin] = useState(false);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [authError, setAuthError] = useState('');
  const [authBusy, setAuthBusy] = useState(false);

  useEffect(() => {
    const timer = setInterval(() => setTime(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);

  const handleLoginSubmit = async (e) => {
    e.preventDefault();
    setAuthError('');
    setAuthBusy(true);
    try {
      const res = await ApiService.login(username.trim(), password);
      if (res?.authenticated) {
        setOperatorSession?.({ authenticated: true, operator: res.operator, role: res.role });
        setUsername('');
        setPassword('');
        setShowLogin(false);
      } else {
        setAuthError(res?.error || 'Login failed');
      }
    } finally {
      setAuthBusy(false);
    }
  };

  const handleLogout = async () => {
    await ApiService.logout();
    setOperatorSession?.({ authenticated: false, operator: null, role: null });
  };

  const isOnline = stats?.connectionStatus === 'online';
  const overallLabel = healthTruth?.overallLabel || (isOnline ? 'UNKNOWN' : 'OFFLINE');
  const overallTone = healthTruth?.overallTone || (isOnline ? 'unknown' : 'error');
  const cpLabel = healthTruth?.controlPlaneLabel || (isOnline ? 'UNKNOWN' : 'OFFLINE');
  const cpTone = healthTruth?.controlPlaneTone || (isOnline ? 'unknown' : 'error');
  const dpLabel = healthTruth?.dataPlaneLabel || (isOnline ? 'UNKNOWN' : 'OFFLINE');
  const dpTone = healthTruth?.dataPlaneTone || (isOnline ? 'unknown' : 'error');
  const dpiLabel = healthTruth?.dpiLabel || (isOnline ? 'UNKNOWN' : 'OFFLINE');
  const dpiTone = healthTruth?.dpiTone || (isOnline ? 'unknown' : 'error');
  const meterMetrics = healthTruth?.meters || stats?.meterMetrics || {};
  const toneDotClass =
    overallTone === 'ok'
      ? 'bg-emerald-500 animate-pulse shadow-[0_0_10px_#10b981]'
      : overallTone === 'error'
      ? 'bg-red-500 animate-pulse shadow-[0_0_10px_#ef4444]'
      : overallTone === 'unknown'
      ? 'bg-slate-400'
      : 'bg-amber-500 animate-pulse shadow-[0_0_10px_#f59e0b]';
  const toneBadgeClass = (tone) =>
    tone === 'ok'
      ? 'bg-emerald-500/20 text-emerald-400'
      : tone === 'error'
      ? 'bg-red-500/20 text-red-400'
      : tone === 'unknown'
      ? 'bg-slate-500/20 text-slate-300'
      : 'bg-amber-500/20 text-amber-400';
  const toneTextClass = (tone) =>
    tone === 'ok'
      ? 'text-emerald-400 font-bold'
      : tone === 'error'
      ? 'text-red-400 font-bold'
      : tone === 'unknown'
      ? 'text-slate-300 font-bold'
      : 'text-amber-400 font-bold';

  return (
    <header className="flex justify-between items-center mb-8 bg-slate-950/40 p-6 rounded-3xl border border-white/5 backdrop-blur-md">
      <div>
        <h2 className="text-2xl font-black text-white tracking-tighter uppercase italic">Threat Intelligence Dashboard</h2>
        <div className="flex items-center gap-2 relative group cursor-help">
          <div className={`w-2 h-2 rounded-full ${toneDotClass}`} />
          <span className="text-[10px] font-bold text-slate-400 uppercase tracking-[0.3em]">
            {isOnline ? `Operational Readiness: ${overallLabel}` : 'BACKEND OFFLINE'}
          </span>
          <div className="absolute left-0 top-full mt-2 w-80 p-4 bg-slate-900/95 border border-white/10 rounded-2xl shadow-2xl backdrop-blur-xl hidden group-hover:block z-50 text-xs">
            <div className="font-black text-white uppercase tracking-wider mb-2 pb-2 border-b border-white/10 flex justify-between items-center">
              <span>Security Controller Status</span>
              <span className={`px-1.5 py-0.5 rounded text-[9px] ${toneBadgeClass(overallTone)}`}>
                {overallLabel}
              </span>
            </div>
            <div className="space-y-1.5 font-mono text-[11px]">
              <div className="flex justify-between text-slate-300">
                <span>ONOS Control Plane:</span>
                <span className={toneTextClass(cpTone)}>{cpLabel}</span>
              </div>
              <div className="flex justify-between text-slate-300">
                <span>OVS Data Plane:</span>
                <span className={toneTextClass(dpTone)}>{dpLabel}</span>
              </div>
              <div className="flex justify-between text-slate-300">
                <span>DPI Forensics:</span>
                <span className={toneTextClass(dpiTone)}>{dpiLabel}</span>
              </div>
              <div className="flex justify-between text-slate-300">
                <span>Meter Obj / Meter Flows:</span>
                <span className="text-cyan-400 font-bold">
                  {formatMetric(meterMetrics.meterObjectsTotal)} obj / {formatMetric(meterMetrics.flowsWithMeters)} flows
                </span>
              </div>
              <div className="flex justify-between text-slate-300">
                <span>Pending / Orphan Meters:</span>
                <span className={(meterMetrics.pendingMeterOps > 0 || meterMetrics.unreferencedMeters > 0) ? 'text-amber-400 font-bold' : 'text-slate-300 font-bold'}>
                  {formatMetric(meterMetrics.pendingMeterOps)} pending / {formatMetric(meterMetrics.unreferencedMeters)} orphan
                </span>
              </div>
              <div className="flex justify-between text-slate-300">
                <span>Mirror Rules (OVS):</span>
                <span className="text-slate-300 font-bold">{formatMetric(stats?.mirrorRules)}</span>
              </div>
              {healthTruth?.onosDetails?.serializer && (() => {
                const ser = String(healthTruth.onosDetails.serializer).toUpperCase();
                const serOk = ser === 'UP' || ser === 'OK' || ser === 'READY' || ser === 'HEALTHY';
                const serUnknown = ser === 'UNKNOWN';
                return (
                  <div className="flex justify-between text-slate-300">
                    <span>ONOS Serializer:</span>
                    <span className={serOk ? 'text-emerald-400 font-bold' : serUnknown ? 'text-slate-300 font-bold' : 'text-rose-400 font-bold'}>
                      {ser}
                    </span>
                  </div>
                );
              })()}
              {Array.isArray(healthTruth?.issues) && healthTruth.issues.length > 0 && (
                <div className="pt-2 mt-2 border-t border-white/10 text-[10px] text-amber-300 space-y-0.5">
                  {healthTruth.issues.slice(0, 4).map((issue, idx) => (
                    <div key={idx}>• {issue}</div>
                  ))}
                </div>
              )}
            </div>
          </div>
        </div>
      </div>

      <div className="flex items-center gap-8">
        {/* Performance Metrics — Live */}
        <div className="hidden xl:flex items-center gap-6 px-6 py-2 bg-black/20 rounded-2xl border border-white/5">
            <div className="flex flex-col">
                <div className="flex items-center gap-1.5 text-[10px] font-bold text-slate-500 uppercase tracking-widest">
                    <Activity size={12} className="text-brand" />
                    ONOS Flows
                </div>
                <div className="text-sm font-mono font-bold text-white">{isOnline ? formatMetric(stats?.sdnFlows ?? stats?.flowCount) : '—'}</div>
            </div>
            <div className="w-px h-6 bg-white/10" />
            <div className="flex flex-col">
                <div className="flex items-center gap-1.5 text-[10px] font-bold text-slate-500 uppercase tracking-widest">
                    <ShieldCheck size={12} className="text-emerald-500" />
                    Devices
                </div>
                <div className="text-sm font-mono font-bold text-white">{isOnline ? formatMetric(stats?.hostCount) : '—'}</div>
            </div>
            <div className="w-px h-6 bg-white/10" />
            <div className="flex flex-col">
                <div className="flex items-center gap-1.5 text-[10px] font-bold text-slate-500 uppercase tracking-widest">
                    <Cpu size={12} className="text-amber-500" />
                    Alerts
                </div>
                <div className="text-sm font-mono font-bold text-white">{isOnline ? formatMetric(stats?.alertCount) : '—'}</div>
            </div>
            <div className="w-px h-6 bg-white/10" />
            <div className="flex flex-col">
                <div className="flex items-center gap-1.5 text-[10px] font-bold text-slate-500 uppercase tracking-widest">
                    <Brain size={12} className="text-violet-500" />
                    AI Predictions
                </div>
                <div className="text-sm font-mono font-bold text-white">{isOnline ? (stats?.predictionCount ?? 0) : 0}</div>
            </div>
        </div>

        {/* Section 7: Operator Auth & Explicit Ticket Control */}
        <div className="flex items-center gap-2 px-3 py-1.5 bg-black/25 rounded-2xl border border-white/10 relative">
          <div className="flex items-center gap-1.5 bg-black/40 border border-white/10 rounded-xl px-2 py-1">
            <Ticket size={12} className="text-brand shrink-0" />
            <input
              type="text"
              placeholder="Ticket (e.g. INC-101)"
              value={operatorTicket || ''}
              onChange={(e) => setOperatorTicket?.(e.target.value)}
              className="w-28 bg-transparent text-[10px] font-mono text-white placeholder-slate-500 outline-none"
            />
          </div>
          {operatorSession?.authenticated ? (
            <div className="flex items-center gap-2">
              <span className="px-2 py-0.5 rounded-lg bg-emerald-500/15 border border-emerald-500/30 text-emerald-400 text-[9px] font-black uppercase tracking-wider">
                {operatorSession.operator} ({operatorSession.role})
              </span>
              <button
                onClick={handleLogout}
                title="Sign out operator"
                className="p-1.5 rounded-lg bg-white/5 hover:bg-rose-500/20 text-slate-300 hover:text-rose-400 transition-colors"
              >
                <LogOut size={13} />
              </button>
            </div>
          ) : (
            <button
              onClick={() => setShowLogin((v) => !v)}
              className="px-2.5 py-1 rounded-xl bg-brand/15 border border-brand/30 text-brand hover:bg-brand hover:text-white text-[10px] font-black uppercase tracking-wider flex items-center gap-1.5 transition-colors"
            >
              <KeyRound size={12} />
              Sign In
            </button>
          )}
          {showLogin && !operatorSession?.authenticated && (
            <form
              onSubmit={handleLoginSubmit}
              className="absolute right-0 top-full mt-2 w-64 p-3.5 bg-slate-900/95 border border-brand/30 rounded-2xl shadow-2xl z-50 space-y-2"
            >
              <div className="text-[10px] font-black text-white uppercase tracking-wider">Operator Authentication</div>
              <input
                type="text"
                placeholder="Username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                required
                className="w-full px-2.5 py-1.5 rounded-lg bg-black/40 border border-white/10 text-xs text-white outline-none"
              />
              <input
                type="password"
                placeholder="Password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
                className="w-full px-2.5 py-1.5 rounded-lg bg-black/40 border border-white/10 text-xs text-white outline-none"
              />
              {authError && <div className="text-[10px] text-rose-400 font-bold">{authError}</div>}
              <div className="flex justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setShowLogin(false)}
                  className="px-2.5 py-1 rounded-lg bg-white/5 text-[10px] text-slate-300"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={authBusy}
                  className="px-3 py-1 rounded-lg bg-brand text-white text-[10px] font-black uppercase"
                >
                  {authBusy ? '...' : 'Login'}
                </button>
              </div>
            </form>
          )}
        </div>

        {/* Phase 4.5.1: Production/Demo Mode Toggle */}
        <div className="flex items-center gap-3 px-4 py-2 bg-black/20 rounded-2xl border border-white/5">
          <span className={`text-[9px] font-black uppercase tracking-wider ${!demoMode ? 'text-brand' : 'text-slate-500'}`}>Production</span>
          <button 
            onClick={() => setDemoMode(!demoMode)}
            className={`w-10 h-5 rounded-full p-0.5 transition-colors duration-300 relative ${demoMode ? 'bg-amber-500/20 border border-amber-500/50' : 'bg-brand/20 border border-brand/50'}`}
          >
            <div className={`w-3.5 h-3.5 rounded-full shadow-md transition-transform duration-300 absolute top-0.5 ${demoMode ? 'bg-amber-500 translate-x-5' : 'bg-brand translate-x-0.5'}`} />
          </button>
          <span className={`text-[9px] font-black uppercase tracking-wider ${demoMode ? 'text-amber-500' : 'text-slate-500'}`}>Demo</span>
        </div>

        {/* Digital Clock */}
        <div className="flex items-center gap-3 px-6 py-2 bg-brand/10 rounded-2xl border border-brand/20 neon-border-blue shrink-0">
          <Clock size={18} className="text-brand shrink-0" />
          <span className="font-mono text-lg font-black text-white tracking-wider whitespace-nowrap">
            {time.toLocaleTimeString([], { hour12: false })}
          </span>
        </div>
      </div>
    </header>
  );
};

export default Header;
