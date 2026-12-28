import { useState, useEffect } from 'react';
import { Settings as SettingsIcon, Shield, Plus, Trash2, CheckCircle2, AlertTriangle, RefreshCw, Globe, Cpu } from 'lucide-react';
import { ApiService } from '../services/ApiService';

const Settings = () => {
  const [config, setConfig] = useState({
    anomaly_threshold: 0.75,
    autonomous_blocking: true,
    startup_grace_period: 30,
    monitored_subnets: ["10.10.10.0/24", "10.20.20.0/24"],
    hidden_subnets: ["192.168.0.0/16", "172.16.0.0/12", "169.254.0.0/16"],
    alert_retention_days: 30,
    auto_unblock_minutes: 60,
    model_sensitivity: "medium"
  });
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [toast, setToast] = useState(null);
  const [newMonitored, setNewMonitored] = useState('');
  const [newHidden, setNewHidden] = useState('');

  useEffect(() => {
    fetchConfig();
  }, []);

  async function fetchConfig() {
    setLoading(true);
    try {
      const res = await ApiService.getConfig();
      if (res && res.success && res.config) {
        setConfig(prev => ({
          ...prev,
          ...res.config,
          monitored_subnets: res.config.monitored_subnets || prev.monitored_subnets,
          hidden_subnets: res.config.hidden_subnets || prev.hidden_subnets
        }));
      }
    } catch (err) {
      console.error("Failed to load config:", err);
    } finally {
      setLoading(false);
    }
  };

  const handleSave = async () => {
    setSaving(true);
    setToast(null);
    try {
      const res = await ApiService.updateConfig(config);
      if (res && res.success) {
        setToast({ type: 'success', msg: 'System configuration updated and synced across all engines!' });
      } else {
        setToast({ type: 'error', msg: res?.error || 'Failed to update configuration.' });
      }
    } catch (err) {
      setToast({ type: 'error', msg: err?.message || 'Failed to save configuration.' });
    } finally {
      setSaving(false);
      setTimeout(() => setToast(null), 4000);
    }
  };

  const addMonitoredSubnet = (e) => {
    e?.preventDefault();
    if (!newMonitored.trim()) return;
    const val = newMonitored.trim();
    if (!config.monitored_subnets.includes(val)) {
      setConfig({ ...config, monitored_subnets: [...config.monitored_subnets, val] });
    }
    setNewMonitored('');
  };

  const removeMonitoredSubnet = (subnet) => {
    setConfig({ ...config, monitored_subnets: config.monitored_subnets.filter(s => s !== subnet) });
  };

  const addHiddenSubnet = (e) => {
    e?.preventDefault();
    if (!newHidden.trim()) return;
    const val = newHidden.trim();
    if (!config.hidden_subnets.includes(val)) {
      setConfig({ ...config, hidden_subnets: [...config.hidden_subnets, val] });
    }
    setNewHidden('');
  };

  const removeHiddenSubnet = (subnet) => {
    setConfig({ ...config, hidden_subnets: config.hidden_subnets.filter(s => s !== subnet) });
  };

  if (loading) {
    return (
      <div className="flex flex-col items-center justify-center p-20 opacity-60">
        <RefreshCw size={36} className="animate-spin text-brand mb-4" />
        <span className="text-xs font-bold uppercase tracking-widest text-slate-300">Loading SOC Configuration...</span>
      </div>
    );
  }

  return (
    <div className="max-w-5xl mx-auto space-y-8 animate-in fade-in duration-500 pb-12">
      {/* Title Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-white/10 pb-6">
        <div>
          <div className="flex items-center gap-3 mb-1">
            <div className="p-2.5 rounded-2xl bg-brand/10 border border-brand/20 text-brand">
              <SettingsIcon size={24} />
            </div>
            <h2 className="text-2xl font-black text-white tracking-tight uppercase italic">Engine & SOC Configuration</h2>
          </div>
          <p className="text-xs font-bold text-slate-400 uppercase tracking-wider">
            Manage discovery scopes, ML sensitivity, and automated defense policies
          </p>
        </div>
        <div className="flex items-center gap-3">
          <button
            onClick={fetchConfig}
            title="Reload from Server"
            className="p-3 rounded-2xl bg-white/5 hover:bg-white/10 border border-white/10 text-slate-300 transition-colors"
          >
            <RefreshCw size={18} />
          </button>
          <button
            onClick={handleSave}
            disabled={saving}
            className={`px-6 py-3 rounded-2xl font-black uppercase tracking-wider text-xs flex items-center gap-2 transition-all ${
              saving 
                ? 'bg-slate-700 text-slate-400 cursor-not-allowed' 
                : 'bg-brand text-black shadow-[0_0_25px_rgba(56,189,248,0.4)] hover:scale-105 active:scale-95'
            }`}
          >
            {saving ? <RefreshCw size={16} className="animate-spin" /> : <CheckCircle2 size={16} />}
            {saving ? 'Syncing...' : 'Save & Apply Config'}
          </button>
        </div>
      </div>

      {toast && (
        <div className={`p-4 rounded-2xl border text-xs font-bold uppercase tracking-wide flex items-center gap-3 animate-in fade-in slide-in-from-top-2 ${
          toast.type === 'success' 
            ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400 shadow-[0_0_20px_rgba(16,185,129,0.1)]' 
            : 'bg-rose-500/10 border-rose-500/30 text-rose-400 shadow-[0_0_20px_rgba(244,63,94,0.1)]'
        }`}>
          {toast.type === 'success' ? <CheckCircle2 size={18} /> : <AlertTriangle size={18} />}
          <span>{toast.msg}</span>
        </div>
      )}

      <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
        {/* CARD 1: Network Discovery & Scope (Phase C) */}
        <div className="glass-card p-6 flex flex-col justify-between border border-white/10 relative overflow-hidden group">
          <div>
            <div className="flex items-center gap-3 mb-6 border-b border-white/5 pb-4">
              <Globe size={20} className="text-brand" />
              <div>
                <h3 className="font-black text-sm uppercase tracking-widest text-white">Network Discovery Scope</h3>
                <p className="text-[10px] text-slate-400 font-medium">Configure managed subnets and filter unwanted broadcast noise</p>
              </div>
            </div>

            {/* Monitored Subnets */}
            <div className="mb-6">
              <label className="text-[10px] font-black uppercase tracking-wider text-slate-300 block mb-2">
                Managed SDN Subnets (Active Monitoring)
              </label>
              <div className="flex flex-wrap gap-2 mb-3">
                {config.monitored_subnets.map(subnet => (
                  <span key={subnet} className="px-3 py-1.5 rounded-xl bg-brand/10 border border-brand/30 text-brand text-xs font-mono font-bold flex items-center gap-2 shadow-[0_0_10px_rgba(56,189,248,0.1)]">
                    {subnet}
                    <button onClick={() => removeMonitoredSubnet(subnet)} className="hover:text-white transition-colors">
                      <Trash2 size={12} />
                    </button>
                  </span>
                ))}
              </div>
              <form onSubmit={addMonitoredSubnet} className="flex gap-2">
                <input
                  type="text"
                  placeholder="e.g. 10.10.10.0/24"
                  value={newMonitored}
                  onChange={e => setNewMonitored(e.target.value)}
                  className="flex-grow bg-white/5 border border-white/10 rounded-xl px-3 py-1.5 text-xs text-white placeholder-slate-500 font-mono outline-none focus:border-brand transition-colors"
                />
                <button type="submit" className="px-3 py-1.5 rounded-xl bg-white/10 hover:bg-brand/20 text-slate-300 hover:text-brand transition-all">
                  <Plus size={16} />
                </button>
              </form>
            </div>

            {/* Hidden Subnets */}
            <div>
              <label className="text-[10px] font-black uppercase tracking-wider text-slate-300 block mb-2">
                Hidden / Unmanaged Subnets (Suppressed by Default)
              </label>
              <div className="flex flex-wrap gap-2 mb-3">
                {config.hidden_subnets.map(subnet => (
                  <span key={subnet} className="px-3 py-1.5 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono font-bold flex items-center gap-2">
                    {subnet}
                    <button onClick={() => removeHiddenSubnet(subnet)} className="hover:text-white transition-colors">
                      <Trash2 size={12} />
                    </button>
                  </span>
                ))}
              </div>
              <form onSubmit={addHiddenSubnet} className="flex gap-2">
                <input
                  type="text"
                  placeholder="e.g. 192.168.29.0/24"
                  value={newHidden}
                  onChange={e => setNewHidden(e.target.value)}
                  className="flex-grow bg-white/5 border border-white/10 rounded-xl px-3 py-1.5 text-xs text-white placeholder-slate-500 font-mono outline-none focus:border-rose-400 transition-colors"
                />
                <button type="submit" className="px-3 py-1.5 rounded-xl bg-white/10 hover:bg-rose-500/20 text-slate-300 hover:text-rose-300 transition-all">
                  <Plus size={16} />
                </button>
              </form>
            </div>
          </div>
        </div>

        {/* CARD 2: Zero-Trust Defense & Retention */}
        <div className="glass-card p-6 flex flex-col justify-between border border-white/10 relative overflow-hidden group">
          <div>
            <div className="flex items-center gap-3 mb-6 border-b border-white/5 pb-4">
              <Shield size={20} className="text-emerald-400" />
              <div>
                <h3 className="font-black text-sm uppercase tracking-widest text-white">Zero-Trust Enforcement</h3>
                <p className="text-[10px] text-slate-400 font-medium">Automated containment and forensic retention policies</p>
              </div>
            </div>

            {/* Autonomous Blocking Toggle */}
            <div className="p-4 rounded-2xl bg-white/[0.03] border border-white/5 mb-6 flex items-center justify-between">
              <div>
                <h4 className="text-xs font-bold text-white uppercase tracking-wider">Autonomous Blocking</h4>
                <p className="text-[10px] text-slate-400 mt-0.5">Instantly isolate hosts exceeding anomaly thresholds</p>
              </div>
              <button
                onClick={() => setConfig({ ...config, autonomous_blocking: !config.autonomous_blocking })}
                className={`w-12 h-6 rounded-full p-1 transition-all duration-300 ${config.autonomous_blocking ? 'bg-emerald-500/30 border border-emerald-500' : 'bg-white/10 border border-white/20'}`}
              >
                <div className={`w-4 h-4 rounded-full transition-all duration-300 ${config.autonomous_blocking ? 'bg-emerald-400 ml-auto shadow-[0_0_10px_#10b981]' : 'bg-slate-500 ml-0'}`} />
              </button>
            </div>

            {/* Auto-Unblock Timer */}
            <div className="mb-6">
              <div className="flex justify-between items-center mb-2">
                <label className="text-[10px] font-black uppercase tracking-wider text-slate-300">
                  Auto-Unblock Recovery Timer
                </label>
                <span className="text-xs font-mono font-bold text-emerald-400">{config.auto_unblock_minutes} min</span>
              </div>
              <input
                type="range"
                min="0"
                max="240"
                step="15"
                value={config.auto_unblock_minutes}
                onChange={e => setConfig({ ...config, auto_unblock_minutes: parseInt(e.target.value, 10) })}
                className="w-full accent-emerald-400 bg-slate-800 h-1.5 rounded-full appearance-none cursor-pointer"
              />
              <span className="text-[9px] text-slate-500 uppercase mt-1 block font-bold">0 = Disabled (Manual Unblock Required)</span>
            </div>

            {/* Alert Retention Days */}
            <div>
              <div className="flex justify-between items-center mb-2">
                <label className="text-[10px] font-black uppercase tracking-wider text-slate-300">
                  Forensic Alert Retention Period
                </label>
                <span className="text-xs font-mono font-bold text-cyan-400">{config.alert_retention_days} Days</span>
              </div>
              <input
                type="range"
                min="7"
                max="365"
                step="7"
                value={config.alert_retention_days}
                onChange={e => setConfig({ ...config, alert_retention_days: parseInt(e.target.value, 10) })}
                className="w-full accent-cyan-400 bg-slate-800 h-1.5 rounded-full appearance-none cursor-pointer"
              />
              <span className="text-[9px] text-slate-500 uppercase mt-1 block font-bold">Preserves audit trail before automated purge</span>
            </div>
          </div>
        </div>

        {/* CARD 3: ML Detection Engine & Sensitivity */}
        <div className="glass-card p-6 flex flex-col justify-between border border-white/10 md:col-span-2 relative overflow-hidden group">
          <div>
            <div className="flex items-center gap-3 mb-6 border-b border-white/5 pb-4">
              <Cpu size={20} className="text-amber-400" />
              <div>
                <h3 className="font-black text-sm uppercase tracking-widest text-white">ML Detection Engine Calibration</h3>
                <p className="text-[10px] text-slate-400 font-medium">Fine-tune ensemble sensitivity and anomaly thresholds</p>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
              {/* Sensitivity Selector */}
              <div>
                <label className="text-[10px] font-black uppercase tracking-wider text-slate-300 block mb-3">
                  Model Sensitivity Preset
                </label>
                <div className="grid grid-cols-3 gap-2">
                  {['low', 'medium', 'high'].map(s => (
                    <button
                      key={s}
                      onClick={() => {
                        const thresh = s === 'high' ? 0.65 : (s === 'low' ? 0.85 : 0.75);
                        setConfig({ ...config, model_sensitivity: s, anomaly_threshold: thresh });
                      }}
                      className={`py-2.5 rounded-xl font-black uppercase text-[10px] tracking-wider transition-all border ${
                        config.model_sensitivity === s
                          ? 'bg-amber-500/20 border-amber-500 text-amber-300 shadow-[0_0_15px_rgba(245,158,11,0.2)]'
                          : 'bg-white/5 border-white/10 text-slate-400 hover:bg-white/10 hover:text-white'
                      }`}
                    >
                      {s}
                    </button>
                  ))}
                </div>
                <p className="text-[9px] text-slate-500 uppercase mt-2 font-bold">
                  {config.model_sensitivity === 'high' && 'High Sensitivity: Detects subtle deviations (Threshold: 0.65)'}
                  {config.model_sensitivity === 'medium' && 'Medium Preset: Balanced SOC operation (Threshold: 0.75)'}
                  {config.model_sensitivity === 'low' && 'Low Sensitivity: Minimal false positives (Threshold: 0.85)'}
                </p>
              </div>

              {/* Anomaly Threshold Slider */}
              <div>
                <div className="flex justify-between items-center mb-2">
                  <label className="text-[10px] font-black uppercase tracking-wider text-slate-300">
                    Custom Anomaly Threshold
                  </label>
                  <span className="text-xs font-mono font-bold text-amber-400">{config.anomaly_threshold?.toFixed(2)}</span>
                </div>
                <input
                  type="range"
                  min="0.50"
                  max="0.95"
                  step="0.01"
                  value={config.anomaly_threshold || 0.75}
                  onChange={e => setConfig({ ...config, anomaly_threshold: parseFloat(e.target.value) })}
                  className="w-full accent-amber-400 bg-slate-800 h-1.5 rounded-full appearance-none cursor-pointer mt-2"
                />
                <span className="text-[9px] text-slate-500 uppercase mt-2 block font-bold">Lower threshold = faster detection triggers</span>
              </div>

              {/* Startup Grace Period */}
              <div>
                <div className="flex justify-between items-center mb-2">
                  <label className="text-[10px] font-black uppercase tracking-wider text-slate-300">
                    Startup Grace Period
                  </label>
                  <span className="text-xs font-mono font-bold text-purple-400">{config.startup_grace_period} Sec</span>
                </div>
                <input
                  type="range"
                  min="0"
                  max="300"
                  step="10"
                  value={config.startup_grace_period || 30}
                  onChange={e => setConfig({ ...config, startup_grace_period: parseInt(e.target.value, 10) })}
                  className="w-full accent-purple-400 bg-slate-800 h-1.5 rounded-full appearance-none cursor-pointer mt-2"
                />
                <span className="text-[9px] text-slate-500 uppercase mt-2 block font-bold">Suppresses enforcement during switch warmup</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};

export default Settings;
