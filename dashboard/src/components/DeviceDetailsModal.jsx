import { useState, useEffect, useMemo } from 'react';
import { ShieldAlert, Wifi, X, Edit3, Save, RotateCcw, Star, Pin, Tag, User, Activity } from 'lucide-react';
import { ApiService } from '../services/ApiService';
import { getTagStyle, getDeviceDisplayName, getDeviceIcon, getDeviceOnlineStatus } from '../utils/deviceUtils';

const DeviceDetailsModal = ({ deviceId, host, onClose }) => {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [editing, setEditing] = useState(false);
  const [metaForm, setMetaForm] = useState({
    alias: '', owner: '', tag: '', notes: '', favorite: false, pinned: false,
    department: '', location: '', purpose: '', serial_number: '', asset_id: '', manual_icon: ''
  });
  const [saveLoading, setSaveLoading] = useState(false);

  useEffect(() => {
    let isMounted = true;
    const fetchDetails = async () => {
      if (!deviceId) return;
      setLoading(true);
      setError('');
      try {
        console.log("🔍 [MODAL] Fetching details for:", deviceId);
        const res = await ApiService.getDeviceDetails(deviceId);
        
        if (res && res.success && isMounted) {
          setData(res);
        } else if (isMounted) {
          setError(res?.error || 'Failed to fetch details');
          setData({
              alerts: [],
              neighbors: [],
              enforcement_state: {}
          });
        }
      } catch (err) {
        console.error("❌ [MODAL] Fetch failed:", err);
        if (isMounted) {
            setError('Network error: Unable to connect to security API');
            setData({
                alerts: [],
                neighbors: [],
                enforcement_state: {}
            });
        }
      } finally {
        if (isMounted) setLoading(false);
      }
    };
    fetchDetails();
    return () => { isMounted = false; };
  }, [deviceId]);

  const dev = useMemo(
    () => host || data?.device || { device_id: deviceId, status: 'Unknown' },
    [host, data?.device, deviceId]
  );
  const onlineStatus = getDeviceOnlineStatus(dev);
  const alerts = Array.isArray(data?.alerts) ? data.alerts : [];
  const neighbors = Array.isArray(data?.neighbors) ? data.neighbors : [];

  useEffect(() => {
    if (dev) {
      // eslint-disable-next-line react-hooks/set-state-in-effect
      setMetaForm({
        alias: dev.alias || '',
        owner: dev.owner || '',
        tag: dev.tag || '',
        notes: dev.notes || '',
        favorite: Boolean(dev.favorite),
        pinned: Boolean(dev.pinned),
        department: dev.department || '',
        location: dev.location || '',
        purpose: dev.purpose || '',
        serial_number: dev.serial_number || '',
        asset_id: dev.asset_id || '',
        manual_icon: dev.manual_icon || ''
      });
    }
  }, [dev]);

  const handleSaveMetadata = async () => {
    setSaveLoading(true);
    setError('');
    try {
      const res = await ApiService.updateDeviceMetadata(deviceId, metaForm);
      if (res.success) {
        setEditing(false);
        if (data && data.device) {
          Object.assign(data.device, res.device);
        }
        if (host) {
          Object.assign(host, res.device);
        }
      } else {
        setError(res.error || 'Failed to save metadata');
      }
    } catch (err) {
      console.error("Save failed:", err);
      setError(err?.message || 'Failed to save metadata');
    } finally {
      setSaveLoading(false);
    }
  };

  const handleResetMetadata = async () => {
    setSaveLoading(true);
    try {
      const res = await ApiService.updateDeviceMetadata(deviceId, { reset: true });
      if (res.success) {
        setEditing(false);
        setMetaForm({ alias: '', owner: '', tag: '', notes: '', favorite: false, pinned: false });
        if (data && data.device) {
          Object.assign(data.device, res.device);
        }
        if (host) {
          Object.assign(host, res.device);
        }
      }
    } catch (err) {
      console.error("Reset failed:", err);
    } finally {
      setSaveLoading(false);
    }
  };

  const handleToggleIcon = async (field) => {
    const newVal = !metaForm[field];
    setMetaForm(prev => ({ ...prev, [field]: newVal }));
    try {
      const res = await ApiService.updateDeviceMetadata(deviceId, { [field]: newVal });
      if (res.success) {
        // State update relies on parent fetching new data or WebSocket
      }
    } catch (err) {
      console.error("Toggle failed:", err);
    }
  };

  if (loading) return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/80 backdrop-blur-sm p-4">
      <div className="w-8 h-8 rounded-full border-2 border-brand border-t-transparent animate-spin" />
    </div>
  );

  if (error && !data?.device?.device_id) return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/80 backdrop-blur-sm p-4" onClick={onClose}>
      <div className="bg-slate-900 border border-red-500/20 p-8 rounded-3xl max-w-sm w-full text-center shadow-2xl" onClick={e=>e.stopPropagation()}>
        <div className="w-16 h-16 bg-red-500/10 rounded-full flex items-center justify-center mx-auto mb-6 text-red-500">
            <ShieldAlert size={32} />
        </div>
        <h3 className="text-xl font-black text-white uppercase tracking-tight mb-2 italic">Unable to load device details</h3>
        <div className="text-red-400 font-bold mb-8 text-xs uppercase tracking-widest">{error}</div>
        <button onClick={onClose} className="w-full px-4 py-4 bg-white/5 border border-white/10 hover:bg-white/10 rounded-2xl text-xs font-black uppercase tracking-widest transition-all">Close Modal</button>
      </div>
    </div>
  );

  const displayName = getDeviceDisplayName(dev);
  const icon = getDeviceIcon(dev);

  return (
    <div className="fixed inset-0 z-[100] flex items-center justify-center bg-black/80 backdrop-blur-sm p-4" onClick={onClose}>
      <div className="bg-[#0f172a] border border-white/10 p-8 rounded-3xl w-full max-w-3xl shadow-2xl relative max-h-[90vh] overflow-y-auto custom-scrollbar" onClick={e => e.stopPropagation()}>
        <button onClick={onClose} className="absolute top-6 right-6 text-slate-500 hover:text-white"><X size={20} /></button>
        
        <div className="flex items-center gap-4 mb-6">
            <div className={`w-14 h-14 rounded-2xl flex items-center justify-center border text-2xl ${dev.status === 'BLOCK' ? 'bg-red-500/10 border-red-500/20 text-red-500' : 'bg-brand/10 border-brand/20 text-brand'}`}>
                {icon}
            </div>
            <div>
                <div className="flex items-center gap-2">
                  <h2 className="text-2xl font-black text-white uppercase italic tracking-tighter">{displayName}</h2>
                  <button onClick={() => handleToggleIcon('pinned')} title="Pin Device" className={`transition-all ${metaForm.pinned ? 'text-amber-400 scale-110' : 'text-slate-600 hover:text-slate-400'}`}>
                    <Pin size={16} className={metaForm.pinned ? 'fill-amber-400' : ''} />
                  </button>
                  <button onClick={() => handleToggleIcon('favorite')} title="Favorite Device" className={`transition-all ${metaForm.favorite ? 'text-yellow-400 scale-110' : 'text-slate-600 hover:text-slate-400'}`}>
                    <Star size={16} className={metaForm.favorite ? 'fill-yellow-400' : ''} />
                  </button>
                </div>
                <div className="text-xs text-slate-400 font-bold uppercase tracking-widest mt-0.5">{dev.mac || dev.device_id} • {dev.vendor || 'Unknown'} • {dev.os || 'Unknown OS'}</div>
            </div>
            <div className="ml-auto flex items-center gap-2">
                <span className={`px-3 py-1 rounded-full border text-[10px] font-black uppercase tracking-widest ${dev.status === 'BLOCK' ? 'bg-red-500/10 text-red-500 border-red-500/20' : 'bg-emerald-500/10 text-emerald-500 border-emerald-500/20'}`}>
                    {dev.status}
                </span>
                {dev.trustScore !== undefined ? (
                  <span className="text-2xl font-black text-white">{Math.round(dev.trustScore)}%</span>
                ) : (
                  <span className="text-2xl font-black text-slate-400">Wait</span>
                )}
            </div>
        </div>

        {/* Phase A: Asset Management Panel / Compact Inline Editor */}
        <div className="bg-slate-900/80 border border-white/10 rounded-2xl p-5 mb-8">
          <div className="flex justify-between items-center mb-4">
            <div className="text-xs font-black text-white uppercase tracking-widest flex items-center gap-2">
              <Tag size={14} className="text-brand" /> SOC Asset Management Intelligence
            </div>
            {!editing && (
              <button onClick={() => setEditing(true)} className="flex items-center gap-1.5 px-3 py-1 bg-white/5 border border-white/10 hover:bg-white/10 rounded-xl text-[10px] font-black uppercase text-slate-300 transition-all">
                <Edit3 size={12} /> Edit Asset Info
              </button>
            )}
          </div>

          {!editing ? (
            <div className="space-y-3">
              <div className="grid grid-cols-4 gap-4 text-xs">
                <div>
                  <div className="text-[9px] font-bold text-slate-500 uppercase tracking-widest mb-1">Custom Alias</div>
                  <div className="font-bold text-white">{dev.alias || <span className="text-slate-600 italic">No alias set</span>}</div>
                </div>
                <div>
                  <div className="text-[9px] font-bold text-slate-500 uppercase tracking-widest mb-1">Asset Owner</div>
                  <div className="font-bold text-white flex items-center gap-1">{dev.owner ? <><User size={12} className="text-brand" /> {dev.owner}</> : <span className="text-slate-600 italic">Unassigned</span>}</div>
                </div>
                <div>
                  <div className="text-[9px] font-bold text-slate-500 uppercase tracking-widest mb-1">Security Tag</div>
                  <div>{dev.tag ? <span className={`text-[10px] px-2 py-0.5 rounded border font-black uppercase inline-block ${getTagStyle(dev.tag)}`}>{dev.tag}</span> : <span className="text-slate-600 italic">Untagged</span>}</div>
                </div>
                <div>
                  <div className="text-[9px] font-bold text-slate-500 uppercase tracking-widest mb-1">Online Status</div>
                  <div><span className={`text-[10px] px-2 py-0.5 rounded border font-black uppercase inline-block ${onlineStatus.color}`}>{onlineStatus.label}</span></div>
                </div>
              </div>
              <div className="grid grid-cols-4 gap-4 text-xs pt-2 border-t border-white/5">
                <div>
                  <div className="text-[9px] font-bold text-slate-500 uppercase tracking-widest mb-1">Department</div>
                  <div className="font-bold text-slate-300">{dev.department || <span className="text-slate-600 italic">None</span>}</div>
                </div>
                <div>
                  <div className="text-[9px] font-bold text-slate-500 uppercase tracking-widest mb-1">Location</div>
                  <div className="font-bold text-slate-300">{dev.location || <span className="text-slate-600 italic">None</span>}</div>
                </div>
                <div>
                  <div className="text-[9px] font-bold text-slate-500 uppercase tracking-widest mb-1">Purpose</div>
                  <div className="font-bold text-slate-300">{dev.purpose || <span className="text-slate-600 italic">None</span>}</div>
                </div>
                <div>
                  <div className="text-[9px] font-bold text-slate-500 uppercase tracking-widest mb-1">Asset ID / Serial</div>
                  <div className="font-bold text-slate-300">{dev.asset_id || dev.serial_number || <span className="text-slate-600 italic">None</span>}</div>
                </div>
              </div>
              <div className="pt-2 border-t border-white/5">
                <div className="text-[9px] font-bold text-slate-500 uppercase tracking-widest mb-1">SOC Notes</div>
                <div className="font-bold text-slate-300 text-xs" title={dev.notes || ''}>{dev.notes || <span className="text-slate-600 italic">No notes</span>}</div>
              </div>
            </div>
          ) : (
            <div className="space-y-4 animate-in fade-in duration-150">
              <div className="grid grid-cols-4 gap-3">
                <div>
                  <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Custom Alias</label>
                  <input
                    type="text"
                    placeholder="e.g. Student Laptop..."
                    value={metaForm.alias}
                    onChange={e => setMetaForm({...metaForm, alias: e.target.value})}
                    className="w-full bg-black/50 border border-white/10 rounded-xl px-3 py-1.5 text-xs text-white outline-none focus:border-brand"
                  />
                </div>
                <div>
                  <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Asset Owner</label>
                  <input
                    type="text"
                    placeholder="e.g. Mahanth..."
                    value={metaForm.owner}
                    onChange={e => setMetaForm({...metaForm, owner: e.target.value})}
                    className="w-full bg-black/50 border border-white/10 rounded-xl px-3 py-1.5 text-xs text-white outline-none focus:border-brand"
                  />
                </div>
                <div>
                  <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Security Tag</label>
                  <select
                    value={metaForm.tag}
                    onChange={e => setMetaForm({...metaForm, tag: e.target.value})}
                    className="w-full bg-black/50 border border-white/10 rounded-xl px-3 py-1.5 text-xs text-white outline-none focus:border-brand pr-6"
                  >
                    <option value="">-- No Tag --</option>
                    <option value="Critical">Critical</option>
                    <option value="Server">Server</option>
                    <option value="Camera">Camera</option>
                    <option value="Printer">Printer</option>
                    <option value="Mobile">Mobile</option>
                    <option value="Student">Student</option>
                    <option value="Faculty">Faculty</option>
                    <option value="Guest">Guest</option>
                    <option value="Lab PC">Lab PC</option>
                    <option value="IoT">IoT</option>
                  </select>
                </div>
                <div>
                  <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Manual Icon</label>
                  <input
                    type="text"
                    placeholder="e.g. 📷, 🖥, 📱..."
                    value={metaForm.manual_icon}
                    onChange={e => setMetaForm({...metaForm, manual_icon: e.target.value})}
                    className="w-full bg-black/50 border border-white/10 rounded-xl px-3 py-1.5 text-xs text-white outline-none focus:border-brand"
                  />
                </div>
              </div>
              <div className="grid grid-cols-4 gap-3">
                <div>
                  <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Department</label>
                  <input
                    type="text"
                    placeholder="e.g. Cyber Security..."
                    value={metaForm.department}
                    onChange={e => setMetaForm({...metaForm, department: e.target.value})}
                    className="w-full bg-black/50 border border-white/10 rounded-xl px-3 py-1.5 text-xs text-white outline-none focus:border-brand"
                  />
                </div>
                <div>
                  <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Location</label>
                  <input
                    type="text"
                    placeholder="e.g. Lab A-204..."
                    value={metaForm.location}
                    onChange={e => setMetaForm({...metaForm, location: e.target.value})}
                    className="w-full bg-black/50 border border-white/10 rounded-xl px-3 py-1.5 text-xs text-white outline-none focus:border-brand"
                  />
                </div>
                <div>
                  <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Purpose</label>
                  <input
                    type="text"
                    placeholder="e.g. Development..."
                    value={metaForm.purpose}
                    onChange={e => setMetaForm({...metaForm, purpose: e.target.value})}
                    className="w-full bg-black/50 border border-white/10 rounded-xl px-3 py-1.5 text-xs text-white outline-none focus:border-brand"
                  />
                </div>
                <div>
                  <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Asset ID / Serial</label>
                  <input
                    type="text"
                    placeholder="e.g. LAB-PC-001..."
                    value={metaForm.asset_id}
                    onChange={e => setMetaForm({...metaForm, asset_id: e.target.value})}
                    className="w-full bg-black/50 border border-white/10 rounded-xl px-3 py-1.5 text-xs text-white outline-none focus:border-brand"
                  />
                </div>
              </div>
              <div>
                <label className="block text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">SOC Operational Notes</label>
                <textarea
                  rows="2"
                  placeholder="Add operational context, location, hardware serial, or investigation notes..."
                  value={metaForm.notes}
                  onChange={e => setMetaForm({...metaForm, notes: e.target.value})}
                  className="w-full bg-black/50 border border-white/10 rounded-xl px-3 py-1.5 text-xs text-white outline-none focus:border-brand resize-none"
                />
              </div>
              <div className="flex justify-end gap-2 pt-2 border-t border-white/5">
                <button
                  onClick={handleResetMetadata}
                  disabled={saveLoading}
                  className="px-3 py-1.5 bg-red-500/10 border border-red-500/20 hover:bg-red-500 hover:text-white text-red-400 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all flex items-center gap-1 mr-auto"
                >
                  <RotateCcw size={12} /> Reset Alias
                </button>
                <button
                  onClick={() => setEditing(false)}
                  disabled={saveLoading}
                  className="px-4 py-1.5 bg-white/5 border border-white/10 hover:bg-white/10 text-slate-300 rounded-xl text-[10px] font-black uppercase tracking-widest transition-all"
                >
                  Cancel
                </button>
                <button
                  onClick={handleSaveMetadata}
                  disabled={saveLoading}
                  className="px-4 py-1.5 bg-brand hover:bg-brand/80 text-white rounded-xl text-[10px] font-black uppercase tracking-widest transition-all flex items-center gap-1.5"
                >
                  <Save size={12} /> {saveLoading ? 'Saving...' : 'Save Changes'}
                </button>
              </div>
            </div>
          )}
        </div>

        <div className="grid grid-cols-3 gap-4 mb-8">
            {deviceId.startsWith('of:') && (
                <div className="col-span-3 bg-brand/5 border border-brand/20 rounded-2xl p-6 mb-4">
                    <div className="text-[10px] text-brand font-black uppercase tracking-[0.2em] mb-4">ONOS SDN Controller Intelligence</div>
                    <div className="grid grid-cols-3 gap-6">
                        <div>
                            <div className="text-[8px] text-slate-500 uppercase font-black mb-1">Controller Protocol</div>
                            <div className="text-xs text-white font-bold">OpenFlow 1.3 (Secure)</div>
                        </div>
                        <div>
                            <div className="text-[8px] text-slate-500 uppercase font-black mb-1">MFR / HW</div>
                            <div className="text-xs text-white font-bold">{dev.mfr || 'Nicira, Inc.'} / {dev.hw || 'OVS'}</div>
                        </div>
                        <div>
                            <div className="text-[8px] text-slate-500 uppercase font-black mb-1">DP Description</div>
                            <div className="text-xs text-white font-bold">SDN Core Switch (of:{dev.chassisId || '1'})</div>
                        </div>
                    </div>
                </div>
            )}
            
            <div className="bg-white/5 border border-white/5 rounded-2xl p-4">
                <div className="text-[10px] text-slate-500 font-bold uppercase tracking-widest mb-1">IP Addresses</div>
                <div className="text-sm font-bold text-white">{dev.ips?.join(', ') || 'None'}</div>
            </div>
            <div className="bg-white/5 border border-white/5 rounded-2xl p-4">
                <div className="text-[10px] text-slate-500 font-bold uppercase tracking-widest mb-1">Identity Type</div>
                <div className="text-sm font-bold text-white uppercase">{dev.identity_type || 'Unknown'}</div>
            </div>
            <div className="bg-white/5 border border-white/5 rounded-2xl p-4">
                <div className="text-[10px] text-slate-500 font-bold uppercase tracking-widest mb-1">Network Port</div>
                <div className="text-sm font-bold text-brand uppercase">{dev.switch_port || 'Local'}</div>
            </div>

            {(() => {
                 const rawConf = dev.telemetry_confidence !== undefined ? Number(dev.telemetry_confidence) : 85;
                 const confPct = (rawConf <= 1.5 && rawConf > 0) ? rawConf * 100 : rawConf;
                 return (
                 <div className="col-span-3 bg-white/5 border border-white/5 rounded-2xl p-6 mt-2">
                      <div className="flex justify-between items-center mb-4">
                         <div className="text-[10px] text-slate-500 font-bold uppercase tracking-widest">Telemetry Confidence</div>
                         <div className="text-xs font-black text-brand">{confPct.toFixed(1)}%</div>
                      </div>
                      <div className="w-full h-2 bg-white/5 rounded-full overflow-hidden">
                         <div className="h-full bg-brand shadow-[0_0_10px_#38bdf8]" style={{ width: `${Math.min(100, confPct)}%` }} />
                      </div>
                 </div>
                 );
            })()}
            {dev.status === 'initializing' && (
                <div className="mt-4 flex items-center gap-2 text-brand">
                   <Activity size={12} className="animate-pulse" />
                   <span className="text-[10px] font-bold uppercase tracking-widest">{dev.initializing_reason || 'Learning behavioral profile...'}</span>
                </div>
            )}
        </div>

        {alerts.length > 0 && (
            <div className="mb-8">
                <h3 className="text-sm font-black text-slate-300 uppercase tracking-widest mb-3 flex items-center gap-2"><ShieldAlert size={14} className="text-orange-500" /> Recent Alerts</h3>
                <div className="space-y-2">
                    {alerts.slice(0, 3).map((a, i) => (
                        <div key={i} className="flex justify-between p-3 bg-red-500/5 border border-red-500/10 rounded-xl">
                            <span className="text-xs font-bold text-red-400">{a.attack_type || 'Unknown Alert'}</span>
                            <span className="text-[10px] text-slate-500 font-mono">{a.timestamp ? new Date(a.timestamp).toLocaleTimeString() : 'Unknown Time'}</span>
                        </div>
                    ))}
                </div>
            </div>
        )}

        <div>
            <h3 className="text-sm font-black text-slate-300 uppercase tracking-widest mb-3 flex items-center gap-2"><Wifi size={14} className="text-brand" /> Topology Neighbors</h3>
            <div className="flex flex-wrap gap-2">
                {neighbors.length > 0 ? neighbors.map((n, i) => (
                    <span key={i} className="px-3 py-1.5 bg-white/5 border border-white/10 rounded-lg text-xs font-mono text-slate-300">{n}</span>
                )) : <span className="text-xs text-slate-500">No active links detected</span>}
            </div>
        </div>

      </div>
    </div>
  );
};

export default DeviceDetailsModal;

