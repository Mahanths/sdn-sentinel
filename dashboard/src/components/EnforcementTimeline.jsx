import { useState, useMemo } from 'react';
import { X, Clock, Server } from 'lucide-react';
import { getDeviceDisplayName } from '../utils/deviceUtils';
import { getHostVerificationMeta } from '../utils/truthfulness';

const formatTime = (ts) => {
    if (!ts) return 'Just Now';
    let d = new Date(ts);
    if (isNaN(d.getTime())) d = new Date(Number(ts));
    if (isNaN(d.getTime())) return 'Just Now';
    return d.toLocaleTimeString([], { hour12: false });
};

const EnforcementTimeline = ({ events: rawEvents = [], hosts = [], selectedDeviceId, hoveredDeviceId, onDeviceSelect, onDeviceHover }) => {
    const [selectedActionId, setSelectedActionId] = useState(null);

    const events = useMemo(() => {
        const seenCounts = new Map();
        return rawEvents.map((rawEv, i) => {
            const rawSt = String(rawEv.status || '').toUpperCase();
            const evtType = String(rawEv.event_type || '').toUpperCase();
            let resolvedStatus = rawSt;
            if (!resolvedStatus) {
                if (evtType === 'CLEANUP_PENDING') resolvedStatus = 'CLEANUP_PENDING';
                else if (evtType === 'OUTCOME_INDETERMINATE') resolvedStatus = 'OUTCOME_INDETERMINATE';
                else if (evtType === 'ROLLBACK' || evtType === 'FLOW VERIFY FAILED') resolvedStatus = 'ROLLED_BACK';
                else if (evtType === 'ACTION INSTALLED' || evtType === 'FLOW VERIFIED') resolvedStatus = 'SUCCESS';
                else if (evtType === 'ACTION FAILED') resolvedStatus = 'FAILED';
                else if (evtType === 'OBSERVATION_ONLY') resolvedStatus = 'OBSERVATION_ONLY';
                else resolvedStatus = 'PENDING';
            } else if (resolvedStatus === 'ROLLBACK') {
                resolvedStatus = 'ROLLED_BACK';
            } else if (resolvedStatus === 'VERIFIED' || resolvedStatus === 'COMPLETED' || resolvedStatus === 'OVS_VERIFIED') {
                resolvedStatus = 'SUCCESS';
            } else if (resolvedStatus === 'INTERRUPTED_ON_RESTART') {
                resolvedStatus = 'INTERRUPTED_ON_RESTART';
            } else if (resolvedStatus === 'ROLLBACK_SKIPPED_UNVERIFIED') {
                resolvedStatus = 'ROLLBACK_SKIPPED_UNVERIFIED';
            } else if (resolvedStatus === 'VERIFICATION_FAILED' || resolvedStatus === 'ROLLBACK_FAILED') {
                resolvedStatus = 'FAILED';
            }
            const actionId = rawEv.actionId || rawEv.tx_id || `evt-${i}`;
            const targetMac = rawEv.targetMac || rawEv.host || rawEv.mac || '';
            const targetIp = rawEv.targetIp || rawEv.ip || '';
            const baseKey = [
                rawEv.type || 'ev',
                actionId,
                resolvedStatus,
                evtType,
                rawEv.timestamp || '',
                targetMac,
            ].join('|');
            const occ = seenCounts.get(baseKey) || 0;
            seenCounts.set(baseKey, occ + 1);
            const rowKey = occ === 0 ? baseKey : `${baseKey}|#${occ}`;
            return {
                ...rawEv,
                actionId,
                rowKey,
                targetMac,
                targetIp,
                status: resolvedStatus,
                action: rawEv.action ? rawEv.action.toUpperCase() : 'UNKNOWN'
            };
        });
    }, [rawEvents]);

    const selectedAction = useMemo(() => events.find(e => e.rowKey === selectedActionId), [events, selectedActionId]);
    
    // Find device history
    const deviceHistory = useMemo(() => {
        if (!selectedAction) return [];
        return events.filter(e => e.targetMac === selectedAction.targetMac);
    }, [events, selectedAction]);

    // Find current host state
    const targetHost = useMemo(() => {
        if (!selectedAction) return null;
        return hosts.find(h => h.device_id === selectedAction.targetMac || h.mac_address === selectedAction.targetMac);
    }, [hosts, selectedAction]);

    const getTrustColor = (score) => {
        if (score >= 90) return 'text-emerald-500';
        if (score >= 70) return 'text-cyan-500';
        if (score >= 50) return 'text-amber-500';
        if (score >= 30) return 'text-orange-500';
        return 'text-red-500';
    };

    return (
        <div className="glass-card flex flex-col h-full overflow-hidden border border-brand/20 shadow-[0_0_30px_rgba(0,212,255,0.05)] bg-[#0A111F]/80 backdrop-blur-xl relative group mt-4">
            {/* Header */}
            <div className="p-5 border-b border-white/5 flex justify-between items-center bg-gradient-to-r from-brand/5 to-transparent">
                <div className="flex items-center gap-3">
                    <div className="w-8 h-8 rounded-full bg-brand/10 border border-brand/30 flex items-center justify-center shrink-0">
                        <span className="text-brand/80 text-sm animate-pulse">⚡</span>
                    </div>
                    <div>
                        <h2 className="text-xs font-black tracking-[0.2em] text-white uppercase font-sans">Enforcement Timeline</h2>
                        <div className="text-[9px] text-brand/70 font-mono tracking-widest mt-1">OPERATOR ACTION TRACE</div>
                    </div>
                </div>
                {events.length > 0 && (
                    <div className="flex items-center gap-2">
                        <span className="relative flex h-2 w-2">
                            <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-red-400 opacity-75"></span>
                            <span className="relative inline-flex rounded-full h-2 w-2 bg-red-500"></span>
                        </span>
                        <span className="text-[9px] font-black tracking-[0.2em] text-red-500 uppercase">ACTIVE TRACE</span>
                    </div>
                )}
            </div>

            {/* Master List */}
            <div className="flex-1 overflow-y-auto custom-scrollbar p-0">
                {events.length === 0 ? (
                    <div className="flex flex-col items-center justify-center h-full text-slate-500 opacity-50 space-y-4 py-12">
                        <span className="text-3xl">🛡️</span>
                        <div className="text-[10px] font-black uppercase tracking-[0.2em]">WAITING FOR OPERATOR ACTION</div>
                    </div>
                ) : (
                    <table className="w-full text-left border-collapse">
                        <tbody>
                            {events.map((ev) => {
                                const isSelected = selectedActionId === ev.rowKey;
                                const isDeviceSelected = selectedDeviceId === ev.targetMac;
                                const isDeviceHovered = hoveredDeviceId === ev.targetMac;
                                const statusColor =
                                  ev.status === 'SUCCESS' ? 'text-emerald-400' :
                                  ev.status === 'INTERRUPTED_ON_RESTART' ? 'text-amber-300' :
                                  ev.status === 'ROLLBACK_SKIPPED_UNVERIFIED' ? 'text-slate-300' :
                                  ev.status === 'CLEANUP_PENDING' ? 'text-orange-300' :
                                  ev.status === 'OUTCOME_INDETERMINATE' ? 'text-orange-400' :
                                  ev.status === 'ROLLED_BACK' ? 'text-orange-400' :
                                  ev.status === 'REJECTED' ? 'text-rose-400' :
                                  ev.status === 'OBSERVATION_ONLY' ? 'text-cyan-400' :
                                  ev.status === 'FAILED' ? 'text-red-400' : 'text-amber-400';
                                const statusBadge =
                                  ev.status === 'SUCCESS' ? '✅ VERIFIED' :
                                  ev.status === 'INTERRUPTED_ON_RESTART' ? '⚠️ INTERRUPTED' :
                                  ev.status === 'ROLLBACK_SKIPPED_UNVERIFIED' ? '⏭️ RB SKIPPED' :
                                  ev.status === 'CLEANUP_PENDING' ? '⚠️ CLEANUP_PENDING' :
                                  ev.status === 'OUTCOME_INDETERMINATE' ? '⚠️ OUTCOME_INDETERMINATE' :
                                  ev.status === 'ROLLED_BACK' ? '↩️ ROLLED BACK' :
                                  ev.status === 'REJECTED' ? '⛔ REJECTED' :
                                  ev.status === 'OBSERVATION_ONLY' ? '👁️ OBSERVE ONLY' :
                                  ev.status === 'FAILED' ? '❌ FAILED' : '⏳ PENDING';
                                
                                return (
                                    <tr 
                                        key={ev.rowKey}
                                        onClick={() => {
                                            setSelectedActionId(ev.rowKey);
                                            if (onDeviceSelect) onDeviceSelect(ev.targetMac);
                                        }}
                                        onMouseEnter={() => { if (onDeviceHover) onDeviceHover(ev.targetMac); }}
                                        onMouseLeave={() => { if (onDeviceHover) onDeviceHover(null); }}
                                        className={`cursor-pointer transition-colors border-b border-white/5 ${
                                            isSelected ? 'bg-brand/10 border-brand/20' : 
                                            isDeviceSelected ? 'bg-white/[0.08]' :
                                            isDeviceHovered ? 'bg-white/[0.04]' : 'hover:bg-white/[0.02]'
                                        }`}
                                    >
                                        <td className="p-4 w-24 align-top">
                                            <div className="text-[10px] text-slate-400 font-mono tracking-wider">{formatTime(ev.timestamp)}</div>
                                        </td>
                                        <td className="p-4 align-top">
                                            <div className="flex items-center gap-2 mb-1">
                                                <span className={`text-[11px] font-black tracking-widest uppercase ${
                                                    ev.action === 'BLOCK' || ev.action === 'BLOCKED' ? 'text-red-400' :
                                                    ev.action === 'ISOLATE' ? 'text-orange-400' :
                                                    ev.action === 'TRUST' || ev.action === 'RESTORE' || ev.action === 'NORMAL' || ev.action === 'ALLOW' ? 'text-emerald-400' : 'text-brand'
                                                }`}>
                                                    {ev.action}
                                                </span>
                                                <span className={`text-[10px] font-black tracking-wider ${statusColor}`}>
                                                    {statusBadge}
                                                </span>
                                            </div>
                                            <div className="text-[10px] text-white/70 font-mono">{ev.targetIp}</div>
                                        </td>
                                    </tr>
                                );
                            })}
                        </tbody>
                    </table>
                )}
            </div>

            {/* Side Drawer Overlay */}
            {selectedAction && (
                <>
                    <div 
                        className="fixed inset-0 z-40 bg-black/40 backdrop-blur-sm animate-in fade-in"
                        onClick={() => setSelectedActionId(null)}
                    />
                    <div className="fixed right-0 top-0 bottom-0 w-[450px] bg-[#0A111F] border-l border-brand/30 shadow-[-20px_0_50px_rgba(0,0,0,0.5)] z-50 overflow-y-auto custom-scrollbar animate-in slide-in-from-right duration-300">
                        {/* Drawer Header */}
                        <div className="sticky top-0 bg-[#0A111F]/90 backdrop-blur border-b border-white/10 p-5 flex justify-between items-center z-10">
                            <h3 className="text-xs font-black tracking-[0.2em] text-white uppercase font-sans">
                                {selectedAction.action} ENFORCEMENT
                            </h3>
                            <button onClick={() => setSelectedActionId(null)} className="text-slate-400 hover:text-white transition-colors">
                                <X size={18} />
                            </button>
                        </div>

                        <div className="p-6 space-y-8">
                            {/* BADGE / CURRENT STATE */}
                            {targetHost && (() => {
                                const targetMeta = getHostVerificationMeta(targetHost);
                                return (
                                <div className="p-4 rounded-xl bg-white/5 border border-white/10 flex items-center justify-between gap-2">
                                    <div>
                                        <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Current Policy</div>
                                        <div className="flex items-center gap-1.5">
                                            <span className={`text-[11px] font-black uppercase tracking-wider ${
                                                targetMeta.policyLabel === 'BLOCK' ? 'text-red-400' :
                                                targetMeta.policyLabel === 'ISOLATE' ? 'text-orange-400' :
                                                targetMeta.policyLabel === 'RATE_LIMIT' ? 'text-amber-400' :
                                                targetMeta.policyLabel === 'ALLOW' ? 'text-emerald-400' : 'text-slate-400'
                                            }`}>
                                                {targetMeta.policyLabel}
                                            </span>
                                            <span className="px-1.5 py-0.5 rounded bg-white/5 border border-white/10 text-[8px] font-black uppercase text-slate-300">
                                                {targetMeta.sourceLabel}
                                            </span>
                                        </div>
                                    </div>
                                    <div className="text-center">
                                        <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Current Trust</div>
                                        <div className={`text-[12px] font-black font-mono ${typeof targetHost.trustScore === 'number' && Number.isFinite(targetHost.trustScore) ? getTrustColor(Math.round(targetHost.trustScore)) : 'text-slate-500'}`}>
                                            {typeof targetHost.trustScore === 'number' && Number.isFinite(targetHost.trustScore) ? `${Math.round(targetHost.trustScore)}%` : '—'}
                                        </div>
                                    </div>
                                    <div className="text-right">
                                        <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Current State</div>
                                        <span className={`px-2 py-0.5 rounded border text-[10px] font-black uppercase tracking-wider inline-block ${targetMeta.verificationBadgeClass}`}>
                                            {targetMeta.verificationState}
                                        </span>
                                    </div>
                                </div>
                                );
                            })()}

                            {/* TARGET DETAILS */}
                            <div>
                                <h4 className="text-[10px] text-brand font-black uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
                                    <Server size={12} /> Target
                                </h4>
                                <div className="grid grid-cols-2 gap-4 pl-4 border-l-2 border-white/10">
                                    <div className="col-span-2">
                                        <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Device</div>
                                        <div className="text-[11px] text-white font-black">{targetHost ? (targetHost.name || targetHost.label || getDeviceDisplayName(targetHost)) : 'Unknown Device'}</div>
                                    </div>
                                    <div>
                                        <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">IP</div>
                                        <div className="text-[11px] text-slate-300 font-mono">{selectedAction.targetIp}</div>
                                    </div>
                                    <div>
                                        <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">MAC</div>
                                        <div className="text-[11px] text-slate-300 font-mono">{selectedAction.targetMac}</div>
                                    </div>
                                </div>
                            </div>
                            
                            <hr className="border-white/5" />

                            {/* STEPS LIST */}
                            <div className="space-y-6 relative pl-4 border-l-2 border-brand/20">
                                {(selectedAction.steps || []).map((step, idx) => {
                                    return (
                                        <div key={idx} className="relative">
                                            <div className="absolute -left-[21px] top-0.5 w-2 h-2 rounded-full bg-brand shadow-[0_0_5px_currentColor]" />
                                            
                                            <h5 className="text-[10px] text-white font-black uppercase tracking-[0.2em] mb-3">
                                                {step.type === 'REQUEST' ? 'Request' : 
                                                 step.type === 'REST_API' ? 'ONOS REST' : 
                                                 step.type === 'FLOW_INSTALL' ? 'Flow Installation' : 
                                                 step.type === 'OVS_VERIFY' ? 'OVS Verification' : 
                                                 step.type === 'SUCCESS' || step.type === 'FAILED' ? 'Result' : step.type}
                                            </h5>

                                            <div className="grid grid-cols-2 gap-y-3 gap-x-4 bg-white/5 p-3 rounded-lg">
                                                {step.type === 'REQUEST' && (
                                                    <div className="col-span-2">
                                                        <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Timestamp</div>
                                                        <div className="text-[10px] text-white font-mono">{formatTime(step.timestamp)}</div>
                                                        
                                                        <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1 mt-3">Operator</div>
                                                        <div className="text-[10px] text-white font-mono">Dashboard</div>
                                                    </div>
                                                )}

                                                {step.type === 'REST_API' && (
                                                    <>
                                                        <div>
                                                            <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Method</div>
                                                            <div className="text-[10px] text-white font-mono">{step.method || 'REST'}</div>
                                                        </div>
                                                        <div>
                                                            <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Status</div>
                                                            <div className="text-[10px] text-emerald-400 font-mono">{step.status}</div>
                                                        </div>
                                                        <div className="col-span-2 mt-1">
                                                            <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Latency</div>
                                                            <div className="text-[10px] text-white font-mono">{step.latency_ms != null ? `${step.latency_ms} ms` : '—'}</div>
                                                        </div>
                                                    </>
                                                )}

                                                {step.type === 'FLOW_INSTALL' && (
                                                    <>
                                                        <div>
                                                            <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Priority</div>
                                                            <div className="text-[10px] text-white font-mono">{step.priority}</div>
                                                        </div>
                                                        <div>
                                                            <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Selector</div>
                                                            <div className="text-[10px] text-white font-mono">{step.selector}</div>
                                                        </div>
                                                        <div>
                                                            <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Treatment</div>
                                                            {(() => {
                                                                const act = String(step.treatment || step.action || selectedAction.action || '').toUpperCase();
                                                                const label = step.treatment ? act :
                                                                    (act === 'RESTORE' || act === 'REMOVE') ? 'REMOVE_FLOW' :
                                                                    (act === 'BLOCK' || act === 'BLOCKED' || act === 'DROP') ? 'DROP' :
                                                                    (act === 'ISOLATE' || act === 'ISOLATED' || act === 'QUARANTINE') ? 'ISOLATE' :
                                                                    (act === 'RATE_LIMIT' || act === 'RATE_LIMITED' || act === 'THROTTLE') ? 'METER' :
                                                                    (act === 'ALLOW' || act === 'NORMAL' || act === 'TRUST' || act === 'VERIFY' || act === 'OBSERVE') ? 'OUTPUT:NORMAL' :
                                                                    (act || '—');
                                                                const color = (label === 'DROP') ? 'text-red-400' :
                                                                    (label === 'ISOLATE' || label === 'METER') ? 'text-amber-400' :
                                                                    'text-emerald-400';
                                                                return <div className={`text-[10px] font-mono ${color}`}>{label}</div>;
                                                            })()}
                                                        </div>
                                                    </>
                                                )}

                                                {step.type === 'OVS_VERIFY' && (
                                                    <>
                                                        <div>
                                                            <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Status</div>
                                                            <div className="text-[10px] text-emerald-400 font-mono">{step.status}</div>
                                                        </div>
                                                        <div>
                                                            <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Cookie</div>
                                                            <div className="text-[10px] text-white font-mono">{step.cookie}</div>
                                                        </div>
                                                    </>
                                                )}

                                                {(step.type === 'SUCCESS' || step.type === 'FAILED') && (
                                                    <div className="col-span-2">
                                                        {step.type === 'SUCCESS' && (
                                                            <>
                                                                <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Execution Time</div>
                                                                <div className="text-[10px] text-emerald-400 font-mono mb-3">{step.duration}</div>
                                                            </>
                                                        )}
                                                        <div className="text-[9px] text-slate-500 font-bold uppercase tracking-widest mb-1">Status</div>
                                                        <div className={`text-[11px] font-black uppercase tracking-widest ${step.type === 'SUCCESS' ? 'text-emerald-400' : 'text-red-400'}`}>
                                                            {step.type}
                                                        </div>
                                                        {step.reason && (
                                                            <div className="text-[10px] text-red-400 font-mono mt-1">{step.reason}</div>
                                                        )}
                                                    </div>
                                                )}
                                            </div>
                                        </div>
                                    );
                                })}
                            </div>

                            <hr className="border-white/5" />

                            {/* DEVICE HISTORY */}
                            <div>
                                <h4 className="text-[10px] text-slate-400 font-black uppercase tracking-[0.2em] mb-4 flex items-center gap-2">
                                    <Clock size={12} /> Device History
                                </h4>
                                <div className="space-y-3">
                                    {deviceHistory.map((hist, idx) => (
                                        <div key={idx} className="flex justify-between items-center bg-white/5 px-3 py-2 rounded">
                                            <div className="flex items-center gap-3">
                                                <span className="text-[9px] text-slate-400 font-mono">{formatTime(hist.timestamp)}</span>
                                                <span className={`text-[9px] font-black uppercase tracking-widest ${
                                                    hist.action === 'BLOCK' ? 'text-red-400' :
                                                    hist.action === 'ISOLATE' ? 'text-orange-400' :
                                                    hist.action === 'TRUST' || hist.action === 'RESTORE' ? 'text-emerald-400' : 'text-brand'
                                                }`}>
                                                    {hist.action}
                                                </span>
                                            </div>
                                            <span className={`text-[9px] font-black uppercase tracking-widest ${hist.status === 'SUCCESS' ? 'text-emerald-400' : hist.status === 'FAILED' ? 'text-red-400' : 'text-amber-400'}`}>
                                                {hist.status}
                                            </span>
                                        </div>
                                    ))}
                                </div>
                            </div>
                        </div>
                    </div>
                </>
            )}
        </div>
    );
};

export default EnforcementTimeline;
