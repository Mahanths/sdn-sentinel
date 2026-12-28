import { useState } from 'react';
import { Brain, ShieldCheck, Server, ChevronDown, ChevronUp } from 'lucide-react';
import DecisionTrace from './DecisionTrace';
import { getPredictedClassConfidence } from '../utils/mlUtils';

const ZeroTrustDecision = ({ latestFlow, hosts = {} }) => {
  const [showTrace, setShowTrace] = useState(false);

  if (!latestFlow) {
    return (
      <div className="glass-card p-6 border-white/5 flex flex-col justify-center items-center h-full text-slate-500">
        <Brain size={32} className="opacity-50 mb-3" />
        <div className="text-xs font-black uppercase tracking-widest">Waiting for ML Inference...</div>
      </div>
    );
  }

  // Derive metrics safely
  const deviceIp = latestFlow.source_ip || latestFlow.src_ip || 'Unknown';
  const destIp = latestFlow.destination_ip || latestFlow.dst_ip || 'Unknown';
  const prediction = latestFlow.prediction || latestFlow.prediction_label || 'Unknown';
  let rawConf = latestFlow.confidence ?? latestFlow.ensemble_confidence ?? 0;
  if (typeof rawConf === 'string' && rawConf.endsWith('%')) {
      rawConf = parseFloat(rawConf) / 100 || 0;
  } else if (typeof rawConf === 'string') {
      rawConf = parseFloat(rawConf) || 0;
  }
  let attackProbability = rawConf;
  if (attackProbability > 1.5) {
      attackProbability = attackProbability / 100;
  }
  const displayConfidence = getPredictedClassConfidence(prediction, attackProbability);
  const confidencePercentage = displayConfidence * 100;

  const flowMac = (latestFlow.mac || '').toLowerCase();
  const flowIp = latestFlow.source_ip || latestFlow.src_ip;
  const matchedHost = hosts[flowMac] || Object.values(hosts).find(h => h.primary_ip === flowIp) || null;
  
  const trust = matchedHost?.trustScore ?? matchedHost?.trust_score;
  const prevTrust = null; // Stale previous trust not needed with authoritative state
  
  // Enforce consistency between trust and policy
  let displayPolicy = matchedHost?.policy || 'ALLOW';
  const normAction = String(displayPolicy).toUpperCase();
  let policy;
  if (normAction.includes('BLOCK') || normAction.includes('DROP')) policy = 'BLOCK';
  else if (normAction.includes('ISOLATE') || normAction.includes('QUARANTINE')) policy = 'ISOLATE';
  else if (normAction.includes('RATE') || normAction.includes('THROTTLE')) policy = 'RATE_LIMIT';
  else policy = 'ALLOW';
  
  let reason = latestFlow.reason || '';
  if (!reason) {
      if (typeof trust === 'number' && Number.isFinite(trust)) {
          if (trust < 30) reason = 'Critical: Trust < 30%';
          else if (trust < 50) reason = 'Warning: Trust < 50%';
          else if (trust < 80) reason = 'Caution: Trust < 80%';
          else reason = 'Normal Activity';
      } else {
          reason = 'Normal Activity';
      }
  }
  
  const isAttack = prediction !== 'Benign' && prediction !== 'Normal' && prediction !== 'Unknown';

  return (
    <div className="glass-card p-6 border-brand/30 shadow-[0_0_20px_rgba(0,212,255,0.1)] relative overflow-hidden flex flex-col">
      <div className="absolute top-0 right-0 w-64 h-64 bg-brand/10 rounded-full blur-3xl -mt-20 -mr-20 pointer-events-none" />
      
      <div className="flex justify-between items-start mb-6 relative z-10">
        <div>
          <h3 className="font-black text-sm uppercase tracking-[0.2em] text-white">Latest AI Decision</h3>
          <p className="text-[10px] text-brand font-bold uppercase mt-1 tracking-widest">Flow: {deviceIp} → {destIp}</p>
        </div>
        <div className="flex items-center gap-2">
            <button 
                onClick={() => setShowTrace(!showTrace)} 
                className="px-3 py-1 rounded bg-white/5 border border-white/10 text-xs font-bold text-slate-300 hover:text-white transition-all flex items-center gap-1"
            >
                {showTrace ? 'Hide Trace' : 'View Trace'}
                {showTrace ? <ChevronUp size={14}/> : <ChevronDown size={14}/>}
            </button>
            <div className={`p-2 rounded-xl bg-white/5 border border-white/10 ${isAttack ? 'text-amber-400' : 'text-emerald-400'}`}>
              <Brain size={20} />
            </div>
        </div>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-4 gap-4 flex-grow relative z-10">
        <div className="bg-[#14263A]/50 border border-white/5 rounded-xl p-3 flex flex-col justify-center">
          <span className="text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Prediction</span>
          <span className={`text-lg font-black uppercase ${isAttack ? 'text-red-400' : 'text-emerald-400'}`}>{prediction}</span>
          <span className="text-[10px] font-mono text-slate-300 mt-1">Conf: {confidencePercentage.toFixed(1)}%</span>
        </div>

        <div className="bg-[#14263A]/50 border border-white/5 rounded-xl p-3 flex flex-col justify-center">
          <span className="text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Trust Engine</span>
          <div className="flex items-baseline gap-2">
            {prevTrust != null && (
               <>
                 <span className="text-slate-500 line-through text-[10px] font-bold">{Math.round(prevTrust)}%</span>
                 <span className="text-slate-400">→</span>
               </>
            )}
            {typeof trust === 'number' && Number.isFinite(trust) ? (
              <span className={`text-lg font-black ${trust >= 80 ? 'text-emerald-400' : trust >= 50 ? 'text-brand' : trust >= 30 ? 'text-amber-400' : 'text-red-400'}`}>{Math.round(trust)}%</span>
            ) : (
              <span className="text-lg font-black text-slate-400">Wait</span>
            )}
          </div>
        </div>

        <div className="bg-[#14263A]/50 border border-white/5 rounded-xl p-3 flex flex-col justify-center col-span-2 md:col-span-1">
          <span className="text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Policy Engine</span>
          <span className={`text-lg font-black uppercase ${policy === 'ALLOW' || policy === 'NORMAL' ? 'text-emerald-400' : policy === 'BLOCK' || policy === 'DROP' ? 'text-red-400' : 'text-amber-400'}`}>{policy === 'NORMAL' ? 'ALLOW' : policy}</span>
          <span className="text-[9px] font-bold text-slate-400 mt-1">{reason}</span>
        </div>

        <div className="bg-[#14263A]/50 border border-white/5 rounded-xl p-3 flex flex-col justify-center col-span-2 md:col-span-1">
           <span className="text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-1">Model Info</span>
           <div className="flex flex-col gap-1.5 text-[10px] font-mono mt-1 w-full">
             <div className="flex justify-between">
                <span className="text-slate-500 font-bold uppercase tracking-widest">Version</span>
                <span className="text-white">IForest + XGBoost</span>
             </div>
             <div className="flex justify-between">
                <span className="text-slate-500 font-bold uppercase tracking-widest">Inference</span>
                <span className="text-brand">{latestFlow.inference_time_ms != null ? `${latestFlow.inference_time_ms.toFixed(1)} ms` : '< 5.0 ms'}</span>
             </div>
             <div className="flex justify-between">
                <span className="text-slate-500 font-bold uppercase tracking-widest">Features</span>
                <span className="text-white">40</span>
             </div>
           </div>
        </div>
      </div>
      
      <div className="mt-4 pt-4 border-t border-white/5 flex flex-col md:flex-row justify-between md:items-center relative z-10 text-[10px] font-mono uppercase tracking-widest gap-2">
         <div className="flex items-center gap-2">
            <Server size={12} className="text-slate-500" />
            <span className="text-slate-400">Controller:</span>
            <span className="text-emerald-400 font-bold">
              ACTIVE
            </span>
         </div>
         <div className="flex items-center gap-2">
            <ShieldCheck size={12} className="text-slate-500" />
            <span className="text-slate-400">Verification:</span>
            <span className={`font-bold mr-2 ${matchedHost?.verification_status === 'VERIFIED' ? 'text-emerald-400' : 'text-amber-400'}`}>
              {matchedHost?.verification_status || 'N/A'}
            </span>
            <span className="text-slate-500 hidden xl:inline">|</span>
            <span className="text-slate-400 hidden xl:inline">Flow: <span className="text-white">{latestFlow.flow_id || '—'}</span></span>
            <span className="text-slate-500 hidden xl:inline">|</span>
            <span className="text-slate-400 hidden xl:inline">Protocol: <span className="text-white">{latestFlow.protocol ?? '—'}</span></span>
            <span className="text-slate-500 hidden xl:inline">|</span>
            <span className="text-slate-400 hidden xl:inline">MAC: <span className="text-white">{latestFlow.mac || '—'}</span></span>
         </div>
         <div className="flex items-center gap-2">
            <span className="text-slate-400">Anomaly:</span>
            <span className="text-brand font-bold">{latestFlow.anomaly_score != null ? latestFlow.anomaly_score.toFixed(2) : '—'}</span>
         </div>
      </div>

      {showTrace && (
        <div className="mt-6 pt-6 border-t border-white/10 animate-in fade-in slide-in-from-top-4 duration-300">
           <DecisionTrace latestFlow={latestFlow} trust={trust} policy={policy} />
        </div>
      )}
    </div>
  );
};

export default ZeroTrustDecision;
