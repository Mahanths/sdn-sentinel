import { Activity, Cpu, ShieldAlert, ShieldCheck, Zap, Database, Server, Network } from 'lucide-react';

const TraceItem = ({ icon: Icon, title, isLast, children }) => (
  <div className="flex gap-4 relative">
    {!isLast && <div className="absolute left-[11px] top-6 bottom-[-8px] w-px bg-brand/30" />}
    <div className="relative z-10 w-6 h-6 rounded-full bg-[#14263A] border border-brand/50 flex items-center justify-center flex-shrink-0 mt-1 shadow-[0_0_10px_rgba(0,212,255,0.2)]">
       <Icon size={12} className="text-brand" />
    </div>
    <div className="flex-1 pb-5">
      <div className="text-[10px] font-black text-white uppercase tracking-widest mb-1.5">{title}</div>
      <div className="bg-[#1B3148] border border-white/5 rounded-lg p-2.5">
        {children}
      </div>
    </div>
  </div>
);

const DecisionTrace = ({ latestFlow, trust, policy }) => {
  if (!latestFlow) {
    return (
      <div className="flex flex-col items-center justify-center h-full text-slate-500 gap-3">
        <Activity size={24} className="opacity-50" />
        <div className="text-[10px] font-bold uppercase tracking-widest">Waiting for inference data...</div>
      </div>
    );
  }

  // Derive metrics safely from the flow object
  const flowId = latestFlow.flow_id || latestFlow.id || latestFlow.prediction_id || 'FLOW-N/A';
  const pkts = latestFlow.packet_count ?? latestFlow.packets;
  const bytes = latestFlow.byte_count ?? latestFlow.bytes;
  const mb = bytes != null ? (bytes / 1024).toFixed(1) : null;
  
  const ifScore = latestFlow.anomaly_score ?? latestFlow.isolation_forest_score ?? 0;
  const prediction = latestFlow.prediction || latestFlow.prediction_label || 'Unknown';
  let conf = latestFlow.confidence ?? latestFlow.ensemble_confidence ?? 0;
  if (typeof conf === 'string') conf = parseFloat(conf) || 0;
  const confidence = (conf <= 1.5 && conf > 0) ? conf * 100 : conf;

  // If backend doesn't provide previous trust, we default to null
  const prevTrust = null;
  
  // Real verification states if they exist
  const onosApiState = latestFlow.onos_api_status ?? '—';
  const ovsVerifyState = latestFlow.ovs_verification ?? '—';

  return (
    <div className="flex flex-col gap-1">
      <div className="text-[9px] font-bold text-slate-400 uppercase tracking-widest mb-4 flex items-center gap-2">
        <div className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
        Decision Trace (Flow {flowId})
      </div>

      <div className="flex flex-col">
        <TraceItem icon={Activity} title="✓ FLOW_CAPTURE">
          <div className="flex justify-between items-center text-[10px] font-mono text-slate-300">
            <span>Packets: <span className="text-white">{pkts != null ? pkts : '—'}</span></span>
            <span>Bytes: <span className="text-white">{mb != null ? `${mb} KB` : '—'}</span></span>
          </div>
        </TraceItem>

        <TraceItem icon={Database} title="✓ FEATURE_EXTRACTION">
          <div className="flex justify-between items-center text-[10px] font-mono text-slate-300">
            <span>40 Features</span>
            <span className={latestFlow.feature_extraction_ms ? 'text-emerald-400' : 'text-slate-500'}>
              {latestFlow.feature_extraction_ms != null ? `${latestFlow.feature_extraction_ms} ms` : '—'}
            </span>
          </div>
        </TraceItem>

        <TraceItem icon={Cpu} title="✓ ISOLATION FOREST">
          <div className="flex justify-between items-center text-[10px] font-mono text-slate-300">
            <span>Score: <span className={ifScore < 0 ? 'text-amber-400' : 'text-emerald-400'}>{ifScore.toFixed(2)}</span></span>
            <span className={ifScore < 0 ? 'text-amber-400' : 'text-emerald-400'}>{ifScore < 0 ? 'Suspicious' : 'Normal'}</span>
          </div>
        </TraceItem>

        <TraceItem icon={Zap} title="✓ XGBOOST">
          <div className="flex justify-between items-center text-[10px] font-mono text-slate-300">
            <span>Prediction: <span className={prediction === 'Benign' || prediction === 'Normal' ? 'text-emerald-400' : 'text-red-400'}>{prediction}</span></span>
            <span className="text-white">Conf: {confidence.toFixed(1)}%</span>
          </div>
        </TraceItem>

        <TraceItem icon={ShieldCheck} title="✓ TRUST ENGINE">
          <div className="flex items-center gap-2 text-[10px] font-mono text-slate-300">
            <span>Trust:</span>
            {prevTrust != null && (
               <>
                 <span className="text-slate-400 line-through">{Math.round(prevTrust)}%</span>
                 <span className="text-slate-500">→</span>
               </>
            )}
          {trust !== undefined ? (
            <span className={`font-bold ${trust >= 80 ? 'text-emerald-400' : trust >= 50 ? 'text-brand' : trust >= 30 ? 'text-amber-400' : 'text-red-400'}`}>{Math.round(trust)}%</span>
          ) : (
            <span className="font-bold text-slate-400">Wait</span>
          )}
          </div>
        </TraceItem>

        <TraceItem icon={ShieldAlert} title="✓ POLICY ENGINE">
          <div className="flex flex-col gap-1 text-[10px] font-mono">
            <div className="flex justify-between">
                <span className="text-slate-300">Decision:</span>
                <span className={`font-bold ${policy === 'ALLOW' || policy === 'NORMAL' ? 'text-emerald-400' : policy === 'BLOCK' || policy === 'DROP' ? 'text-red-400' : 'text-amber-400'}`}>{policy === 'NORMAL' ? 'ALLOW' : policy}</span>
            </div>
          </div>
        </TraceItem>

        <TraceItem icon={Server} title="✓ ONOS REST API">
          <div className={`text-[10px] font-mono ${onosApiState !== '—' ? 'text-emerald-400' : 'text-slate-500'}`}>{onosApiState}</div>
        </TraceItem>

        <TraceItem icon={Network} title="✓ OVS VERIFICATION" isLast={true}>
          <div className={`text-[10px] font-mono ${ovsVerifyState !== '—' ? 'text-emerald-400' : 'text-slate-500'}`}>{ovsVerifyState}</div>
        </TraceItem>
      </div>
    </div>
  );
};

export default DecisionTrace;
