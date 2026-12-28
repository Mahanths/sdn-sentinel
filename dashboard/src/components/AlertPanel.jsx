import { Activity } from 'lucide-react';

const parseTimestamp = (ts) => {
    if (!ts) return new Date();
    // Try as milliseconds
    let d = new Date(ts);
    // If it was seconds string/number, multiply by 1000
    if (isNaN(d.getTime()) || d.getFullYear() === 1970) {
        d = new Date(Number(ts) * 1000);
    }
    // If still invalid
    if (isNaN(d.getTime())) {
        return new Date(); // fallback to 'now' instead of Invalid Date
    }
    return d;
};

const AlertPanel = ({ flows = [] }) => {
  const feed = [];
  
  const uniqueFlows = Array.from(
    new Map(flows.map(f => [f.prediction_id || f.flow_id, f])).values()
  );

  uniqueFlows.sort((a, b) => {
    const aTime = parseTimestamp(a.time || a.timestamp).getTime();
    const bTime = parseTimestamp(b.time || b.timestamp).getTime();
    return bTime - aTime;
  });

  uniqueFlows.slice(0, 20).forEach(f => {
    const timestamp = parseTimestamp(f.time || f.timestamp);
    const timeStr = timestamp.toLocaleTimeString('en-US', { hour12: false });
    
    const pred = (f.prediction || '').toUpperCase();
    const isBenign = pred === 'BENIGN' || pred === 'NORMAL' || pred === 'UNKNOWN';
    
    if (!isBenign) {
       const rawConf = Number(f.confidence);
       const confPct = !Number.isFinite(rawConf) ? 99.0 : (rawConf <= 1.0 ? rawConf * 100.0 : rawConf);
       feed.push({
         id: `pred-${f.prediction_id || f.flow_id}`,
         time: timeStr,
         type: 'THREAT_DETECTED',
         desc: `Flow ${f.initiatorIp || f.source_ip || f.src_ip} → ${f.destIp || f.destination_ip || f.dst_ip} | XGBoost: ${f.prediction} (${confPct.toFixed(1)}%)`,
         color: 'text-red-400',
         ts: timestamp.getTime()
       });
    } else {
       feed.push({
         id: `cap-${f.prediction_id || f.flow_id}`,
         time: timeStr,
         type: 'FLOW_EVALUATED',
         desc: `Flow ${f.initiatorIp || f.source_ip || f.src_ip} → ${f.destIp || f.destination_ip || f.dst_ip} | ${pred}`,
         color: 'text-slate-400',
         ts: timestamp.getTime()
       });
    }
  });
  
  if (feed.length === 0) {
    return (
      <div className="flex flex-col items-center justify-center h-full text-slate-500 gap-3 min-h-[300px]">
        <Activity size={24} className="opacity-50" />
        <div className="text-[10px] font-bold uppercase tracking-widest">Awaiting Live Events...</div>
      </div>
    );
  }

  return (
    <div className="flex flex-col h-full bg-[#0b1329] rounded-2xl border border-white/5 overflow-hidden">
      <div className="flex justify-between items-center p-5 border-b border-white/5 bg-black/20">
        <div>
          <h3 className="font-black text-xs uppercase tracking-[0.2em] text-white">Runtime Telemetry</h3>
          <p className="text-[9px] text-slate-400 font-mono tracking-widest mt-1">CONTINUOUS MONITORING</p>
        </div>
        <div className="flex items-center gap-2 px-3 py-1 bg-brand/10 border border-brand/20 rounded-full">
           <div className="w-1.5 h-1.5 bg-brand rounded-full animate-pulse" />
           <span className="text-[9px] font-black text-brand uppercase tracking-wider">Live</span>
        </div>
      </div>
      
      <div className="flex-grow overflow-y-auto custom-scrollbar p-5 flex flex-col gap-4">
        {feed.map(item => (
          <div key={item.id} className="flex gap-4 text-sm group">
            <div className="w-14 flex-shrink-0 text-[9px] font-mono text-slate-500 mt-1">{item.time}</div>
            <div className="flex-1 pb-4 border-b border-white/5 group-last:border-0 relative">
              <div className="absolute -left-[27px] top-1.5 w-1.5 h-1.5 rounded-full bg-slate-700 group-hover:bg-brand transition-colors"></div>
              <div className={`text-[10px] font-black uppercase tracking-widest mb-1.5 ${item.color}`}>
                {item.type}
              </div>
              <div className="text-[11px] font-mono text-slate-300">
                {item.desc}
              </div>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};

export default AlertPanel;
