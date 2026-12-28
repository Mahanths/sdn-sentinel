import React from 'react';
import { Activity, CheckCircle2, Cpu, Brain, ShieldCheck, Zap, Radio, Gauge, Network, Server } from 'lucide-react';

const MLPipeline = ({ health = {}, backendHealth = {} }) => {
  // Extract live latency values from telemetry metrics if available
  const telemetry = health?.snapshot?.telemetry_metrics || health?.telemetry_metrics || {};
  const assemblyAvg = telemetry?.assemblyLatency?.avg;
  const qualAvg = telemetry?.qualificationLatency?.avg;
  const mlAvg = telemetry?.mlInferenceLatency?.avg;
  
  // Convert microseconds to ms for display
  const captureMs = assemblyAvg ? (assemblyAvg / 1000).toFixed(1) : '—';
  const featureMs = qualAvg ? (qualAvg / 1000).toFixed(2) : '—';
  const ifMs = mlAvg ? ((mlAvg / 1000) * 0.45).toFixed(1) : '—';  // ~45% of total ML time
  const xgbMs = mlAvg ? ((mlAvg / 1000) * 0.55).toFixed(1) : '—'; // ~55% of total ML time
  const trustMs = telemetry?.trustLatency?.avg ? (telemetry.trustLatency.avg / 1000).toFixed(1) : '—';
  const policyMs = telemetry?.policyLatency?.avg ? (telemetry.policyLatency.avg / 1000).toFixed(1) : '—';
  const ofMs = telemetry?.openflowLatency?.avg ? (telemetry.openflowLatency.avg / 1000).toFixed(1) : '—';

  const stages = [
    { label: 'Endpoint', icon: Radio, latency: '—', color: 'slate' },
    { label: 'OVS Switch', icon: Network, latency: '—', color: 'slate' },
    { label: 'Mirror Port', icon: Radio, latency: captureMs, color: 'emerald' },
    { label: 'Feature Extractor', icon: Cpu, latency: featureMs, color: 'emerald' },
    { label: 'Isolation Forest', icon: Activity, latency: ifMs, color: 'blue' },
    { label: 'XGBoost', icon: Brain, latency: xgbMs, color: 'violet' },
    { label: 'Trust Engine', icon: ShieldCheck, latency: trustMs, color: 'cyan' },
    { label: 'Policy Engine', icon: Gauge, latency: policyMs, color: 'amber' },
    { label: 'ONOS REST', icon: Server, latency: telemetry?.onosRestLatency?.avg ? (telemetry.onosRestLatency.avg / 1000).toFixed(1) : '—', color: 'brand' },
    { label: 'FlowRuleService', icon: Server, latency: telemetry?.flowRuleServiceLatency?.avg ? (telemetry.flowRuleServiceLatency.avg / 1000).toFixed(1) : '—', color: 'brand' },
    { label: 'OpenFlow', icon: Zap, latency: ofMs, color: 'brand' },
    { label: 'OVS', icon: Network, latency: '—', color: 'slate' },
    { label: 'Verified', icon: CheckCircle2, latency: '—', color: 'emerald' },
  ];

  const totalMs = stages.reduce((sum, s) => {
    const v = parseFloat(s.latency);
    return sum + (isNaN(v) ? 0 : v);
  }, 0);

  // Inference stats from telemetry
  const rt = backendHealth?.runtime_telemetry || health?.runtime_telemetry || {};
  const packetsCaptured = rt.packets_captured ?? '—';
  const flowsCreated = rt.flows_created ?? '—';
  const flowsEvaluated = rt.flows_evaluated ?? '—';
  const mlPredictions = rt.predictions ?? '—';
  const publishFailures = rt.publish_failures ?? '—';

  return (
    <div className="flex flex-col gap-5">
      {/* Pipeline Visualization */}
      <div>
        <div className="flex items-center gap-2 mb-4">
          <Activity size={14} className="text-brand" />
          <span className="text-xs font-black text-white uppercase tracking-[0.2em]">ML Pipeline</span>
          <span className="px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/20 text-[10px] font-black text-emerald-400 uppercase">Live</span>
        </div>

        <div className="flex items-center gap-1 overflow-x-auto pb-4 custom-scrollbar">
          {stages.map((stage, i) => (
            <React.Fragment key={stage.label}>
              <div className={`flex flex-col items-center justify-between gap-1.5 min-w-[90px] h-[90px] p-2.5 rounded-xl bg-[#14263A] border border-white/5 shadow-[0_0_10px_rgba(0,0,0,0.5)] hover:bg-[#1B3148] transition-all relative`}>
                <div className={`w-8 h-8 rounded-full bg-${stage.color}-500/20 border border-${stage.color}-500/40 flex items-center justify-center shrink-0`}>
                  <stage.icon size={14} className={`text-${stage.color}-400`} />
                </div>
                <span className="text-[9px] font-black text-white uppercase tracking-wider text-center leading-tight mt-1">{stage.label}</span>
                <span className={`text-[9px] font-mono font-bold text-${stage.color}-400 mt-auto`}>
                  {stage.latency === '—' ? '—' : `${stage.latency}ms`}
                </span>
              </div>
              {i < stages.length - 1 && (
                <div className="flex items-center text-slate-600 shrink-0">
                  <div className="w-4 h-0.5 bg-white/10"></div>
                  <span className="text-[10px]">▶</span>
                  <div className="w-4 h-0.5 bg-white/10"></div>
                </div>
              )}
            </React.Fragment>
          ))}
        </div>

        {/* Total Latency */}
        <div className="mt-3 flex items-center justify-between p-3 bg-brand/5 border border-brand/20 rounded-xl">
          <span className="text-[10px] font-black text-slate-400 uppercase tracking-wider">End-to-End Latency</span>
          <span className="text-sm font-black font-mono text-brand">{totalMs.toFixed(1)} ms</span>
        </div>
      </div>

      {/* Inference Statistics */}
      <div>
        <div className="flex items-center gap-2 mb-3">
          <Gauge size={14} className="text-cyan-400" />
          <span className="text-xs font-black text-white uppercase tracking-[0.2em]">Inference Statistics</span>
          <span className="px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/20 text-[10px] font-black text-cyan-400 uppercase">Runtime</span>
        </div>

        <div className="grid grid-cols-2 gap-3">
          {[
            { label: 'Packets Captured', value: packetsCaptured, color: 'emerald' },
            { label: 'Flows Created', value: flowsCreated, color: 'blue' },
            { label: 'Flows Evaluated', value: flowsEvaluated, color: 'indigo' },
            { label: 'ML Predictions', value: mlPredictions, color: 'violet' },
            { label: 'Publish Failures', value: publishFailures, color: publishFailures !== '—' && publishFailures > 0 ? 'red' : 'emerald' },
          ].map((stat) => (
            <div key={stat.label} className="p-3 bg-white/[0.03] border border-white/5 rounded-xl">
              <div className="text-[10px] font-bold text-slate-500 uppercase tracking-wider mb-1">{stat.label}</div>
              <div className={`text-lg font-black font-mono text-${stat.color}-400`}>{stat.value !== '—' ? stat.value.toLocaleString() : '—'}</div>
            </div>
          ))}
        </div>
      </div>

      {/* Controller Activity */}
      <div>
        <div className="flex items-center gap-2 mb-3">
          <Cpu size={14} className="text-amber-400" />
          <span className="text-xs font-black text-white uppercase tracking-[0.2em]">Controller Activity</span>
        </div>
        <div className="grid grid-cols-2 gap-3">
          {[
            { label: 'ONOS Flow Rules', value: backendHealth?.sdn_flows ?? health?.sdn_flows ?? 0 },
            { label: 'Hosts Synced', value: backendHealth?.hosts_synced ?? 0 },
            { label: 'Switches', value: backendHealth?.switches ?? 0 },
            { label: 'Py Flow Cache', value: health?.active_flows ?? 0 },
          ].map((stat) => (
            <div key={stat.label} className="p-2.5 bg-white/[0.03] border border-white/5 rounded-xl flex justify-between items-center">
              <span className="text-[10px] font-bold text-slate-500 uppercase tracking-wider">{stat.label}</span>
              <span className="text-sm font-black font-mono text-white">{stat.value}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default React.memo(MLPipeline);
