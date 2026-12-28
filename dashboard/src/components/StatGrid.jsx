import { Server, ShieldAlert, GitMerge, Activity, CheckCircle2, Gauge, Clock, Unlink } from 'lucide-react';
import { isFiniteNumber, formatMetric } from '../utils/truthfulness';

const StatGrid = ({ stats }) => {
  const totalRules = isFiniteNumber(stats.sdnFlows) ? stats.sdnFlows : (isFiniteNumber(stats.flowCount) ? stats.flowCount : null);
  const pendingAddFlows = isFiniteNumber(stats.pendingAddFlows) ? stats.pendingAddFlows : null;
  const dropRules = isFiniteNumber(stats.dropRules) ? stats.dropRules : null;
  const mirrorRules = isFiniteNumber(stats.mirrorRules) ? stats.mirrorRules : null;
  const mirrorCheckOk = stats.mirrorCheckOk;
  const verificationSuccess = isFiniteNumber(stats.historicalVerificationSuccess)
    ? stats.historicalVerificationSuccess
    : (isFiniteNumber(stats.verificationSuccess) ? stats.verificationSuccess : null);
  const verificationFailed = isFiniteNumber(stats.historicalVerificationFailed)
    ? stats.historicalVerificationFailed
    : (isFiniteNumber(stats.verificationFailed) ? stats.verificationFailed : null);

  const meterMetrics = stats.meterMetrics || {};
  const meterObjectsTotal = isFiniteNumber(meterMetrics.meterObjectsTotal) ? meterMetrics.meterObjectsTotal : null;
  const flowsWithMeters = isFiniteNumber(meterMetrics.flowsWithMeters) ? meterMetrics.flowsWithMeters : null;
  const pendingMeterOps = isFiniteNumber(meterMetrics.pendingMeterOps) ? meterMetrics.pendingMeterOps : null;
  const unreferencedMeters = isFiniteNumber(meterMetrics.unreferencedMeters) ? meterMetrics.unreferencedMeters : null;
  const activeVerifiedMeters = isFiniteNumber(meterMetrics.activeVerifiedMeters) ? meterMetrics.activeVerifiedMeters : null;
  const pendingAddMeters = isFiniteNumber(meterMetrics.pendingAddMeters) ? meterMetrics.pendingAddMeters : null;
  const pendingRemoveMeters = isFiniteNumber(meterMetrics.pendingRemoveMeters) ? meterMetrics.pendingRemoveMeters : null;

  const maxScale = Math.max(10, totalRules ?? 0);

  const coreCards = [
    {
      label: 'Flow Rules (Live)',
      value: formatMetric(totalRules),
      icon: GitMerge,
      color: 'text-brand',
      trend: pendingAddFlows !== null ? `${pendingAddFlows} Pending` : 'Pending: Unknown',
      trendColor: pendingAddFlows !== null && pendingAddFlows > 0
        ? 'text-amber-400'
        : (totalRules !== null && totalRules > 0 ? 'text-emerald-400' : 'text-slate-400'),
      percent: totalRules === null ? 0 : Math.min(100, (totalRules / maxScale) * 100),
      barColor: 'bg-brand',
    },
    {
      label: 'Drop Rules (Live)',
      value: formatMetric(dropRules),
      icon: ShieldAlert,
      color: 'text-red-500',
      trend: dropRules === null ? 'Unknown' : (dropRules > 0 ? 'Blocked Active' : 'None Active'),
      trendColor: dropRules !== null && dropRules > 0 ? 'text-red-400' : 'text-slate-400',
      percent: dropRules === null ? 0 : Math.min(100, (dropRules / maxScale) * 100),
      barColor: 'bg-red-500',
    },
    {
      label: 'Mirror Rules (OVS)',
      value: formatMetric(mirrorRules),
      icon: Server,
      color: 'text-purple-500',
      trend: mirrorCheckOk === false
        ? 'Check Unavailable'
        : (mirrorRules === null ? 'Unknown' : (mirrorRules > 0 ? 'mirror0 Active' : 'No Mirror')),
      trendColor: mirrorCheckOk === false
        ? 'text-amber-400'
        : (mirrorRules !== null && mirrorRules > 0 ? 'text-purple-400' : 'text-slate-400'),
      percent: mirrorRules === null ? 0 : (mirrorRules > 0 ? 100 : 0),
      barColor: 'bg-purple-500',
    },
    {
      label: 'Hist. Verify OK',
      value: formatMetric(verificationSuccess),
      icon: CheckCircle2,
      color: 'text-emerald-500',
      trend: verificationSuccess === null ? 'Unknown' : 'Journal Total',
      trendColor: verificationSuccess !== null && verificationSuccess > 0 ? 'text-emerald-400' : 'text-slate-400',
      percent: verificationSuccess === null || verificationSuccess === 0 ? 0 : 100,
      barColor: 'bg-emerald-500',
    },
    {
      label: 'Hist. Verify Fail',
      value: formatMetric(verificationFailed),
      icon: ShieldAlert,
      color: 'text-rose-500',
      trend: verificationFailed === null ? 'Unknown' : 'Journal Total',
      trendColor: verificationFailed !== null && verificationFailed > 0 ? 'text-rose-400' : 'text-slate-400',
      percent: verificationFailed === null ? 0 : Math.min(100, (verificationFailed / maxScale) * 100),
      barColor: 'bg-rose-500',
    },
  ];

  const meterCards = [
    {
      label: 'Meter Objects',
      sublabel: 'ONOS/OVS Entries',
      value: formatMetric(meterObjectsTotal),
      icon: Gauge,
      color: 'text-cyan-400',
      trend: meterObjectsTotal !== null
        ? (activeVerifiedMeters !== null ? `${activeVerifiedMeters} Verified` : 'Total Objects')
        : (activeVerifiedMeters !== null ? `Verified: ${activeVerifiedMeters} (Total Unknown)` : 'Unknown'),
      trendColor: meterObjectsTotal === null ? 'text-slate-400' : 'text-cyan-300',
    },
    {
      label: 'Active Meter Flows',
      sublabel: 'Flows Using Meters',
      value: formatMetric(flowsWithMeters),
      icon: Activity,
      color: 'text-amber-400',
      trend: flowsWithMeters === null ? 'Unknown' : 'Flow References',
      trendColor: flowsWithMeters !== null && flowsWithMeters > 0 ? 'text-amber-400' : 'text-slate-400',
    },
    {
      label: 'Pending Meter Ops',
      sublabel: 'PENDING_ADD / REMOVE',
      value: formatMetric(pendingMeterOps),
      icon: Clock,
      color: pendingMeterOps !== null && pendingMeterOps > 0 ? 'text-orange-400' : 'text-slate-300',
      trend: pendingMeterOps === null
        ? 'Unknown'
        : (pendingAddMeters !== null && pendingRemoveMeters !== null
            ? `ADD ${pendingAddMeters} / REM ${pendingRemoveMeters}`
            : (pendingMeterOps > 0 ? 'Ops In Flight' : 'Clear')),
      trendColor: pendingMeterOps === null
        ? 'text-slate-400'
        : (pendingMeterOps > 0 ? 'text-orange-400' : 'text-emerald-400'),
    },
    {
      label: 'Unreferenced Meters',
      sublabel: 'Orphan Entries',
      value: formatMetric(unreferencedMeters),
      icon: Unlink,
      color: unreferencedMeters !== null && unreferencedMeters > 0 ? 'text-rose-400' : 'text-slate-300',
      trend: unreferencedMeters === null
        ? 'Unknown'
        : (unreferencedMeters > 0 ? 'Cleanup Needed' : 'None'),
      trendColor: unreferencedMeters === null
        ? 'text-slate-400'
        : (unreferencedMeters > 0 ? 'text-rose-400' : 'text-emerald-400'),
    },
  ];

  return (
    <div className="flex flex-col gap-4 h-full">
      <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-5 gap-4">
        {coreCards.map((card, i) => (
          <div key={i} className="glass-card p-4 border-white/5 relative overflow-hidden group hover:neon-border-blue flex flex-col justify-between">
            <div className="flex justify-between items-start relative z-10 mb-3">
              <div>
                <p className="text-[10px] font-bold text-slate-400 uppercase tracking-[0.14em] mb-1">{card.label}</p>
                <h3 className="text-2xl font-black text-white tracking-tight font-mono">{card.value}</h3>
              </div>
              <div className={`p-2 rounded-xl bg-white/5 border border-white/10 ${card.color}`}>
                <card.icon size={18} />
              </div>
            </div>
            <div className="flex flex-col gap-1.5">
              <span className={`text-[9px] font-black uppercase tracking-widest ${card.trendColor}`}>
                {card.trend}
              </span>
              <div className="w-full h-1 bg-white/5 rounded-full overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-700 ${card.barColor}`}
                  style={{ width: `${card.percent}%` }}
                />
              </div>
            </div>
          </div>
        ))}
      </div>

      {/* Explicit 4-metric Meter Telemetry Breakdown (distinct from flows referencing meters) */}
      <div className="glass-card p-4 border-white/5">
        <div className="flex items-center justify-between mb-3">
          <span className="text-[10px] font-black text-slate-300 uppercase tracking-[0.2em]">Meter Telemetry Breakdown</span>
          <span className="text-[9px] font-mono text-slate-500 uppercase">
            {meterMetrics.sourceAvailable ? 'ONOS/OVS Telemetry' : 'ONOS Unavailable — Unknown'}
          </span>
        </div>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-3">
          {meterCards.map((card) => (
            <div key={card.label} className="p-3 rounded-xl bg-white/[0.03] border border-white/5 flex flex-col justify-between">
              <div className="flex justify-between items-start gap-2 mb-2">
                <div className="min-w-0">
                  <div className="text-[10px] font-black text-slate-300 uppercase tracking-wider truncate">{card.label}</div>
                  <div className="text-[8px] font-bold text-slate-500 uppercase tracking-wider">{card.sublabel}</div>
                </div>
                <card.icon size={15} className={`shrink-0 ${card.color}`} />
              </div>
              <div className="flex items-baseline justify-between gap-2">
                <span className="text-xl font-black font-mono text-white">{card.value}</span>
                <span className={`text-[9px] font-black uppercase tracking-wider text-right ${card.trendColor}`}>
                  {card.trend}
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};

export default StatGrid;
