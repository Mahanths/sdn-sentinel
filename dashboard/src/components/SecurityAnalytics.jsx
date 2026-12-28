import { AreaChart, Area, ResponsiveContainer, Tooltip } from 'recharts';

const SecurityAnalytics = ({ data = [], compact = false }) => {
  const chartData = data.length > 0 ? data : [
    { time: '00:00', threats: 0 },
    { time: '23:59', threats: 0 },
  ];

  return (
    <div className="w-full h-full flex flex-col p-2">
      <div className="flex-grow min-h-[150px]">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={chartData}>

            <defs>
              <linearGradient id="colorThreat" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.3}/>
                <stop offset="95%" stopColor="#38bdf8" stopOpacity={0}/>
              </linearGradient>
            </defs>
            <Tooltip 
                contentStyle={{ backgroundColor: '#0f172a', border: '1px solid rgba(255,255,255,0.1)', borderRadius: '12px', fontSize: '10px' }}
                itemStyle={{ color: '#38bdf8', fontWeight: 'bold' }}
            />
            <Area 
                type="monotone" 
                dataKey="threats" 
                stroke="#38bdf8" 
                strokeWidth={3}
                fillOpacity={1} 
                fill="url(#colorThreat)" 
                animationDuration={2000}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
      
      {!compact && (
        <div className="mt-6 grid grid-cols-3 gap-4">
            {[
                { label: 'DDoS Stage', val: 'Minimal', color: 'text-emerald-500' },
                { label: 'Exfiltration', val: 'Scanning', color: 'text-amber-500' },
                { label: 'Spoofing', val: 'Blocked', color: 'text-brand' }
            ].map((stat, i) => (
                <div key={i} className="p-3 bg-white/5 rounded-xl border border-white/5">
                    <div className="text-[8px] font-black text-slate-500 uppercase tracking-widest mb-1">{stat.label}</div>
                    <div className={`text-xs font-black uppercase ${stat.color}`}>{stat.val}</div>
                </div>
            ))}
        </div>
      )}
    </div>
  );
};

export default SecurityAnalytics;
