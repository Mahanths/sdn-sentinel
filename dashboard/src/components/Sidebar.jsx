import { 
  ShieldCheck, 
  BarChart3, 
  Settings, 
  Zap,
  Globe,
  Cpu,
  Lock,
  FileText,
  Brain
} from 'lucide-react';

const Sidebar = ({ activeTab, setActiveTab, health, healthTruth }) => {
  const menuItems = [
    { id: 'overview', icon: Globe, label: 'Global SOC' },
    { id: 'analytics', icon: BarChart3, label: 'DPI Forensics' },
    { id: 'zerotrust', icon: ShieldCheck, label: 'Zero Trust' },
    { id: 'trustscores', icon: Lock, label: 'Trust Scores' },
    { id: 'policies', icon: FileText, label: 'Policies' },
    { id: 'modelstats', icon: Brain, label: 'Model Stats' },
    { id: 'settings', icon: Settings, label: 'Engine Config' }
  ];

  return (
    <aside className="w-64 bg-slate-950/80 backdrop-blur-xl border-r border-white/5 flex flex-col h-full relative z-20">
      <div className="p-6 flex items-center gap-3">
        <div className="w-10 h-10 bg-brand rounded-xl flex items-center justify-center shadow-[0_0_20px_rgba(56,189,248,0.4)]">
          <Zap className="text-white fill-white" size={24} />
        </div>
        <div>
          <h1 className="font-black text-xl tracking-tighter text-white">SENTINEL</h1>
          <div className="text-[10px] text-brand font-bold uppercase tracking-[0.2em] leading-none">SDN Control</div>
        </div>
      </div>

      <nav className="flex-grow px-4 mt-8 space-y-2">
        {menuItems.map((item) => (
          <button
            key={item.id}
            onClick={() => setActiveTab(item.id)}
            className={`w-full flex items-center gap-4 px-4 py-3 rounded-xl transition-all group ${
              activeTab === item.id 
                ? 'bg-brand/10 text-brand neon-border-blue' 
                : 'text-slate-400 hover:bg-white/5 hover:text-white'
            }`}
          >
            <item.icon size={20} className={activeTab === item.id ? 'animate-pulse' : 'group-hover:scale-110 transition-transform'} />
            <span className="font-bold text-sm">{item.label}</span>
            {activeTab === item.id && (
                <div className="ml-auto w-1.5 h-1.5 bg-brand rounded-full shadow-[0_0_10px_#38bdf8]" />
            )}
          </button>
        ))}
      </nav>

      <div className="p-6 mt-auto">
        <div className="bg-white/5 border border-white/5 rounded-2xl p-4 relative overflow-hidden">
            <div className="relative z-10">
                <div className="flex items-center gap-2 mb-2">
                    <Cpu size={14} className="text-brand" />
                    <span className="text-[10px] font-bold text-slate-400 uppercase tracking-widest">V3 Engine Heartbeat</span>
                </div>
                <div className="flex items-center gap-3">
                    <div className={`w-2 h-2 rounded-full ${
                      healthTruth?.overallTone === 'ok'
                        ? 'bg-emerald-500 animate-pulse shadow-[0_0_10px_#10b981]'
                        : healthTruth?.overallTone === 'error'
                        ? 'bg-red-500'
                        : healthTruth?.overallTone === 'unknown'
                        ? 'bg-slate-400'
                        : 'bg-amber-500'
                    }`} />
                    <span className="text-xs font-mono text-white">{health?.version || health?.model_version || 'unknown'}</span>
                </div>
            </div>
            <div className="absolute -right-4 -bottom-4 opacity-10">
                <ShieldCheck size={80} className="text-brand" />
            </div>
        </div>
      </div>
    </aside>
  );
};

export default Sidebar;
