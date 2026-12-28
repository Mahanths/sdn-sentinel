import React, { useState, useEffect } from 'react';

/**
 * Model Statistics Page — Displays ML model metadata, performance
 * metrics, feature importance, and inference statistics.
 */
const ModelStats = React.memo(function ModelStats({ modelInfo, healthData }) {
  const [activeTab, setActiveTab] = useState('overview');
  const [metadata, setMetadata] = useState(null);

  useEffect(() => {
    fetch('/api/v1/model/metadata')
      .then(res => res.json())
      .then(data => setMetadata(data))
      .catch(err => console.error("Failed to fetch model metadata:", err));
  }, []);

  const info = modelInfo || {};
  const health = healthData || {};
  
  // Authoritative metrics from Phase 4
  const metrics = metadata?.evaluation_metrics || {};
  
  const featureImportance = [
    { name: 'Bwd Pkt Len Min', weight: 0.142 },
    { name: 'Fwd Pkt Len Max', weight: 0.098 },
    { name: 'TotLen Fwd Pkts', weight: 0.087 },
    { name: 'Tot Bwd Pkts', weight: 0.076 },
    { name: 'Pkt Len Max', weight: 0.071 },
    { name: 'Flow Duration', weight: 0.065 },
    { name: 'Bwd Pkt Len Mean', weight: 0.058 },
    { name: 'Flow Byts/s', weight: 0.052 },
    { name: 'Flow IAT Mean', weight: 0.048 },
    { name: 'Fwd Header Len', weight: 0.043 },
  ];

  const attackClasses = [
    'Benign', 'DoS/DDoS', 'Probe', 'Botnet',
    'Web Attack', 'Infiltration', 'Other'
  ];

  return (
    <div style={{ padding: '24px' }}>
      <h2 style={{ margin: '0 0 6px', fontSize: '1.5rem', fontWeight: 700 }}>🧠 Model Statistics</h2>
      <p style={{ color: '#94a3b8', margin: '0 0 20px', fontSize: '0.875rem' }}>
        Two-stage ML pipeline: Isolation Forest → XGBoost Classifier
      </p>

      {/* Tab Navigation */}
      <div style={{ display: 'flex', gap: '4px', marginBottom: '20px', borderBottom: '1px solid #334155', paddingBottom: '4px' }}>
        {['overview', 'features', 'classes'].map(tab => (
          <button key={tab} onClick={() => setActiveTab(tab)} style={{
            padding: '8px 18px', borderRadius: '6px 6px 0 0', border: 'none',
            cursor: 'pointer', fontSize: '0.82rem', fontWeight: 600,
            background: activeTab === tab ? '#1e293b' : 'transparent',
            color: activeTab === tab ? '#60a5fa' : '#64748b',
            borderBottom: activeTab === tab ? '2px solid #3b82f6' : 'none',
          }}>
            {tab === 'overview' ? '📊 Overview' : tab === 'features' ? '🔬 Features' : '🏷️ Classes'}
          </button>
        ))}
      </div>

      {activeTab === 'overview' && (
        <div>
          {/* Model Architecture */}
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: '16px', marginBottom: '20px' }}>
            <ModelCard title="Stage 1 — Anomaly Screening" icon="🔍" items={[
              { label: 'Algorithm', value: 'Isolation Forest' },
              { label: 'Description', value: metadata?.isolation_forest?.description || 'Loading...' },
              { label: 'Input Features', value: metadata?.isolation_forest?.inputs || 'Loading...' },
              { label: 'Pipeline Type', value: metadata?.pipeline || 'Loading...' }
            ]} />
            <ModelCard title="Stage 2 — Classification" icon="⚡" items={[
              { label: 'Algorithm', value: 'XGBoost' },
              { label: 'Description', value: metadata?.xgboost?.description || 'Loading...' },
              { label: 'Input Features', value: metadata?.xgboost?.inputs || 'Loading...' },
              { label: 'Threshold', value: metadata?.xgboost?.threshold || 'Loading...' }
            ]} />
          </div>

          {/* Performance Metrics */}
          <div style={{ background: '#1e293b', borderRadius: '12px', padding: '18px', marginBottom: '20px' }}>
            <h3 style={{ margin: '0 0 14px', fontSize: '0.95rem', color: '#e2e8f0' }}>📈 Performance Metrics</h3>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(140px, 1fr))', gap: '12px' }}>
              {[
                { label: 'F1 Score', value: metrics['F1'] || '0%', color: '#8b5cf6' },
                { label: 'Precision', value: metrics['Precision'] || '0%', color: '#3b82f6' },
                { label: 'Recall', value: metrics['Recall'] || '0%', color: '#f59e0b' },
                { label: 'ROC-AUC', value: metrics['ROC-AUC'] || '0%', color: '#ec4899' },
              ].map(m => {
                const numVal = parseFloat(m.value) || 0;
                return (
                <div key={m.label} style={{ textAlign: 'center' }}>
                  <div style={{ fontSize: '0.72rem', color: '#94a3b8', marginBottom: '6px' }}>{m.label}</div>
                  <div style={{ position: 'relative', width: '72px', height: '72px', margin: '0 auto 6px' }}>
                    <svg viewBox="0 0 36 36" style={{ width: '100%', height: '100%', transform: 'rotate(-90deg)' }}>
                      <circle cx="18" cy="18" r="16" fill="none" stroke="#334155" strokeWidth="2" />
                      <circle cx="18" cy="18" r="16" fill="none" stroke={m.color} strokeWidth="2.5"
                        strokeDasharray={`${numVal * 1.005} 100.5`} strokeLinecap="round" />
                    </svg>
                    <div style={{
                      position: 'absolute', top: '50%', left: '50%',
                      transform: 'translate(-50%, -50%)',
                      fontSize: '0.72rem', fontWeight: 700, color: m.color
                    }}>
                      {numVal.toFixed(1)}%
                    </div>
                  </div>
                </div>
              );
              })}
            </div>
          </div>

          {/* Runtime Stats */}
          <div style={{ background: '#1e293b', borderRadius: '12px', padding: '18px' }}>
            <h3 style={{ margin: '0 0 12px', fontSize: '0.95rem', color: '#e2e8f0' }}>⚙️ Runtime Statistics</h3>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: '12px' }}>
              {[
                { label: 'Total Predictions', value: health.total_predictions || info.total_predictions || 0 },
                { label: 'Provenance', value: metadata?.provenance || 'Loading...' },
                { label: 'Pipeline', value: metadata?.pipeline || 'Loading...' },
                { label: 'Feature Count', value: metadata ? `${metadata.xgboost.inputs} (${metadata.isolation_forest.inputs} + 1)` : 'Loading...' },
              ].map(s => (
                <div key={s.label} style={{ display: 'flex', justifyContent: 'space-between', padding: '6px 0', borderBottom: '1px solid #334155' }}>
                  <span style={{ color: '#94a3b8', fontSize: '0.8rem' }}>{s.label}</span>
                  <span style={{ color: '#e2e8f0', fontWeight: 600, fontSize: '0.8rem' }}>{s.value}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {activeTab === 'features' && (
        <div style={{ background: '#1e293b', borderRadius: '12px', padding: '18px' }}>
          <h3 style={{ margin: '0 0 14px', fontSize: '0.95rem', color: '#e2e8f0' }}>🔬 Top-10 Feature Importance</h3>
          {featureImportance.map((f, i) => {
            const numW = (f.weight <= 1.5 && f.weight > 0) ? f.weight * 100 : Number(f.weight);
            return (
            <div key={f.name} style={{ display: 'flex', alignItems: 'center', gap: '12px', marginBottom: '10px' }}>
              <span style={{ color: '#64748b', fontSize: '0.72rem', width: '20px', textAlign: 'right' }}>#{i + 1}</span>
              <span style={{ color: '#e2e8f0', fontSize: '0.8rem', width: '160px', fontFamily: 'monospace' }}>{f.name}</span>
              <div style={{ flex: 1, height: '8px', background: '#334155', borderRadius: '4px', overflow: 'hidden' }}>
                <div style={{
                  width: `${(f.weight / featureImportance[0].weight) * 100}%`,
                  height: '100%', borderRadius: '4px',
                  background: `linear-gradient(90deg, #3b82f6, #8b5cf6)`,
                  transition: 'width 0.5s ease'
                }} />
              </div>
              <span style={{ color: '#60a5fa', fontWeight: 700, fontSize: '0.78rem', width: '50px', textAlign: 'right' }}>
                {numW.toFixed(1)}%
              </span>
            </div>
          );
          })}
        </div>
      )}

      {activeTab === 'classes' && (
        <div style={{ background: '#1e293b', borderRadius: '12px', padding: '18px' }}>
          <h3 style={{ margin: '0 0 14px', fontSize: '0.95rem', color: '#e2e8f0' }}>🏷️ Attack Classification Classes</h3>
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))', gap: '10px' }}>
            {attackClasses.map((cls, i) => {
              const colors = ['#10b981', '#ef4444', '#f59e0b', '#8b5cf6', '#ec4899', '#f97316', '#64748b'];
              return (
                <div key={cls} style={{
                  background: '#0f172a', borderRadius: '8px', padding: '12px 16px',
                  borderLeft: `3px solid ${colors[i]}`,
                  display: 'flex', alignItems: 'center', gap: '10px'
                }}>
                  <span style={{ color: colors[i], fontSize: '1rem' }}>
                    {['✅', '💥', '🔍', '🤖', '🌐', '🕵️', '❓'][i]}
                  </span>
                  <span style={{ color: '#e2e8f0', fontSize: '0.82rem', fontWeight: 600 }}>{cls}</span>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
});

function ModelCard({ title, icon, items }) {
  return (
    <div style={{ background: '#1e293b', borderRadius: '12px', padding: '18px' }}>
      <h3 style={{ margin: '0 0 14px', fontSize: '0.95rem', color: '#e2e8f0' }}>{icon} {title}</h3>
      {items.map(item => (
        <div key={item.label} style={{
          display: 'flex', justifyContent: 'space-between',
          padding: '5px 0', borderBottom: '1px solid #0f172a'
        }}>
          <span style={{ color: '#94a3b8', fontSize: '0.78rem' }}>{item.label}</span>
          <span style={{ color: '#e2e8f0', fontWeight: 600, fontSize: '0.78rem', fontFamily: 'monospace' }}>{item.value}</span>
        </div>
      ))}
    </div>
  );
}

export default ModelStats;

