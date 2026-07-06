import { useState } from 'react';
import Dashboard from './pages/Dashboard.jsx';
import Enrich from './pages/Enrich.jsx';
import Observations from './pages/Observations.jsx';

const TABS = [
  { key: 'dashboard', label: 'Dashboard', Component: Dashboard },
  { key: 'enrich', label: 'Enrich', Component: Enrich },
  { key: 'observations', label: 'Observations', Component: Observations },
];

export default function App() {
  const [active, setActive] = useState('dashboard');
  const ActiveComponent = TABS.find(t => t.key === active).Component;

  return (
    <div>
      <header style={{ display: 'flex', alignItems: 'baseline', justifyContent: 'space-between', marginBottom: 24 }}>
        <h1 style={{ fontSize: 20, margin: 0 }}>ATT&amp;CK SOC Suite</h1>
        <nav style={{ display: 'flex', gap: 4 }}>
          {TABS.map(t => (
            <button
              key={t.key}
              onClick={() => setActive(t.key)}
              style={{
                padding: '8px 14px',
                borderRadius: 8,
                border: '1px solid var(--border)',
                background: active === t.key ? 'var(--series-1)' : 'var(--surface-1)',
                color: active === t.key ? '#fff' : 'var(--text-primary)',
                cursor: 'pointer',
                fontSize: 14,
              }}
            >
              {t.label}
            </button>
          ))}
        </nav>
      </header>
      <ActiveComponent />
    </div>
  );
}
