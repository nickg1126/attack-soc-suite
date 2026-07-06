import { useEffect, useState } from 'react';
import { getCoverage, getTechniques } from '../api.js';

function titleCase(slug) {
  return slug.replace(/-/g, ' ').replace(/\b\w/g, c => c.toUpperCase());
}

function groupByTactic(techniques) {
  const groups = new Map();
  for (const t of techniques) {
    const tactics = t.tactic ? t.tactic.split(',').map(s => s.trim()).filter(Boolean) : ['unclassified'];
    for (const tactic of tactics) {
      if (!groups.has(tactic)) groups.set(tactic, []);
      groups.get(tactic).push(t);
    }
  }
  for (const list of groups.values()) list.sort((a, b) => a.id.localeCompare(b.id));
  return groups;
}

export default function Dashboard() {
  const [coverage, setCoverage] = useState(null);
  const [techniques, setTechniques] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    Promise.all([getCoverage(), getTechniques()])
      .then(([cov, techs]) => { setCoverage(cov); setTechniques(techs); })
      .catch(err => setError(err.message));
  }, []);

  if (error) return <p style={{ color: 'var(--status-critical)' }}>Failed to load: {error}</p>;
  if (!coverage || !techniques) return <p className="muted">Loading…</p>;

  const { totals, observed } = coverage;
  const pct = totals.total ? Math.round(((totals.covered ?? 0) / totals.total) * 100) : 0;
  const groups = groupByTactic(techniques);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 24 }}>
      <div className="card" style={{ display: 'flex', alignItems: 'baseline', gap: 16 }}>
        <div style={{ fontSize: 40, fontWeight: 600, lineHeight: 1 }}>{pct}%</div>
        <div className="secondary">
          <strong style={{ color: 'var(--text-primary)' }}>{totals.covered ?? 0}</strong> of{' '}
          <strong style={{ color: 'var(--text-primary)' }}>{totals.total}</strong> ATT&amp;CK techniques
          covered by an enabled detection right now
        </div>
      </div>

      <div className="card">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 16 }}>
          <h2 style={{ fontSize: 15, margin: 0 }}>Coverage by tactic</h2>
          <div style={{ display: 'flex', gap: 16, fontSize: 13 }} className="secondary">
            <span><span style={legendSwatch('var(--status-good)')} /> Covered</span>
            <span><span style={legendSwatch('var(--status-critical)')} /> Gap</span>
          </div>
        </div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          {[...groups.entries()].map(([tactic, techs]) => (
            <div key={tactic}>
              <div className="muted" style={{ fontSize: 12, textTransform: 'uppercase', letterSpacing: '0.03em', marginBottom: 6 }}>
                {titleCase(tactic)}
              </div>
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 4 }}>
                {techs.map(t => (
                  <div
                    key={`${tactic}-${t.id}`}
                    title={`${t.id} — ${t.name}${t.is_covered ? ' (covered)' : ' (gap)'}`}
                    style={{
                      background: t.is_covered ? 'var(--status-good)' : 'var(--status-critical)',
                      color: '#fff',
                      fontSize: 11,
                      fontFamily: 'monospace',
                      padding: '4px 6px',
                      borderRadius: 4,
                      cursor: 'default',
                    }}
                  >
                    {t.id}
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <h2 style={{ fontSize: 15, margin: '0 0 12px' }}>Observed in real alerts</h2>
        {!observed.length ? (
          <p className="muted" style={{ margin: 0 }}>No observations recorded yet. Run enrichment against real alerts first.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Technique</th>
                <th>Name</th>
                <th>Hits</th>
                <th>Uncovered at alert time</th>
              </tr>
            </thead>
            <tbody>
              {observed.map(row => (
                <tr key={row.technique_id}>
                  <td className="tabular">{row.technique_id}</td>
                  <td>{row.name ?? 'unknown'}</td>
                  <td className="tabular">{row.hits}</td>
                  <td className="tabular" style={{ color: row.uncovered_hits > 0 ? 'var(--status-critical)' : 'inherit' }}>
                    {row.uncovered_hits > 0 ? `${row.uncovered_hits} — GAP` : 0}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function legendSwatch(color) {
  return {
    display: 'inline-block',
    width: 10,
    height: 10,
    borderRadius: 2,
    background: color,
    marginRight: 6,
  };
}
